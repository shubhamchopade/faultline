package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/faultline-dev/faultline/internal/agent/cgroup"
	"github.com/faultline-dev/faultline/internal/agent/disk"
	"github.com/faultline-dev/faultline/internal/agent/dns"
	"github.com/faultline-dev/faultline/internal/agent/netem"
	"github.com/faultline-dev/faultline/internal/agent/nft"
	"github.com/faultline-dev/faultline/internal/agent/pcap"
	"github.com/faultline-dev/faultline/internal/protocol"
)

// Server runs the in-VM JSON-RPC 2.0 server over a Unix domain socket.
type Server struct {
	socketPath string
	version    string
	startedAt  time.Time

	netemDriver  *netem.Driver
	nftDriver    *nft.Driver
	dnsProxy     *dns.Proxy
	diskDriver   *disk.Driver
	cgroupDriver *cgroup.Driver
	pcapMgr      *pcap.Manager

	mu              sync.Mutex
	activeFaults    []protocol.ActiveFault
	touchedIfaces   map[string]struct{}
	faultCounter    atomic.Uint64
	defaultIface    string
	kernelVersion   string
	hostname        string
	hasNetem        bool
	hasNFT          bool
}

func NewServer(socketPath, version string) *Server {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	host, _ := os.Hostname()
	return &Server{
		socketPath:    socketPath,
		version:       version,
		startedAt:     time.Now(),
		netemDriver:   netem.NewDriver(nil),
		nftDriver:     nft.NewDriver(nil),
		dnsProxy:      dns.NewProxy("", "", true),
		diskDriver:    disk.NewDriver(nil, ""),
		cgroupDriver:  cgroup.NewDriver(""),
		pcapMgr:       pcap.NewManager(""),
		touchedIfaces: make(map[string]struct{}),
		defaultIface:  DetectDefaultInterface(ctx),
		kernelVersion: DetectKernelVersion(ctx),
		hostname:      host,
		hasNetem:      CheckNetemAvailable(ctx),
		hasNFT:        CheckNFTAvailable(ctx),
	}
}

// CleanupAll resets all Faultline-owned kernel state (called on startup and shutdown).
func (s *Server) CleanupAll(ctx context.Context) (*protocol.ResetResult, error) {
	start := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	ifacesToClear := make(map[string]struct{})
	if s.defaultIface != "" {
		ifacesToClear[s.defaultIface] = struct{}{}
	}
	for iface := range s.touchedIfaces {
		ifacesToClear[iface] = struct{}{}
	}

	var clearedIfaces []string
	var firstErr error
	for iface := range ifacesToClear {
		if err := s.netemDriver.Clear(ctx, iface); err != nil && firstErr == nil {
			firstErr = err
		} else {
			clearedIfaces = append(clearedIfaces, iface)
		}
	}

	nftCleared, err := s.nftDriver.Clear(ctx)
	if err != nil && firstErr == nil {
		firstErr = err
	}
	if s.dnsProxy != nil {
		s.dnsProxy.Clear()
	}
	if s.diskDriver != nil {
		if _, err := s.diskDriver.Clear(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if s.cgroupDriver != nil {
		s.cgroupDriver.Clear()
	}
	if s.pcapMgr != nil {
		s.pcapMgr.Clear()
	}

	clearedCount := len(s.activeFaults)
	s.activeFaults = nil
	s.touchedIfaces = make(map[string]struct{})

	return &protocol.ResetResult{
		ClearedFaults: clearedCount,
		Interfaces:    clearedIfaces,
		NFTCleared:    nftCleared,
		DurationMs:    time.Since(start).Milliseconds(),
	}, firstErr
}

// ParseListenAddr parses "tcp://host:port", "unix:///path", or a bare socket path.
func ParseListenAddr(raw string) (network, address string) {
	if strings.HasPrefix(raw, "tcp://") {
		return "tcp", strings.TrimPrefix(raw, "tcp://")
	}
	if strings.HasPrefix(raw, "unix://") {
		return "unix", strings.TrimPrefix(raw, "unix://")
	}
	return "unix", raw
}

// Serve listens on the configured Unix domain socket or TCP address until ctx is cancelled.
func (s *Server) Serve(ctx context.Context) error {
	// Clean any stale rules left from a previous crash before serving.
	if _, err := s.CleanupAll(ctx); err != nil {
		log.Printf("warning: startup cleanup encountered error: %v", err)
	}

	network, address := ParseListenAddr(s.socketPath)
	if network == "unix" {
		if err := os.MkdirAll(filepath.Dir(address), 0o755); err != nil {
			return fmt.Errorf("create socket dir: %w", err)
		}
		_ = os.Remove(address)
	}

	ln, err := net.Listen(network, address)
	if err != nil {
		return fmt.Errorf("listen %s %s: %w", network, address, err)
	}
	defer func() {
		_ = ln.Close()
		if network == "unix" {
			_ = os.Remove(address)
		}
	}()

	if network == "unix" {
		// Allow Lima's non-root guestagent to connect and forward the socket to the host.
		if err := os.Chmod(address, 0o666); err != nil {
			log.Printf("warning: chmod socket %s: %v", address, err)
		}
	}

	log.Printf("faultline-agent %s listening on %s://%s (iface=%s kernel=%s netem=%v nft=%v)",
		s.version, network, ln.Addr().String(), s.defaultIface, s.kernelVersion, s.hasNetem, s.hasNFT)

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			log.Printf("accept error: %v", err)
			continue
		}
		go s.handleConn(ctx, conn)
	}

	cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := s.CleanupAll(cleanupCtx); err != nil {
		log.Printf("warning: shutdown cleanup error: %v", err)
	}
	return nil
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		resp := s.dispatch(ctx, line)
		out, err := json.Marshal(resp)
		if err != nil {
			log.Printf("marshal response error: %v", err)
			return
		}
		out = append(out, '\n')
		if _, err := conn.Write(out); err != nil {
			return
		}
	}
}

func (s *Server) dispatch(ctx context.Context, raw []byte) protocol.Response {
	var req protocol.Request
	if err := json.Unmarshal(raw, &req); err != nil {
		return errResp(0, protocol.ErrCodeParse, fmt.Sprintf("invalid JSON: %v", err))
	}

	switch req.Method {
	case protocol.MethodHealth:
		return okResp(req.ID, s.handleHealth())
	case protocol.MethodStatus:
		return okResp(req.ID, s.handleStatus())
	case protocol.MethodNetInject:
		var spec protocol.NetworkFaultSpec
		if err := json.Unmarshal(req.Params, &spec); err != nil {
			return errResp(req.ID, protocol.ErrCodeInvalidParams, fmt.Sprintf("invalid params: %v", err))
		}
		res, err := s.handleNetInject(ctx, spec)
		if err != nil {
			return errResp(req.ID, protocol.ErrCodeInternal, err.Error())
		}
		return okResp(req.ID, res)
	case protocol.MethodDNSInject:
		var spec protocol.DNSFaultSpec
		if err := json.Unmarshal(req.Params, &spec); err != nil {
			return errResp(req.ID, protocol.ErrCodeInvalidParams, fmt.Sprintf("invalid params: %v", err))
		}
		res, err := s.handleDNSInject(ctx, spec)
		if err != nil {
			return errResp(req.ID, protocol.ErrCodeInternal, err.Error())
		}
		return okResp(req.ID, res)
	case protocol.MethodDiskInject:
		var spec protocol.DiskFaultSpec
		if err := json.Unmarshal(req.Params, &spec); err != nil {
			return errResp(req.ID, protocol.ErrCodeInvalidParams, fmt.Sprintf("invalid params: %v", err))
		}
		res, err := s.handleDiskInject(ctx, spec)
		if err != nil {
			return errResp(req.ID, protocol.ErrCodeInternal, err.Error())
		}
		return okResp(req.ID, res)
	case protocol.MethodCgroupInject:
		var spec protocol.CgroupFaultSpec
		if err := json.Unmarshal(req.Params, &spec); err != nil {
			return errResp(req.ID, protocol.ErrCodeInvalidParams, fmt.Sprintf("invalid params: %v", err))
		}
		res, err := s.handleCgroupInject(spec)
		if err != nil {
			return errResp(req.ID, protocol.ErrCodeInternal, err.Error())
		}
		return okResp(req.ID, res)
	case protocol.MethodPcapStart:
		var params protocol.PcapStartParams
		if len(req.Params) > 0 {
			if err := json.Unmarshal(req.Params, &params); err != nil {
				return errResp(req.ID, protocol.ErrCodeInvalidParams, fmt.Sprintf("invalid params: %v", err))
			}
		}
		res, err := s.pcapMgr.Start(ctx, params, s.defaultIface)
		if err != nil {
			return errResp(req.ID, protocol.ErrCodeInternal, err.Error())
		}
		return okResp(req.ID, res)
	case protocol.MethodPcapStop:
		res, err := s.pcapMgr.Stop()
		if err != nil {
			return errResp(req.ID, protocol.ErrCodeInternal, err.Error())
		}
		return okResp(req.ID, res)
	case protocol.MethodReset:
		res, err := s.CleanupAll(ctx)
		if err != nil {
			return errResp(req.ID, protocol.ErrCodeInternal, err.Error())
		}
		return okResp(req.ID, res)
	default:
		return errResp(req.ID, protocol.ErrCodeMethodNotFound, fmt.Sprintf("unknown method %q", req.Method))
	}
}

func (s *Server) handleHealth() protocol.HealthResult {
	s.mu.Lock()
	count := len(s.activeFaults)
	s.mu.Unlock()

	var caps []string
	if s.hasNetem {
		caps = append(caps, "tc-netem")
	}
	if s.hasNFT {
		caps = append(caps, "nftables")
	}
	caps = append(caps, "dns", "disk-enospc", "cgroups-v2", "pcap")

	return protocol.HealthResult{
		OK:               true,
		Version:          s.version,
		Hostname:         s.hostname,
		Kernel:           s.kernelVersion,
		DefaultInterface: s.defaultIface,
		HasNetem:         s.hasNetem,
		HasNFT:           s.hasNFT,
		ActiveFaults:     count,
		Capabilities:     caps,
	}
}

func (s *Server) handleStatus() protocol.StatusResult {
	s.mu.Lock()
	faults := make([]protocol.ActiveFault, len(s.activeFaults))
	copy(faults, s.activeFaults)
	s.mu.Unlock()

	return protocol.StatusResult{
		Version:          s.version,
		Hostname:         s.hostname,
		Kernel:           s.kernelVersion,
		UptimeSeconds:    int64(time.Since(s.startedAt).Seconds()),
		DefaultInterface: s.defaultIface,
		HasNetem:         s.hasNetem,
		HasNFT:           s.hasNFT,
		ActiveFaults:     faults,
		Interfaces:       ReadInterfaceStats(s.defaultIface),
	}
}

func (s *Server) handleNetInject(ctx context.Context, spec protocol.NetworkFaultSpec) (*protocol.InjectResult, error) {
	start := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	if spec.Interface == "" {
		spec.Interface = s.defaultIface
	}

	isNFT := nft.IsNFTAction(spec)
	isNetem := netem.HasNetemParams(spec)
	if !isNFT && !isNetem {
		return nil, fmt.Errorf("specify at least one fault parameter (latency, loss, corrupt, duplicate, reorder, bandwidth, or action=blackhole|reset)")
	}

	var executedCmds []string
	kind := "netem"

	if isNetem {
		cmds, err := s.netemDriver.Apply(ctx, spec)
		if err != nil {
			return nil, err
		}
		executedCmds = append(executedCmds, cmds...)
		s.touchedIfaces[spec.Interface] = struct{}{}
	}

	if isNFT {
		kind = "nft"
		// Collect existing nft faults + new spec so rules compose atomically.
		var nftSpecs []protocol.NetworkFaultSpec
		for _, f := range s.activeFaults {
			if f.Kind == "nft" {
				nftSpecs = append(nftSpecs, f.Spec)
			}
		}
		nftSpecs = append(nftSpecs, spec)
		ruleset, err := s.nftDriver.Apply(ctx, nftSpecs)
		if err != nil {
			return nil, err
		}
		executedCmds = append(executedCmds, "nft -f - <<EOF\n"+ruleset+"EOF")
	}

	fault := protocol.ActiveFault{
		ID:        fmt.Sprintf("flt-%d", s.faultCounter.Add(1)),
		Kind:      kind,
		AppliedAt: time.Now().UTC(),
		Spec:      spec,
	}

	// Replace any existing netem fault on the same interface since tc root qdisc is replaced.
	if kind == "netem" {
		filtered := s.activeFaults[:0]
		for _, existing := range s.activeFaults {
			if existing.Kind == "netem" && existing.Spec.Interface == spec.Interface {
				continue
			}
			filtered = append(filtered, existing)
		}
		s.activeFaults = filtered
	}
	s.activeFaults = append(s.activeFaults, fault)

	return &protocol.InjectResult{
		Fault:      fault,
		Commands:   executedCmds,
		DurationMs: time.Since(start).Milliseconds(),
	}, nil
}

func (s *Server) handleDNSInject(ctx context.Context, spec protocol.DNSFaultSpec) (*protocol.InjectResult, error) {
	start := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.dnsProxy.Apply(ctx, spec); err != nil {
		return nil, err
	}

	summary := fmt.Sprintf("match=%s action=%s", strings.Join(spec.Match, ","), spec.Action)
	if spec.Delay != "" {
		summary += " delay=" + spec.Delay
	}
	if spec.SpoofIP != "" {
		summary += " spoof=" + spec.SpoofIP
	}

	specCopy := spec
	fault := protocol.ActiveFault{
		ID:        fmt.Sprintf("flt-%d", s.faultCounter.Add(1)),
		Kind:      "dns",
		AppliedAt: time.Now().UTC(),
		DNSSpec:   &specCopy,
		Summary:   summary,
	}
	s.activeFaults = append(s.activeFaults, fault)

	return &protocol.InjectResult{
		Fault:      fault,
		DurationMs: time.Since(start).Milliseconds(),
	}, nil
}

func (s *Server) handleDiskInject(ctx context.Context, spec protocol.DiskFaultSpec) (*protocol.InjectResult, error) {
	start := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	cmds, err := s.diskDriver.Apply(ctx, spec)
	if err != nil {
		return nil, err
	}
	specCopy := spec
	if specCopy.SizeMB <= 0 {
		specCopy.SizeMB = 64
	}
	if specCopy.FillPercent <= 0 {
		specCopy.FillPercent = 100
	}
	fault := protocol.ActiveFault{
		ID:        fmt.Sprintf("flt-%d", s.faultCounter.Add(1)),
		Kind:      "disk",
		AppliedAt: time.Now().UTC(),
		DiskSpec:  &specCopy,
		Summary:   fmt.Sprintf("path=%s size=%dMB fill=%g%%", specCopy.Path, specCopy.SizeMB, specCopy.FillPercent),
	}
	s.activeFaults = append(s.activeFaults, fault)

	return &protocol.InjectResult{
		Fault:      fault,
		Commands:   cmds,
		DurationMs: time.Since(start).Milliseconds(),
	}, nil
}

func (s *Server) handleCgroupInject(spec protocol.CgroupFaultSpec) (*protocol.InjectResult, error) {
	start := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()

	ops, err := s.cgroupDriver.Apply(spec)
	if err != nil {
		return nil, err
	}
	var parts []string
	if spec.CPUQuota != "" {
		parts = append(parts, "cpu="+spec.CPUQuota)
	}
	if spec.MemoryMax != "" {
		parts = append(parts, "mem="+spec.MemoryMax)
	}
	if spec.IOMax != "" {
		parts = append(parts, "io="+spec.IOMax)
	}
	specCopy := spec
	fault := protocol.ActiveFault{
		ID:         fmt.Sprintf("flt-%d", s.faultCounter.Add(1)),
		Kind:       "cgroup",
		AppliedAt:  time.Now().UTC(),
		CgroupSpec: &specCopy,
		Summary:    strings.Join(parts, " "),
	}
	s.activeFaults = append(s.activeFaults, fault)

	return &protocol.InjectResult{
		Fault:      fault,
		Commands:   ops,
		DurationMs: time.Since(start).Milliseconds(),
	}, nil
}

func okResp(id uint64, result any) protocol.Response {
	b, _ := json.Marshal(result)
	return protocol.Response{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      id,
		Result:  b,
	}
}

func errResp(id uint64, code int, msg string) protocol.Response {
	return protocol.Response{
		JSONRPC: protocol.JSONRPCVersion,
		ID:      id,
		Error: &protocol.RPCError{
			Code:    code,
			Message: msg,
		},
	}
}
