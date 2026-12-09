package dns

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/faultline-dev/faultline/internal/protocol"
)

const (
	DefaultListenAddr = "127.0.0.1:53"
	DefaultUpstream   = "1.1.1.1:53"
	resolvConfPath    = "/etc/resolv.conf"
)

// DNS RCODEs (RFC 1035).
const (
	RCodeNoError  = 0
	RCodeServFail = 2
	RCodeNXDomain = 3
)

// Proxy is an embedded intercepting UDP DNS proxy that injects domain-scoped faults.
type Proxy struct {
	listenAddr   string
	upstreamAddr string
	manageResolv bool

	mu               sync.RWMutex
	rules            []protocol.DNSFaultSpec
	conn             net.PacketConn
	cancel           context.CancelFunc
	started          bool
	origResolvConf   []byte
	resolvOverridden bool
}

// NewProxy creates a DNS fault proxy. If manageResolv is true, /etc/resolv.conf is
// redirected to 127.0.0.1 on first Apply and restored on Clear.
func NewProxy(listenAddr, upstreamAddr string, manageResolv bool) *Proxy {
	if listenAddr == "" {
		listenAddr = DefaultListenAddr
	}
	if upstreamAddr == "" {
		upstreamAddr = detectUpstream(resolvConfPath)
	}
	return &Proxy{
		listenAddr:   listenAddr,
		upstreamAddr: upstreamAddr,
		manageResolv: manageResolv,
	}
}

// ValidateSpec validates a DNSFaultSpec before applying.
func ValidateSpec(spec protocol.DNSFaultSpec) error {
	if len(spec.Match) == 0 {
		return fmt.Errorf("dns fault requires at least one domain pattern in match")
	}
	switch strings.ToLower(spec.Action) {
	case "nxdomain", "servfail", "timeout":
	case "delay":
		d, err := time.ParseDuration(spec.Delay)
		if err != nil || d <= 0 {
			return fmt.Errorf("dns action=delay requires a positive delay duration (e.g. 2000ms)")
		}
	case "spoof":
		if net.ParseIP(spec.SpoofIP) == nil {
			return fmt.Errorf("dns action=spoof requires a valid spoof_ip (got %q)", spec.SpoofIP)
		}
	default:
		return fmt.Errorf("unsupported dns action %q (supported: nxdomain, servfail, delay, timeout, spoof)", spec.Action)
	}
	return nil
}

// Start binds the UDP listener and starts serving DNS queries in a background goroutine.
func (p *Proxy) Start(ctx context.Context) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.started && p.conn != nil {
		return p.conn.LocalAddr().String(), nil
	}

	pc, err := net.ListenPacket("udp", p.listenAddr)
	if err != nil {
		return "", fmt.Errorf("listen dns udp %s: %w", p.listenAddr, err)
	}
	serveCtx, cancel := context.WithCancel(ctx)
	p.conn = pc
	p.cancel = cancel
	p.started = true

	go p.serveLoop(serveCtx, pc)
	return pc.LocalAddr().String(), nil
}

// Addr returns the bound UDP address if started.
func (p *Proxy) Addr() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.conn == nil {
		return ""
	}
	return p.conn.LocalAddr().String()
}

// Apply validates and installs a DNS fault rule, lazily starting the proxy if needed.
func (p *Proxy) Apply(ctx context.Context, spec protocol.DNSFaultSpec) error {
	if err := ValidateSpec(spec); err != nil {
		return err
	}
	spec.Action = strings.ToLower(spec.Action)

	if _, err := p.Start(ctx); err != nil {
		return err
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.manageResolv && !p.resolvOverridden {
		if raw, err := os.ReadFile(resolvConfPath); err == nil {
			p.origResolvConf = raw
		}
		if err := os.WriteFile(resolvConfPath, []byte("# Managed by Faultline DNS proxy\nnameserver 127.0.0.1\n"), 0o644); err != nil {
			log.Printf("warning: could not update %s: %v", resolvConfPath, err)
		} else {
			p.resolvOverridden = true
		}
	}

	p.rules = append(p.rules, spec)
	return nil
}

// Clear removes all active DNS fault rules and restores /etc/resolv.conf if overridden.
func (p *Proxy) Clear() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	cleared := len(p.rules)
	p.rules = nil

	if p.manageResolv && p.resolvOverridden {
		if len(p.origResolvConf) > 0 {
			_ = os.WriteFile(resolvConfPath, p.origResolvConf, 0o644)
		}
		p.resolvOverridden = false
	}
	return cleared
}

// Close stops the proxy listener and restores resolv.conf.
func (p *Proxy) Close() {
	p.Clear()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cancel != nil {
		p.cancel()
		p.cancel = nil
	}
	if p.conn != nil {
		_ = p.conn.Close()
		p.conn = nil
	}
	p.started = false
}

func (p *Proxy) serveLoop(ctx context.Context, pc net.PacketConn) {
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		go p.handlePacket(ctx, pc, addr, pkt)
	}
}

func (p *Proxy) handlePacket(ctx context.Context, pc net.PacketConn, clientAddr net.Addr, pkt []byte) {
	qname, qtype, qEnd, err := parseQuestion(pkt)
	if err != nil {
		p.forwardAndReply(pc, clientAddr, pkt)
		return
	}

	rule, matched := p.matchRule(qname)
	if !matched {
		p.forwardAndReply(pc, clientAddr, pkt)
		return
	}

	switch rule.Action {
	case "timeout":
		// Silently drop packet to trigger client DNS timeout.
		return
	case "nxdomain":
		resp := buildErrorResponse(pkt, RCodeNXDomain)
		_, _ = pc.WriteTo(resp, clientAddr)
	case "servfail":
		resp := buildErrorResponse(pkt, RCodeServFail)
		_, _ = pc.WriteTo(resp, clientAddr)
	case "delay":
		d, _ := time.ParseDuration(rule.Delay)
		select {
		case <-ctx.Done():
			return
		case <-time.After(d):
		}
		p.forwardAndReply(pc, clientAddr, pkt)
	case "spoof":
		resp, ok := buildSpoofResponse(pkt, qtype, qEnd, rule.SpoofIP)
		if ok {
			_, _ = pc.WriteTo(resp, clientAddr)
		} else {
			p.forwardAndReply(pc, clientAddr, pkt)
		}
	}
}

func (p *Proxy) matchRule(qname string) (protocol.DNSFaultSpec, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	// Last rule wins so newer injections override older ones.
	for i := len(p.rules) - 1; i >= 0; i-- {
		r := p.rules[i]
		for _, pat := range r.Match {
			if MatchDomain(pat, qname) {
				return r, true
			}
		}
	}
	return protocol.DNSFaultSpec{}, false
}

func (p *Proxy) forwardAndReply(pc net.PacketConn, clientAddr net.Addr, pkt []byte) {
	conn, err := net.DialTimeout("udp", p.upstreamAddr, 3*time.Second)
	if err != nil {
		_, _ = pc.WriteTo(buildErrorResponse(pkt, RCodeServFail), clientAddr)
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(pkt); err != nil {
		return
	}
	resp := make([]byte, 4096)
	n, err := conn.Read(resp)
	if err != nil {
		return
	}
	_, _ = pc.WriteTo(resp[:n], clientAddr)
}

// MatchDomain matches a DNS query name against a glob pattern (e.g. "*.stripe.com").
func MatchDomain(pattern, qname string) bool {
	pat := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pattern)), ".")
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(qname)), ".")
	if pat == "" || name == "" {
		return false
	}
	if pat == "*" {
		return true
	}
	if strings.HasPrefix(pat, "*.") {
		suffix := pat[1:] // ".stripe.com"
		return strings.HasSuffix(name, suffix) || name == pat[2:]
	}
	ok, err := path.Match(pat, name)
	return err == nil && ok
}

// parseQuestion extracts the first QNAME, QTYPE, and end offset of the question section.
func parseQuestion(pkt []byte) (qname string, qtype uint16, qEnd int, err error) {
	if len(pkt) < 12 {
		return "", 0, 0, fmt.Errorf("packet too short")
	}
	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	if qdCount == 0 {
		return "", 0, 0, fmt.Errorf("no questions")
	}
	pos := 12
	var labels []string
	for pos < len(pkt) {
		l := int(pkt[pos])
		pos++
		if l == 0 {
			break
		}
		if pos+l > len(pkt) {
			return "", 0, 0, fmt.Errorf("truncated label")
		}
		labels = append(labels, string(pkt[pos:pos+l]))
		pos += l
	}
	if pos+4 > len(pkt) {
		return "", 0, 0, fmt.Errorf("truncated qtype/qclass")
	}
	qtype = binary.BigEndian.Uint16(pkt[pos : pos+2])
	return strings.Join(labels, "."), qtype, pos + 4, nil
}

func buildErrorResponse(req []byte, rcode uint16) []byte {
	resp := make([]byte, len(req))
	copy(resp, req)
	if len(resp) < 12 {
		return resp
	}
	flags := binary.BigEndian.Uint16(resp[2:4])
	// Set QR=1 (0x8000), RA=1 (0x0080), clear RCODE (0x000F) and apply rcode.
	flags = (flags &^ 0x000F) | 0x8080 | (rcode & 0x000F)
	binary.BigEndian.PutUint16(resp[2:4], flags)
	binary.BigEndian.PutUint16(resp[6:8], 0)   // ANCOUNT
	binary.BigEndian.PutUint16(resp[8:10], 0)  // NSCOUNT
	binary.BigEndian.PutUint16(resp[10:12], 0) // ARCOUNT
	return resp
}

func buildSpoofResponse(req []byte, qtype uint16, qEnd int, spoofIP string) ([]byte, bool) {
	ip := net.ParseIP(spoofIP)
	if ip == nil {
		return nil, false
	}

	var rdata []byte
	var rrType uint16
	if qtype == 28 { // AAAA
		if v6 := ip.To16(); v6 != nil && ip.To4() == nil {
			rdata = v6
			rrType = 28
		}
	}
	if rdata == nil {
		if v4 := ip.To4(); v4 != nil {
			rdata = v4
			rrType = 1 // A
		} else if v6 := ip.To16(); v6 != nil {
			rdata = v6
			rrType = 28 // AAAA
		}
	}
	if rdata == nil {
		return nil, false
	}

	resp := make([]byte, 0, qEnd+12+len(rdata))
	resp = append(resp, req[:qEnd]...)
	flags := binary.BigEndian.Uint16(resp[2:4])
	flags = (flags &^ 0x000F) | 0x8080 // QR=1, RA=1, NOERROR
	binary.BigEndian.PutUint16(resp[2:4], flags)
	binary.BigEndian.PutUint16(resp[6:8], 1)   // ANCOUNT=1
	binary.BigEndian.PutUint16(resp[8:10], 0)  // NSCOUNT=0
	binary.BigEndian.PutUint16(resp[10:12], 0) // ARCOUNT=0

	// Answer RR: pointer to QNAME at offset 12 (0xC00C).
	rr := make([]byte, 12+len(rdata))
	binary.BigEndian.PutUint16(rr[0:2], 0xC00C)
	binary.BigEndian.PutUint16(rr[2:4], rrType)
	binary.BigEndian.PutUint16(rr[4:6], 1)  // Class IN
	binary.BigEndian.PutUint32(rr[6:10], 30) // TTL 30s
	binary.BigEndian.PutUint16(rr[10:12], uint16(len(rdata)))
	copy(rr[12:], rdata)

	resp = append(resp, rr...)
	return resp, true
}

func detectUpstream(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return DefaultUpstream
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "nameserver ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[1] != "127.0.0.1" && fields[1] != "::1" {
				return net.JoinHostPort(fields[1], "53")
			}
		}
	}
	return DefaultUpstream
}
