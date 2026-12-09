package pcap

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/faultline-dev/faultline/internal/protocol"
)

const MaxTransferBytes = 32 * 1024 * 1024 // 32 MiB cap for JSON-RPC transfer

// Manager controls an on-demand tcpdump capture inside the sandbox.
type Manager struct {
	captureDir string

	mu        sync.Mutex
	cmd       *exec.Cmd
	iface     string
	filePath  string
	done      chan struct{}
}

func NewManager(captureDir string) *Manager {
	if captureDir == "" {
		captureDir = "/run/faultline/captures"
	}
	return &Manager{captureDir: captureDir}
}

// BuildArgs builds the tcpdump command arguments.
func BuildArgs(iface, outFile, filter string, snapLen int) []string {
	if snapLen <= 0 {
		snapLen = 262144
	}
	args := []string{"-i", iface, "-s", strconv.Itoa(snapLen), "-U", "-w", outFile}
	if f := strings.TrimSpace(filter); f != "" {
		args = append(args, strings.Fields(f)...)
	}
	return args
}

// Start launches tcpdump on the requested interface.
func (m *Manager) Start(ctx context.Context, params protocol.PcapStartParams, defaultIface string) (*protocol.PcapResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.cmd != nil {
		return nil, fmt.Errorf("pcap capture already active on %s (stop it first with `faultline pcap stop`)", m.iface)
	}
	if _, err := exec.LookPath("tcpdump"); err != nil {
		return nil, fmt.Errorf("tcpdump not found in PATH")
	}
	iface := params.Interface
	if iface == "" {
		iface = defaultIface
	}
	if iface == "" {
		iface = "any"
	}
	if err := os.MkdirAll(m.captureDir, 0o755); err != nil {
		return nil, fmt.Errorf("create capture dir: %w", err)
	}

	outFile := filepath.Join(m.captureDir, fmt.Sprintf("capture-%d.pcap", time.Now().UnixNano()))
	args := BuildArgs(iface, outFile, params.Filter, params.SnapLen)
	cmd := exec.Command("tcpdump", args...)
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start tcpdump: %w", err)
	}

	done := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(done)
	}()

	m.cmd = cmd
	m.iface = iface
	m.filePath = outFile
	m.done = done

	return &protocol.PcapResult{
		Active:    true,
		Interface: iface,
		FilePath:  outFile,
	}, nil
}

// Stop terminates the active tcpdump capture and returns the captured .pcap bytes.
func (m *Manager) Stop() (*protocol.PcapResult, error) {
	m.mu.Lock()
	cmd := m.cmd
	iface := m.iface
	filePath := m.filePath
	done := m.done
	m.cmd = nil
	m.iface = ""
	m.filePath = ""
	m.done = nil
	m.mu.Unlock()

	if cmd == nil {
		return nil, fmt.Errorf("no active pcap capture running")
	}

	if cmd.Process != nil {
		_ = cmd.Process.Signal(syscall.SIGINT)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}

	defer os.Remove(filePath)
	raw, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("read capture file %s: %w", filePath, err)
	}
	if len(raw) > MaxTransferBytes {
		return nil, fmt.Errorf("capture file (%d bytes) exceeds %d-byte RPC transfer limit", len(raw), MaxTransferBytes)
	}

	return &protocol.PcapResult{
		Active:     false,
		Interface:  iface,
		FilePath:   filePath,
		Bytes:      int64(len(raw)),
		DataBase64: base64.StdEncoding.EncodeToString(raw),
	}, nil
}

// Clear stops any active capture without returning data.
func (m *Manager) Clear() {
	m.mu.Lock()
	active := m.cmd != nil
	m.mu.Unlock()
	if active {
		_, _ = m.Stop()
	}
}
