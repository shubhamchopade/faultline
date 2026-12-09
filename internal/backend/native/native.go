package native

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/faultline-dev/faultline/internal/backend"
	"github.com/faultline-dev/faultline/internal/protocol"
)

const (
	BackendName = "native"
	NetnsPrefix = "faultline-"
)

func init() {
	backend.Register(BackendName, func() (backend.Backend, error) {
		return NewManager()
	})
}

// Manager runs Faultline sandboxes directly in isolated Linux network namespaces + cgroups v2.
type Manager struct {
	StateDir string
}

func NewManager() (*Manager, error) {
	dir, err := backend.StateDir()
	if err != nil {
		return nil, err
	}
	return &Manager{StateDir: dir}, nil
}

func (m *Manager) Name() string {
	return BackendName
}

func (m *Manager) Capabilities() backend.Capabilities {
	return backend.Capabilities{
		Netem:      true,
		NFTables:   true,
		DNS:        true,
		DiskENOSPC: true,
		CgroupsV2:  true,
		Pcap:       true,
		ClockSkew:  false,
	}
}

func (m *Manager) Available(ctx context.Context) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("native netns backend requires Linux (current OS: %s)", runtime.GOOS)
	}
	if _, err := exec.LookPath("ip"); err != nil {
		return fmt.Errorf("iproute2 (`ip`) not found in PATH")
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("native netns backend requires root / CAP_NET_ADMIN (run with sudo or use --backend docker)")
	}
	return nil
}

// NetnsName maps a sandbox name to its Linux network namespace name.
func NetnsName(sandbox string) string {
	if sandbox == "" {
		sandbox = backend.DefaultSandboxName
	}
	if strings.HasPrefix(sandbox, NetnsPrefix) {
		return sandbox
	}
	return NetnsPrefix + sandbox
}

// HostVethName produces a deterministic <=15-char Linux veth interface name for the host side.
func HostVethName(sandbox string) string {
	if sandbox == "" {
		sandbox = backend.DefaultSandboxName
	}
	sum := sha256.Sum256([]byte(sandbox))
	return "flh-" + hex.EncodeToString(sum[:])[:8]
}

// PeerVethName produces a temporary <=15-char peer name before moving into the netns as eth0.
func PeerVethName(sandbox string) string {
	if sandbox == "" {
		sandbox = backend.DefaultSandboxName
	}
	sum := sha256.Sum256([]byte(sandbox))
	return "fls-" + hex.EncodeToString(sum[:])[:8]
}

// DeriveSubnet returns deterministic /30 host and sandbox IPs for a sandbox name.
func DeriveSubnet(sandbox, override string) (hostCIDR, sandboxCIDR, hostIP string) {
	if override != "" {
		// Expecting e.g. "10.200.42" prefix or full "10.200.42.0/30".
		base := strings.Split(override, "/")[0]
		parts := strings.Split(base, ".")
		if len(parts) >= 3 {
			prefix := strings.Join(parts[:3], ".")
			return prefix + ".1/30", prefix + ".2/30", prefix + ".1"
		}
	}
	if sandbox == "" {
		sandbox = backend.DefaultSandboxName
	}
	sum := sha256.Sum256([]byte(sandbox))
	octet := int(sum[0])%200 + 20 // 20..219
	prefix := fmt.Sprintf("10.200.%d", octet)
	return prefix + ".1/30", prefix + ".2/30", prefix + ".1"
}

// PlanSetup returns the ordered `ip` commands to configure an isolated netns + veth pair.
func PlanSetup(sandbox, subnetOverride string) [][]string {
	ns := NetnsName(sandbox)
	hostVeth := HostVethName(sandbox)
	peerVeth := PeerVethName(sandbox)
	hostCIDR, sandboxCIDR, hostIP := DeriveSubnet(sandbox, subnetOverride)

	return [][]string{
		{"ip", "netns", "add", ns},
		{"ip", "link", "add", hostVeth, "type", "veth", "peer", "name", peerVeth},
		{"ip", "link", "set", peerVeth, "netns", ns},
		{"ip", "addr", "add", hostCIDR, "dev", hostVeth},
		{"ip", "link", "set", hostVeth, "up"},
		{"ip", "netns", "exec", ns, "ip", "link", "set", "lo", "up"},
		{"ip", "netns", "exec", ns, "ip", "link", "set", peerVeth, "name", "eth0"},
		{"ip", "netns", "exec", ns, "ip", "addr", "add", sandboxCIDR, "dev", "eth0"},
		{"ip", "netns", "exec", ns, "ip", "link", "set", "eth0", "up"},
		{"ip", "netns", "exec", ns, "ip", "route", "add", "default", "via", hostIP},
	}
}

// PlanTeardown returns the ordered cleanup commands for a native netns sandbox.
func PlanTeardown(sandbox string) [][]string {
	ns := NetnsName(sandbox)
	hostVeth := HostVethName(sandbox)
	return [][]string{
		{"ip", "link", "del", hostVeth},
		{"ip", "netns", "del", ns},
	}
}

func (m *Manager) sandboxDir(sandbox string) string {
	if sandbox == "" {
		sandbox = backend.DefaultSandboxName
	}
	return filepath.Join(m.StateDir, "sandboxes", sandbox)
}

func (m *Manager) socketPath(sandbox string) string {
	return filepath.Join(m.sandboxDir(sandbox), "agent.sock")
}

func (m *Manager) pidPath(sandbox string) string {
	return filepath.Join(m.sandboxDir(sandbox), "agent.pid")
}

func (m *Manager) netnsExists(sandbox string) bool {
	_, err := os.Stat(filepath.Join("/var/run/netns", NetnsName(sandbox)))
	return err == nil
}

func (m *Manager) agentRunning(sandbox string) bool {
	raw, err := os.ReadFile(m.pidPath(sandbox))
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		return false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return proc.Signal(syscall.Signal(0)) == nil
}

func (m *Manager) Info(ctx context.Context, sandbox string) (*backend.SandboxInfo, error) {
	if sandbox == "" {
		sandbox = backend.DefaultSandboxName
	}
	status := "NotCreated"
	if m.netnsExists(sandbox) {
		if m.agentRunning(sandbox) {
			status = "Running"
		} else {
			status = "Stopped"
		}
	}
	return &backend.SandboxInfo{
		Name:         sandbox,
		Backend:      BackendName,
		InstanceName: NetnsName(sandbox),
		Status:       status,
		Endpoint:     m.socketPath(sandbox),
		Capabilities: m.Capabilities(),
	}, nil
}

func (m *Manager) Client(ctx context.Context, sandbox string) (*protocol.Client, error) {
	return protocol.NewClient(m.socketPath(sandbox)), nil
}

func (m *Manager) Up(ctx context.Context, cfg backend.SandboxConfig) (*protocol.HealthResult, error) {
	if err := m.Available(ctx); err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		cfg.Name = backend.DefaultSandboxName
	}

	agentBin, err := backend.FindAgentBinary(cfg.AgentBinPath, runtime.GOARCH)
	if err != nil {
		return nil, err
	}

	dir := m.sandboxDir(cfg.Name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create sandbox dir: %w", err)
	}

	ns := NetnsName(cfg.Name)
	if !m.netnsExists(cfg.Name) {
		fmt.Printf("Creating Linux network namespace %q...\n", ns)
		for _, argv := range PlanSetup(cfg.Name, cfg.Subnet) {
			if out, err := runCaptured(ctx, argv[0], argv[1:]...); err != nil {
				// Clean up partial setup on failure.
				for _, td := range PlanTeardown(cfg.Name) {
					_, _ = runCaptured(ctx, td[0], td[1:]...)
				}
				return nil, fmt.Errorf("setup step %q failed: %w (%s)", strings.Join(argv, " "), err, out)
			}
		}
	} else {
		fmt.Printf("Linux network namespace %q already exists.\n", ns)
	}

	// Best-effort cgroup v2 directory for this sandbox.
	cgroupDir := filepath.Join("/sys/fs/cgroup", ns)
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err == nil {
		_ = os.MkdirAll(cgroupDir, 0o755)
	}

	// Stop previous agent if running.
	m.stopAgentProcess(cfg.Name)

	sock := m.socketPath(cfg.Name)
	logFile, err := os.OpenFile(filepath.Join(dir, "agent.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("open agent log: %w", err)
	}

	cmd := exec.Command("ip", "netns", "exec", ns, agentBin, "--socket", sock)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return nil, fmt.Errorf("start faultline-agent in netns %s: %w", ns, err)
	}
	_ = logFile.Close()

	if err := os.WriteFile(m.pidPath(cfg.Name), []byte(strconv.Itoa(cmd.Process.Pid)), 0o644); err != nil {
		return nil, fmt.Errorf("write agent pid: %w", err)
	}

	if err := backend.SaveMeta(backend.SandboxMeta{
		Name:     cfg.Name,
		Backend:  BackendName,
		Endpoint: sock,
	}); err != nil {
		return nil, fmt.Errorf("save sandbox metadata: %w", err)
	}

	fmt.Printf("Waiting for faultline-agent socket at %s...\n", sock)
	client := protocol.NewClient(sock)
	return backend.WaitForAgent(ctx, client, 10*time.Second)
}

func (m *Manager) stopAgentProcess(sandbox string) {
	raw, err := os.ReadFile(m.pidPath(sandbox))
	if err != nil {
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 0 {
		return
	}
	if proc, err := os.FindProcess(pid); err == nil {
		_ = proc.Signal(syscall.SIGTERM)
		time.Sleep(150 * time.Millisecond)
		_ = proc.Kill()
	}
	_ = os.Remove(m.pidPath(sandbox))
}

func (m *Manager) Down(ctx context.Context, sandbox string, destroy bool) error {
	if err := m.Available(ctx); err != nil {
		return err
	}
	if m.agentRunning(sandbox) {
		client := protocol.NewClient(m.socketPath(sandbox))
		_, _ = client.Reset(ctx)
		m.stopAgentProcess(sandbox)
	}

	if destroy || m.netnsExists(sandbox) {
		for _, argv := range PlanTeardown(sandbox) {
			_, _ = runCaptured(ctx, argv[0], argv[1:]...)
		}
		_ = os.Remove(filepath.Join("/sys/fs/cgroup", NetnsName(sandbox)))
	}
	if destroy {
		_ = os.RemoveAll(m.sandboxDir(sandbox))
	}
	return nil
}

func (m *Manager) Exec(ctx context.Context, sandbox string, args []string) error {
	if err := m.Available(ctx); err != nil {
		return err
	}
	ns := NetnsName(sandbox)
	cmdArgs := append([]string{"netns", "exec", ns}, args...)
	cmd := exec.CommandContext(ctx, "ip", cmdArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func runCaptured(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}
