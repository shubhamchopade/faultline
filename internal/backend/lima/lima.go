package lima

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"text/template"
	"time"

	"github.com/faultline-dev/faultline/internal/backend"
	"github.com/faultline-dev/faultline/internal/protocol"
)

const (
	BackendName    = "lima"
	InstancePrefix = "faultline-"
)

func init() {
	backend.Register(BackendName, func() (backend.Backend, error) {
		return NewManager()
	})
}

// InstanceInfo is a subset of `limactl list --json` output.
type InstanceInfo struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Dir    string `json:"dir"`
	Arch   string `json:"arch"`
	CPUs   int    `json:"cpus"`
	Memory int64  `json:"memory"`
	Disk   int64  `json:"disk"`
}

// Manager wraps limactl to manage Faultline sandbox microVMs on macOS (vz) and Linux (qemu).
type Manager struct {
	StateDir string
}

func NewManager() (*Manager, error) {
	stateDir, err := backend.StateDir()
	if err != nil {
		return nil, err
	}
	return &Manager{StateDir: stateDir}, nil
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
		ClockSkew:  true,
	}
}

func (m *Manager) Available(ctx context.Context) error {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		return fmt.Errorf("lima backend requires macOS or Linux (current OS: %s)", runtime.GOOS)
	}
	if _, err := exec.LookPath("limactl"); err != nil {
		return fmt.Errorf("limactl not found in PATH — install Lima (`brew install lima` on macOS or see https://lima-vm.io)")
	}
	return nil
}

// LimaInstanceName maps a sandbox name (e.g. "default") to its Lima instance name ("faultline-default").
func LimaInstanceName(sandbox string) string {
	if sandbox == "" {
		sandbox = backend.DefaultSandboxName
	}
	if strings.HasPrefix(sandbox, InstancePrefix) {
		return sandbox
	}
	return InstancePrefix + sandbox
}

// SandboxDir returns ~/.faultline/sandboxes/<sandbox>.
func (m *Manager) SandboxDir(sandbox string) string {
	if sandbox == "" {
		sandbox = backend.DefaultSandboxName
	}
	return filepath.Join(m.StateDir, "sandboxes", sandbox)
}

// HostSocketPath returns the forwarded Unix socket path on the host.
func (m *Manager) HostSocketPath(sandbox string) string {
	return filepath.Join(m.SandboxDir(sandbox), "agent.sock")
}

// GetInstance returns the Lima instance info if it exists, or nil if not found.
func (m *Manager) GetInstance(ctx context.Context, sandbox string) (*InstanceInfo, error) {
	target := LimaInstanceName(sandbox)
	cmd := exec.CommandContext(ctx, "limactl", "list", "--json", target)
	out, err := cmd.Output()
	if err != nil {
		return nil, nil
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" {
		return nil, nil
	}
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var info InstanceInfo
		if err := json.Unmarshal([]byte(line), &info); err == nil && info.Name == target {
			return &info, nil
		}
	}
	return nil, nil
}

// Info reports sandbox lifecycle status for the Backend interface.
func (m *Manager) Info(ctx context.Context, sandbox string) (*backend.SandboxInfo, error) {
	if sandbox == "" {
		sandbox = backend.DefaultSandboxName
	}
	inst, err := m.GetInstance(ctx, sandbox)
	if err != nil {
		return nil, err
	}
	info := &backend.SandboxInfo{
		Name:         sandbox,
		Backend:      BackendName,
		InstanceName: LimaInstanceName(sandbox),
		Status:       "NotCreated",
		Endpoint:     m.HostSocketPath(sandbox),
		Capabilities: m.Capabilities(),
	}
	if inst != nil {
		info.Status = inst.Status
	}
	return info, nil
}

// Client returns a JSON-RPC client connected to the forwarded Lima agent socket.
func (m *Manager) Client(ctx context.Context, sandbox string) (*protocol.Client, error) {
	return protocol.NewClient(m.HostSocketPath(sandbox)), nil
}

// TemplateParams returns OS-appropriate Lima VM and mount settings.
func TemplateParams(goos string, cfg backend.SandboxConfig, hostSocket string) map[string]any {
	vmType := "qemu"
	mountType := "9p"
	if goos == "darwin" {
		vmType = "vz"
		mountType = "virtiofs"
	}
	return map[string]any{
		"VMType":     vmType,
		"MountType":  mountType,
		"CPUs":       cfg.CPUs,
		"Memory":     cfg.Memory,
		"Disk":       cfg.Disk,
		"HostSocket": hostSocket,
	}
}

// FindTemplate locates templates/faultline-base.yaml.
func FindTemplate(explicitPath string) (string, error) {
	if explicitPath != "" {
		if _, err := os.Stat(explicitPath); err != nil {
			return "", fmt.Errorf("template not found at %s: %w", explicitPath, err)
		}
		return explicitPath, nil
	}
	var candidates []string
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, "templates", "faultline-base.yaml"))
	}
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(exeDir, "..", "templates", "faultline-base.yaml"),
			filepath.Join(exeDir, "templates", "faultline-base.yaml"),
		)
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", fmt.Errorf("could not locate templates/faultline-base.yaml (pass --template)")
}

// Up boots (or creates + boots) the sandbox microVM, deploys faultline-agent, and waits for health.
func (m *Manager) Up(ctx context.Context, cfg backend.SandboxConfig) (*protocol.HealthResult, error) {
	if err := m.Available(ctx); err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		cfg.Name = backend.DefaultSandboxName
	}
	if cfg.CPUs <= 0 {
		cfg.CPUs = 2
	}
	if cfg.Memory == "" {
		cfg.Memory = "2GiB"
	}
	if cfg.Disk == "" {
		cfg.Disk = "10GiB"
	}

	agentBin, err := backend.FindAgentBinary(cfg.AgentBinPath, runtime.GOARCH)
	if err != nil {
		return nil, err
	}

	sandboxDir := m.SandboxDir(cfg.Name)
	if err := os.MkdirAll(sandboxDir, 0o755); err != nil {
		return nil, fmt.Errorf("create sandbox dir: %w", err)
	}
	hostSocket := m.HostSocketPath(cfg.Name)
	instanceName := LimaInstanceName(cfg.Name)

	existing, err := m.GetInstance(ctx, cfg.Name)
	if err != nil {
		return nil, err
	}

	if existing == nil {
		tmplFile, err := FindTemplate(cfg.TemplatePath)
		if err != nil {
			return nil, err
		}
		renderedPath := filepath.Join(sandboxDir, "lima.yaml")
		params := TemplateParams(runtime.GOOS, cfg, hostSocket)
		if err := renderTemplate(tmplFile, renderedPath, params); err != nil {
			return nil, err
		}

		fmt.Printf("Creating and booting Lima microVM %q (%s, %d CPUs, %s RAM, %s disk)...\n",
			instanceName, params["VMType"], cfg.CPUs, cfg.Memory, cfg.Disk)
		if err := runStreaming(ctx, "limactl", "start", "--tty=false", "--name="+instanceName, renderedPath); err != nil {
			return nil, fmt.Errorf("limactl start failed: %w", err)
		}
	} else if existing.Status != "Running" {
		fmt.Printf("Starting existing Lima microVM %q...\n", instanceName)
		if err := runStreaming(ctx, "limactl", "start", "--tty=false", instanceName); err != nil {
			return nil, fmt.Errorf("limactl start failed: %w", err)
		}
	} else {
		fmt.Printf("Lima microVM %q is already running.\n", instanceName)
	}

	fmt.Printf("Deploying faultline-agent (%s) into %q...\n", filepath.Base(agentBin), instanceName)
	if err := m.deployAgent(ctx, instanceName, agentBin); err != nil {
		return nil, err
	}

	if err := backend.SaveMeta(backend.SandboxMeta{
		Name:     cfg.Name,
		Backend:  BackendName,
		Endpoint: hostSocket,
	}); err != nil {
		return nil, fmt.Errorf("save sandbox metadata: %w", err)
	}

	fmt.Printf("Waiting for faultline-agent socket at %s...\n", hostSocket)
	client := protocol.NewClient(hostSocket)
	return backend.WaitForAgent(ctx, client, 20*time.Second)
}

func (m *Manager) deployAgent(ctx context.Context, instanceName, agentBin string) error {
	remoteTmp := "/tmp/faultline-agent.new"
	if out, err := runCaptured(ctx, "limactl", "copy", agentBin, instanceName+":"+remoteTmp); err != nil {
		return fmt.Errorf("copy agent binary to VM: %w (%s)", err, out)
	}

	installCmd := `set -e
sudo systemctl stop faultline-agent 2>/dev/null || true
sudo install -m 0755 /tmp/faultline-agent.new /usr/local/bin/faultline-agent
rm -f /tmp/faultline-agent.new
sudo systemctl enable faultline-agent >/dev/null 2>&1 || true
sudo systemctl restart faultline-agent
`
	if out, err := runCaptured(ctx, "limactl", "shell", instanceName, "bash", "-c", installCmd); err != nil {
		return fmt.Errorf("install/start faultline-agent inside VM: %w (%s)", err, out)
	}
	return nil
}

// Down stops (and optionally deletes) the sandbox microVM.
func (m *Manager) Down(ctx context.Context, sandbox string, destroy bool) error {
	if err := m.Available(ctx); err != nil {
		return err
	}
	instanceName := LimaInstanceName(sandbox)
	existing, err := m.GetInstance(ctx, sandbox)
	if err != nil {
		return err
	}
	if existing == nil {
		fmt.Printf("Sandbox %q does not exist.\n", instanceName)
		if destroy {
			_ = os.RemoveAll(m.SandboxDir(sandbox))
		}
		return nil
	}

	if existing.Status == "Running" {
		client := protocol.NewClient(m.HostSocketPath(sandbox))
		_, _ = client.Reset(ctx)

		fmt.Printf("Stopping Lima microVM %q...\n", instanceName)
		if err := runStreaming(ctx, "limactl", "stop", instanceName); err != nil {
			return fmt.Errorf("limactl stop failed: %w", err)
		}
	}

	if destroy {
		fmt.Printf("Deleting Lima microVM %q...\n", instanceName)
		if err := runStreaming(ctx, "limactl", "delete", "--force", instanceName); err != nil {
			return fmt.Errorf("limactl delete failed: %w", err)
		}
		_ = os.RemoveAll(m.SandboxDir(sandbox))
	}
	return nil
}

// Exec runs a command inside the sandbox microVM, streaming stdin/stdout/stderr.
func (m *Manager) Exec(ctx context.Context, sandbox string, args []string) error {
	if err := m.Available(ctx); err != nil {
		return err
	}
	instanceName := LimaInstanceName(sandbox)
	cmdArgs := append([]string{"shell", instanceName, "--"}, args...)
	cmd := exec.CommandContext(ctx, "limactl", cmdArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func renderTemplate(srcPath, dstPath string, data map[string]any) error {
	raw, err := os.ReadFile(srcPath)
	if err != nil {
		return fmt.Errorf("read template %s: %w", srcPath, err)
	}
	tmpl, err := template.New("lima").Parse(string(raw))
	if err != nil {
		return fmt.Errorf("parse template %s: %w", srcPath, err)
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return fmt.Errorf("render template %s: %w", srcPath, err)
	}
	return os.WriteFile(dstPath, buf.Bytes(), 0o644)
}

func runStreaming(ctx context.Context, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func runCaptured(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}
