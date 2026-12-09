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

	"github.com/faultline-dev/faultline/internal/protocol"
)

const (
	DefaultSandboxName = "default"
	InstancePrefix     = "faultline-"
)

// SandboxConfig configures a Faultline Lima microVM.
type SandboxConfig struct {
	Name   string
	CPUs   int
	Memory string
	Disk   string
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

// Manager wraps limactl to manage Faultline sandbox microVMs.
type Manager struct {
	StateDir string // Defaults to ~/.faultline
}

func NewManager() (*Manager, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("resolve home dir: %w", err)
	}
	return &Manager{
		StateDir: filepath.Join(home, ".faultline"),
	}, nil
}

// LimaInstanceName maps a sandbox name (e.g. "default") to its Lima instance name ("faultline-default").
func LimaInstanceName(sandbox string) string {
	if sandbox == "" {
		sandbox = DefaultSandboxName
	}
	if strings.HasPrefix(sandbox, InstancePrefix) {
		return sandbox
	}
	return InstancePrefix + sandbox
}

// SandboxDir returns ~/.faultline/sandboxes/<sandbox>.
func (m *Manager) SandboxDir(sandbox string) string {
	if sandbox == "" {
		sandbox = DefaultSandboxName
	}
	return filepath.Join(m.StateDir, "sandboxes", sandbox)
}

// HostSocketPath returns the forwarded Unix socket path on macOS.
func (m *Manager) HostSocketPath(sandbox string) string {
	return filepath.Join(m.SandboxDir(sandbox), "agent.sock")
}

// CheckLima verifies limactl is installed.
func (m *Manager) CheckLima(ctx context.Context) error {
	if _, err := exec.LookPath("limactl"); err != nil {
		return fmt.Errorf("limactl not found in PATH — install Lima with `brew install lima`")
	}
	return nil
}

// GetInstance returns the Lima instance info if it exists, or nil if not found.
func (m *Manager) GetInstance(ctx context.Context, sandbox string) (*InstanceInfo, error) {
	target := LimaInstanceName(sandbox)
	cmd := exec.CommandContext(ctx, "limactl", "list", "--json", target)
	out, err := cmd.Output()
	if err != nil {
		// limactl returns non-zero if instance doesn't exist.
		return nil, nil
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" {
		return nil, nil
	}
	// limactl list --json outputs newline-delimited JSON objects.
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

// FindAgentBinary locates the cross-compiled Linux faultline-agent binary.
func FindAgentBinary(explicitPath string) (string, error) {
	if explicitPath != "" {
		if _, err := os.Stat(explicitPath); err != nil {
			return "", fmt.Errorf("agent binary not found at %s: %w", explicitPath, err)
		}
		return explicitPath, nil
	}

	arch := runtime.GOARCH
	if arch != "arm64" && arch != "amd64" {
		arch = "arm64"
	}
	binName := fmt.Sprintf("faultline-agent-linux-%s", arch)

	var candidates []string
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates, filepath.Join(exeDir, binName))
	}
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, "bin", binName))
	}
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates, filepath.Join(home, ".faultline", "bin", binName))
	}

	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", fmt.Errorf("could not locate %s (build it with `make agent` or pass --agent-bin)", binName)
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
func (m *Manager) Up(ctx context.Context, cfg SandboxConfig, templatePath, agentBinPath string) (*protocol.HealthResult, error) {
	if err := m.CheckLima(ctx); err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		cfg.Name = DefaultSandboxName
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

	agentBin, err := FindAgentBinary(agentBinPath)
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
		tmplFile, err := FindTemplate(templatePath)
		if err != nil {
			return nil, err
		}
		renderedPath := filepath.Join(sandboxDir, "lima.yaml")
		if err := renderTemplate(tmplFile, renderedPath, map[string]any{
			"CPUs":       cfg.CPUs,
			"Memory":     cfg.Memory,
			"Disk":       cfg.Disk,
			"HostSocket": hostSocket,
		}); err != nil {
			return nil, err
		}

		fmt.Printf("Creating and booting Lima microVM %q (vz, %d CPUs, %s RAM, %s disk)...\n",
			instanceName, cfg.CPUs, cfg.Memory, cfg.Disk)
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

	// Deploy latest faultline-agent binary into the microVM and start its systemd service.
	fmt.Printf("Deploying faultline-agent (%s) into %q...\n", filepath.Base(agentBin), instanceName)
	if err := m.deployAgent(ctx, instanceName, agentBin); err != nil {
		return nil, err
	}

	// Wait for forwarded Unix socket to come up and respond to health RPC.
	fmt.Printf("Waiting for faultline-agent socket at %s...\n", hostSocket)
	client := protocol.NewClient(hostSocket)
	health, err := waitForAgent(ctx, client, 20*time.Second)
	if err != nil {
		return nil, err
	}
	return health, nil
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

func waitForAgent(ctx context.Context, client *protocol.Client, timeout time.Duration) (*protocol.HealthResult, error) {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		h, err := client.Health(ctx)
		if err == nil && h.OK {
			return h, nil
		}
		lastErr = err
		time.Sleep(350 * time.Millisecond)
	}
	return nil, fmt.Errorf("timed out waiting for faultline-agent health: %w", lastErr)
}

// Down stops (and optionally deletes) the sandbox microVM.
func (m *Manager) Down(ctx context.Context, sandbox string, destroy bool) error {
	if err := m.CheckLima(ctx); err != nil {
		return err
	}
	instanceName := LimaInstanceName(sandbox)
	existing, err := m.GetInstance(ctx, sandbox)
	if err != nil {
		return err
	}
	if existing == nil {
		fmt.Printf("Sandbox %q does not exist.\n", instanceName)
		return nil
	}

	if existing.Status == "Running" {
		// Best-effort atomic reset before shutting down.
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
	if err := m.CheckLima(ctx); err != nil {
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
