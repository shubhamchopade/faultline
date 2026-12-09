package docker

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/faultline-dev/faultline/internal/backend"
	"github.com/faultline-dev/faultline/internal/protocol"
)

const (
	BackendName    = "docker"
	DefaultImage   = "ubuntu:24.04"
	AgentPort      = "7434"
	ContainerPref  = "faultline-"
)

func init() {
	backend.Register(BackendName, func() (backend.Backend, error) {
		return NewManager(), nil
	})
}

// Manager runs Faultline sandboxes inside Docker or Podman containers.
type Manager struct {
	runtimeBin string
}

func NewManager() *Manager {
	return &Manager{runtimeBin: detectRuntime()}
}

func detectRuntime() string {
	if env := strings.TrimSpace(os.Getenv("FAULTLINE_CONTAINER_RUNTIME")); env != "" {
		return env
	}
	if _, err := exec.LookPath("docker"); err == nil {
		return "docker"
	}
	if _, err := exec.LookPath("podman"); err == nil {
		return "podman"
	}
	return "docker"
}

func (m *Manager) Name() string {
	return BackendName
}

func (m *Manager) Capabilities() backend.Capabilities {
	return backend.Capabilities{
		Netem:      true,
		NFTables:   true,
		DNS:        true,
		DiskENOSPC: false, // Loopback ext4 mount requires full VM or privileged mount namespace
		CgroupsV2:  true,
		Pcap:       true,
		ClockSkew:  false,
	}
}

func (m *Manager) Available(ctx context.Context) error {
	if _, err := exec.LookPath(m.runtimeBin); err != nil {
		return fmt.Errorf("%s not found in PATH (install Docker, Podman, Colima, or OrbStack)", m.runtimeBin)
	}
	cmd := exec.CommandContext(ctx, m.runtimeBin, "info", "--format", "{{.OSType}}")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s daemon not reachable: %v (%s)", m.runtimeBin, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// ContainerName maps a sandbox name to its container name.
func ContainerName(sandbox string) string {
	if sandbox == "" {
		sandbox = backend.DefaultSandboxName
	}
	if strings.HasPrefix(sandbox, ContainerPref) {
		return sandbox
	}
	return ContainerPref + sandbox
}

// NormalizeMemory converts Lima-style memory strings (e.g. "2GiB", "512MiB") to Docker flags ("2g", "512m").
func NormalizeMemory(mem string) string {
	s := strings.TrimSpace(strings.ToLower(mem))
	s = strings.ReplaceAll(s, "gib", "g")
	s = strings.ReplaceAll(s, "mib", "m")
	s = strings.ReplaceAll(s, "kib", "k")
	s = strings.ReplaceAll(s, "gb", "g")
	s = strings.ReplaceAll(s, "mb", "m")
	s = strings.ReplaceAll(s, "kb", "k")
	return s
}

// NormalizeArch converts `uname -m` output to Go GOARCH values.
func NormalizeArch(unameM string) string {
	switch strings.TrimSpace(strings.ToLower(unameM)) {
	case "aarch64", "arm64":
		return "arm64"
	case "x86_64", "amd64":
		return "amd64"
	default:
		return "amd64"
	}
}

// ParsePublishedPort extracts "127.0.0.1:<port>" from `docker port` output.
func ParsePublishedPort(raw string) (string, error) {
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Prefer IPv4 loopback entry if present.
		idx := strings.LastIndex(line, ":")
		if idx < 0 || idx+1 >= len(line) {
			continue
		}
		port := line[idx+1:]
		if _, err := strconv.Atoi(port); err == nil {
			return "127.0.0.1:" + port, nil
		}
	}
	return "", fmt.Errorf("could not parse published port from %q", raw)
}

// BuildRunArgs builds the `docker run` arguments for creating a sandbox container.
func BuildRunArgs(containerName string, cfg backend.SandboxConfig) []string {
	image := cfg.Image
	if image == "" {
		image = DefaultImage
	}
	args := []string{
		"run", "-d",
		"--name", containerName,
		"--hostname", containerName,
		"--label", "faultline.managed=true",
		"--label", "faultline.sandbox=" + cfg.Name,
		"--cap-add", "NET_ADMIN",
		"--cap-add", "SYS_ADMIN",
		"--publish", "127.0.0.1:0:" + AgentPort,
	}
	if cfg.CPUs > 0 {
		args = append(args, "--cpus", strconv.Itoa(cfg.CPUs))
	}
	if mem := NormalizeMemory(cfg.Memory); mem != "" {
		args = append(args, "--memory", mem)
	}
	args = append(args, image, "sleep", "infinity")
	return args
}

func (m *Manager) inspectStatus(ctx context.Context, containerName string) string {
	cmd := exec.CommandContext(ctx, m.runtimeBin, "inspect", "--format", "{{.State.Status}}", containerName)
	out, err := cmd.Output()
	if err != nil {
		return "NotCreated"
	}
	switch strings.TrimSpace(string(out)) {
	case "running":
		return "Running"
	case "exited", "created", "paused", "dead":
		return "Stopped"
	default:
		return strings.TrimSpace(string(out))
	}
}

func (m *Manager) publishedEndpoint(ctx context.Context, containerName string) (string, error) {
	cmd := exec.CommandContext(ctx, m.runtimeBin, "port", containerName, AgentPort+"/tcp")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("query published port for %s: %w (%s)", containerName, err, strings.TrimSpace(string(out)))
	}
	return ParsePublishedPort(string(out))
}

func (m *Manager) Info(ctx context.Context, sandbox string) (*backend.SandboxInfo, error) {
	if sandbox == "" {
		sandbox = backend.DefaultSandboxName
	}
	cname := ContainerName(sandbox)
	st := m.inspectStatus(ctx, cname)
	endpoint := ""
	if st == "Running" {
		if ep, err := m.publishedEndpoint(ctx, cname); err == nil {
			endpoint = "tcp://" + ep
		}
	}
	return &backend.SandboxInfo{
		Name:         sandbox,
		Backend:      BackendName,
		InstanceName: cname,
		Status:       st,
		Endpoint:     endpoint,
		Capabilities: m.Capabilities(),
	}, nil
}

func (m *Manager) Client(ctx context.Context, sandbox string) (*protocol.Client, error) {
	cname := ContainerName(sandbox)
	ep, err := m.publishedEndpoint(ctx, cname)
	if err != nil {
		if meta, mErr := backend.LoadMeta(sandbox); mErr == nil && meta != nil && strings.HasPrefix(meta.Endpoint, "tcp://") {
			ep = strings.TrimPrefix(meta.Endpoint, "tcp://")
		} else {
			return nil, err
		}
	}
	return protocol.NewClientFromAddr("tcp", ep), nil
}

func (m *Manager) Up(ctx context.Context, cfg backend.SandboxConfig) (*protocol.HealthResult, error) {
	if err := m.Available(ctx); err != nil {
		return nil, err
	}
	if cfg.Name == "" {
		cfg.Name = backend.DefaultSandboxName
	}
	if cfg.Image == "" {
		cfg.Image = DefaultImage
	}

	cname := ContainerName(cfg.Name)
	st := m.inspectStatus(ctx, cname)

	switch st {
	case "NotCreated":
		fmt.Printf("Creating %s sandbox container %q (image=%s)...\n", m.runtimeBin, cname, cfg.Image)
		args := BuildRunArgs(cname, cfg)
		if out, err := runCaptured(ctx, m.runtimeBin, args...); err != nil {
			return nil, fmt.Errorf("%s run failed: %w (%s)", m.runtimeBin, err, out)
		}
	case "Stopped":
		fmt.Printf("Starting existing %s sandbox container %q...\n", m.runtimeBin, cname)
		if out, err := runCaptured(ctx, m.runtimeBin, "start", cname); err != nil {
			return nil, fmt.Errorf("%s start failed: %w (%s)", m.runtimeBin, err, out)
		}
	case "Running":
		fmt.Printf("Sandbox container %q is already running.\n", cname)
	}

	// Ensure chaos networking tools exist inside the container.
	provisionScript := `set -e
if ! command -v tc >/dev/null 2>&1 || ! command -v nft >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends iproute2 nftables tcpdump iputils-ping curl ca-certificates >/dev/null
fi
mkdir -p /run/faultline /usr/local/bin
`
	fmt.Printf("Provisioning chaos tools in %q...\n", cname)
	if out, err := runCaptured(ctx, m.runtimeBin, "exec", cname, "sh", "-c", provisionScript); err != nil {
		return nil, fmt.Errorf("provision container tools: %w (%s)", err, out)
	}

	// Detect container architecture and deploy matching static Linux faultline-agent.
	archOut, err := runCaptured(ctx, m.runtimeBin, "exec", cname, "uname", "-m")
	if err != nil {
		return nil, fmt.Errorf("detect container arch: %w (%s)", err, archOut)
	}
	targetArch := NormalizeArch(archOut)
	agentBin, err := backend.FindAgentBinary(cfg.AgentBinPath, targetArch)
	if err != nil {
		return nil, err
	}

	fmt.Printf("Deploying faultline-agent (%s) into %q...\n", filepath.Base(agentBin), cname)
	if out, err := runCaptured(ctx, m.runtimeBin, "cp", agentBin, cname+":/usr/local/bin/faultline-agent"); err != nil {
		return nil, fmt.Errorf("copy agent into container: %w (%s)", err, out)
	}

	startAgentScript := `set -e
chmod 0755 /usr/local/bin/faultline-agent
if [ -f /run/faultline/agent.pid ]; then
  kill "$(cat /run/faultline/agent.pid)" 2>/dev/null || true
  rm -f /run/faultline/agent.pid
fi
nohup /usr/local/bin/faultline-agent --listen tcp://0.0.0.0:` + AgentPort + ` >/run/faultline/agent.log 2>&1 &
echo $! >/run/faultline/agent.pid
`
	if out, err := runCaptured(ctx, m.runtimeBin, "exec", cname, "sh", "-c", startAgentScript); err != nil {
		return nil, fmt.Errorf("start faultline-agent in container: %w (%s)", err, out)
	}

	ep, err := m.publishedEndpoint(ctx, cname)
	if err != nil {
		return nil, err
	}
	if err := backend.SaveMeta(backend.SandboxMeta{
		Name:     cfg.Name,
		Backend:  BackendName,
		Endpoint: "tcp://" + ep,
	}); err != nil {
		return nil, fmt.Errorf("save sandbox metadata: %w", err)
	}

	fmt.Printf("Waiting for faultline-agent at tcp://%s...\n", ep)
	client := protocol.NewClientFromAddr("tcp", ep)
	return backend.WaitForAgent(ctx, client, 20*time.Second)
}

func (m *Manager) Down(ctx context.Context, sandbox string, destroy bool) error {
	if err := m.Available(ctx); err != nil {
		return err
	}
	cname := ContainerName(sandbox)
	st := m.inspectStatus(ctx, cname)
	if st == "NotCreated" {
		fmt.Printf("Sandbox container %q does not exist.\n", cname)
		return nil
	}

	if st == "Running" {
		if client, err := m.Client(ctx, sandbox); err == nil {
			_, _ = client.Reset(ctx)
		}
		fmt.Printf("Stopping sandbox container %q...\n", cname)
		if out, err := runCaptured(ctx, m.runtimeBin, "stop", cname); err != nil {
			return fmt.Errorf("%s stop failed: %w (%s)", m.runtimeBin, err, out)
		}
	}

	if destroy {
		fmt.Printf("Removing sandbox container %q...\n", cname)
		if out, err := runCaptured(ctx, m.runtimeBin, "rm", "-f", cname); err != nil {
			return fmt.Errorf("%s rm failed: %w (%s)", m.runtimeBin, err, out)
		}
	}
	return nil
}

func (m *Manager) Exec(ctx context.Context, sandbox string, args []string) error {
	if err := m.Available(ctx); err != nil {
		return err
	}
	cname := ContainerName(sandbox)
	cmdArgs := append([]string{"exec", "-i", cname}, args...)
	cmd := exec.CommandContext(ctx, m.runtimeBin, cmdArgs...)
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
