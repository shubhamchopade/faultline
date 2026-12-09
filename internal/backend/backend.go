package backend

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/faultline-dev/faultline/internal/protocol"
)

const (
	DefaultSandboxName = "default"
	BackendAuto        = "auto"
)

// Capabilities declares which chaos primitives a backend supports.
type Capabilities struct {
	Netem      bool `json:"netem"`
	NFTables   bool `json:"nftables"`
	DNS        bool `json:"dns"`
	DiskENOSPC bool `json:"disk_enospc"`
	CgroupsV2  bool `json:"cgroups_v2"`
	Pcap       bool `json:"pcap"`
	ClockSkew  bool `json:"clock_skew"`
}

// List returns human-readable names of supported capabilities.
func (c Capabilities) List() []string {
	var out []string
	if c.Netem {
		out = append(out, "tc-netem")
	}
	if c.NFTables {
		out = append(out, "nftables")
	}
	if c.DNS {
		out = append(out, "dns")
	}
	if c.DiskENOSPC {
		out = append(out, "disk-enospc")
	}
	if c.CgroupsV2 {
		out = append(out, "cgroups-v2")
	}
	if c.Pcap {
		out = append(out, "pcap")
	}
	if c.ClockSkew {
		out = append(out, "clock-skew")
	}
	return out
}

// SandboxConfig configures sandbox creation across any backend.
type SandboxConfig struct {
	Name         string
	CPUs         int
	Memory       string
	Disk         string
	TemplatePath string // Lima template override
	AgentBinPath string // Explicit Linux faultline-agent binary path
	Image        string // Docker/Podman image override
	Subnet       string // Native Linux netns CIDR override
}

// SandboxInfo summarizes a sandbox's lifecycle state from a backend.
type SandboxInfo struct {
	Name         string       `json:"name"`
	Backend      string       `json:"backend"`
	InstanceName string       `json:"instance_name"`
	Status       string       `json:"status"` // "Running", "Stopped", "NotCreated"
	Endpoint     string       `json:"endpoint,omitempty"`
	Capabilities Capabilities `json:"capabilities"`
}

// SandboxMeta is persisted at ~/.faultline/sandboxes/<name>/meta.json so
// follow-up CLI commands know which backend owns a given sandbox.
type SandboxMeta struct {
	Name      string    `json:"name"`
	Backend   string    `json:"backend"`
	Endpoint  string    `json:"endpoint,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// Backend abstracts sandbox lifecycle and agent transport across Lima, Docker, Native Linux, and SSH.
type Backend interface {
	Name() string
	Available(ctx context.Context) error
	Capabilities() Capabilities
	Up(ctx context.Context, cfg SandboxConfig) (*protocol.HealthResult, error)
	Down(ctx context.Context, sandbox string, destroy bool) error
	Info(ctx context.Context, sandbox string) (*SandboxInfo, error)
	Exec(ctx context.Context, sandbox string, args []string) error
	Client(ctx context.Context, sandbox string) (*protocol.Client, error)
}

// Factory creates a Backend instance.
type Factory func() (Backend, error)

var (
	regMu    sync.RWMutex
	registry = map[string]Factory{}
)

// Register adds a backend factory to the global registry.
func Register(name string, f Factory) {
	regMu.Lock()
	defer regMu.Unlock()
	registry[strings.ToLower(name)] = f
}

// RegisteredNames returns all registered backend names sorted alphabetically.
func RegisteredNames() []string {
	regMu.RLock()
	defer regMu.RUnlock()
	names := make([]string, 0, len(registry))
	for k := range registry {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// Get constructs a specific backend by name.
func Get(name string) (Backend, error) {
	regMu.RLock()
	f, ok := registry[strings.ToLower(name)]
	regMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unknown backend %q (available: %s)", name, strings.Join(RegisteredNames(), ", "))
	}
	return f()
}

// PreferredOrder returns the auto-detection priority for a given GOOS.
func PreferredOrder(goos string) []string {
	switch goos {
	case "linux":
		return []string{"native", "docker", "lima"}
	case "darwin":
		return []string{"lima", "docker"}
	case "windows":
		return []string{"docker"}
	default:
		return []string{"docker", "lima", "native"}
	}
}

// Resolve picks the requested backend, or auto-detects using saved sandbox metadata first
// and OS-specific fallback order second.
func Resolve(ctx context.Context, requested, sandboxName string) (Backend, error) {
	if sandboxName == "" {
		sandboxName = DefaultSandboxName
	}
	requested = strings.TrimSpace(strings.ToLower(requested))
	if requested != "" && requested != BackendAuto {
		b, err := Get(requested)
		if err != nil {
			return nil, err
		}
		if err := b.Available(ctx); err != nil {
			return nil, fmt.Errorf("backend %q is not available: %w", requested, err)
		}
		return b, nil
	}

	// If this sandbox already has saved metadata, stick to its backend.
	if meta, err := LoadMeta(sandboxName); err == nil && meta != nil && meta.Backend != "" {
		if b, err := Get(meta.Backend); err == nil {
			if err := b.Available(ctx); err == nil {
				return b, nil
			}
		}
	}

	return resolveForOS(ctx, runtime.GOOS)
}

func resolveForOS(ctx context.Context, goos string) (Backend, error) {
	order := PreferredOrder(goos)
	var reasons []string
	for _, name := range order {
		b, err := Get(name)
		if err != nil {
			continue
		}
		if err := b.Available(ctx); err != nil {
			reasons = append(reasons, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		return b, nil
	}
	if len(reasons) == 0 {
		return nil, fmt.Errorf("no sandbox backends are registered")
	}
	return nil, fmt.Errorf("no available sandbox backend found for %s (%s)", goos, strings.Join(reasons, "; "))
}

// StateDir returns ~/.faultline (overridable via FAULTLINE_STATE_DIR for tests).
func StateDir() (string, error) {
	if override := os.Getenv("FAULTLINE_STATE_DIR"); override != "" {
		return override, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home dir: %w", err)
	}
	return filepath.Join(home, ".faultline"), nil
}

// SandboxDir returns ~/.faultline/sandboxes/<sandbox>.
func SandboxDir(sandbox string) (string, error) {
	if sandbox == "" {
		sandbox = DefaultSandboxName
	}
	base, err := StateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "sandboxes", sandbox), nil
}

// SaveMeta persists sandbox backend ownership metadata.
func SaveMeta(meta SandboxMeta) error {
	if meta.Name == "" {
		meta.Name = DefaultSandboxName
	}
	if meta.CreatedAt.IsZero() {
		meta.CreatedAt = time.Now().UTC()
	}
	dir, err := SandboxDir(meta.Name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create sandbox dir: %w", err)
	}
	raw, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "meta.json"), raw, 0o644)
}

// LoadMeta reads persisted sandbox metadata if present.
func LoadMeta(sandbox string) (*SandboxMeta, error) {
	dir, err := SandboxDir(sandbox)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if err != nil {
		return nil, err
	}
	var meta SandboxMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return nil, err
	}
	return &meta, nil
}

// RemoveMeta deletes persisted sandbox metadata.
func RemoveMeta(sandbox string) error {
	dir, err := SandboxDir(sandbox)
	if err != nil {
		return err
	}
	err = os.Remove(filepath.Join(dir, "meta.json"))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// FindAgentBinary locates the cross-compiled static Linux faultline-agent binary.
func FindAgentBinary(explicitPath, targetArch string) (string, error) {
	if explicitPath != "" {
		if _, err := os.Stat(explicitPath); err != nil {
			return "", fmt.Errorf("agent binary not found at %s: %w", explicitPath, err)
		}
		return explicitPath, nil
	}

	arch := targetArch
	if arch == "" {
		arch = runtime.GOARCH
	}
	if arch != "arm64" && arch != "amd64" {
		arch = "amd64"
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
	if stateDir, err := StateDir(); err == nil {
		candidates = append(candidates, filepath.Join(stateDir, "bin", binName))
	}

	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", fmt.Errorf("could not locate %s (build it with `make agent` or `make agent-amd64`, or pass --agent-bin)", binName)
}

// WaitForAgent polls the agent's health RPC until it succeeds or times out.
func WaitForAgent(ctx context.Context, client *protocol.Client, timeout time.Duration) (*protocol.HealthResult, error) {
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
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(350 * time.Millisecond):
		}
	}
	return nil, fmt.Errorf("timed out waiting for faultline-agent health: %w", lastErr)
}
