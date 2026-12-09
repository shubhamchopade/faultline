package cgroup

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/faultline-dev/faultline/internal/protocol"
)

const (
	DefaultRoot   = "/sys/fs/cgroup"
	DefaultTarget = "faultline"
)

// Driver manages cgroups v2 CPU, memory, and I/O limits.
type Driver struct {
	rootDir string

	mu      sync.Mutex
	touched map[string]struct{}
}

func NewDriver(rootDir string) *Driver {
	if rootDir == "" {
		rootDir = DefaultRoot
	}
	return &Driver{
		rootDir: rootDir,
		touched: make(map[string]struct{}),
	}
}

// ParseCPUQuota converts "25%" to "25000 100000" or passes through explicit "<quota> <period>".
func ParseCPUQuota(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if strings.HasSuffix(s, "%") {
		pct, err := strconv.ParseFloat(strings.TrimSuffix(s, "%"), 64)
		if err != nil || pct <= 0 || pct > 10000 {
			return "", fmt.Errorf("invalid cpu_quota percentage %q", raw)
		}
		quota := int64(pct * 1000) // period = 100000us (100ms)
		return fmt.Sprintf("%d 100000", quota), nil
	}
	fields := strings.Fields(s)
	if len(fields) == 2 {
		return s, nil
	}
	return "", fmt.Errorf("invalid cpu_quota %q (use e.g. '25%%' or '25000 100000')", raw)
}

// ParseMemoryLimit converts "128M", "256MiB", "1G", or raw bytes to a cgroup v2 memory.max value.
func ParseMemoryLimit(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.EqualFold(s, "max") {
		return s, nil
	}
	lower := strings.ToLower(s)
	mult := int64(1)
	switch {
	case strings.HasSuffix(lower, "gib"):
		mult = 1024 * 1024 * 1024
		lower = strings.TrimSuffix(lower, "gib")
	case strings.HasSuffix(lower, "mib"):
		mult = 1024 * 1024
		lower = strings.TrimSuffix(lower, "mib")
	case strings.HasSuffix(lower, "kib"):
		mult = 1024
		lower = strings.TrimSuffix(lower, "kib")
	case strings.HasSuffix(lower, "gb") || strings.HasSuffix(lower, "g"):
		mult = 1024 * 1024 * 1024
		lower = strings.TrimRight(lower, "gb")
	case strings.HasSuffix(lower, "mb") || strings.HasSuffix(lower, "m"):
		mult = 1024 * 1024
		lower = strings.TrimRight(lower, "mb")
	case strings.HasSuffix(lower, "kb") || strings.HasSuffix(lower, "k"):
		mult = 1024
		lower = strings.TrimRight(lower, "kb")
	}
	n, err := strconv.ParseInt(strings.TrimSpace(lower), 10, 64)
	if err != nil || n <= 0 {
		return "", fmt.Errorf("invalid memory_max %q", raw)
	}
	return strconv.FormatInt(n*mult, 10), nil
}

// Apply writes cgroups v2 limits to the target cgroup directory.
func (d *Driver) Apply(spec protocol.CgroupFaultSpec) ([]string, error) {
	if spec.CPUQuota == "" && spec.MemoryMax == "" && spec.IOMax == "" {
		return nil, fmt.Errorf("specify at least one cgroup limit (cpu_quota, memory_max, or io_max)")
	}
	target := strings.Trim(strings.TrimSpace(spec.Target), "/")
	if target == "" {
		target = DefaultTarget
	}
	if strings.Contains(target, "..") {
		return nil, fmt.Errorf("invalid cgroup target %q", spec.Target)
	}

	dir := filepath.Join(d.rootDir, target)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create cgroup dir %s: %w", dir, err)
	}

	var ops []string
	if spec.CPUQuota != "" {
		val, err := ParseCPUQuota(spec.CPUQuota)
		if err != nil {
			return nil, err
		}
		p := filepath.Join(dir, "cpu.max")
		if err := os.WriteFile(p, []byte(val+"\n"), 0o644); err != nil {
			return ops, fmt.Errorf("write %s: %w", p, err)
		}
		ops = append(ops, fmt.Sprintf("echo %q > %s", val, p))
	}

	if spec.MemoryMax != "" {
		val, err := ParseMemoryLimit(spec.MemoryMax)
		if err != nil {
			return nil, err
		}
		p := filepath.Join(dir, "memory.max")
		if err := os.WriteFile(p, []byte(val+"\n"), 0o644); err != nil {
			return ops, fmt.Errorf("write %s: %w", p, err)
		}
		ops = append(ops, fmt.Sprintf("echo %q > %s", val, p))
	}

	if spec.IOMax != "" {
		p := filepath.Join(dir, "io.max")
		if err := os.WriteFile(p, []byte(strings.TrimSpace(spec.IOMax)+"\n"), 0o644); err != nil {
			return ops, fmt.Errorf("write %s: %w", p, err)
		}
		ops = append(ops, fmt.Sprintf("echo %q > %s", spec.IOMax, p))
	}

	d.mu.Lock()
	d.touched[dir] = struct{}{}
	d.mu.Unlock()
	return ops, nil
}

// Clear resets cpu.max and memory.max back to "max" on all touched cgroups.
func (d *Driver) Clear() int {
	d.mu.Lock()
	defer d.mu.Unlock()

	cleared := len(d.touched)
	for dir := range d.touched {
		_ = os.WriteFile(filepath.Join(dir, "cpu.max"), []byte("max 100000\n"), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "memory.max"), []byte("max\n"), 0o644)
		delete(d.touched, dir)
	}
	return cleared
}
