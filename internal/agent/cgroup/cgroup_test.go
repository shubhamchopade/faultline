package cgroup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/faultline-dev/faultline/internal/protocol"
)

func TestParsers(t *testing.T) {
	if got, err := ParseCPUQuota("25%"); err != nil || got != "25000 100000" {
		t.Fatalf("ParseCPUQuota(25%%) = %q, %v", got, err)
	}
	if got, err := ParseCPUQuota("50000 100000"); err != nil || got != "50000 100000" {
		t.Fatalf("ParseCPUQuota(explicit) = %q, %v", got, err)
	}
	if _, err := ParseCPUQuota("bad"); err == nil {
		t.Fatal("expected error for invalid cpu quota")
	}

	if got, err := ParseMemoryLimit("128M"); err != nil || got != "134217728" {
		t.Fatalf("ParseMemoryLimit(128M) = %q, %v", got, err)
	}
	if got, err := ParseMemoryLimit("2GiB"); err != nil || got != "2147483648" {
		t.Fatalf("ParseMemoryLimit(2GiB) = %q, %v", got, err)
	}
}

func TestApplyAndClear(t *testing.T) {
	root := t.TempDir()
	d := NewDriver(root)

	ops, err := d.Apply(protocol.CgroupFaultSpec{
		Target:    "app-svc",
		CPUQuota:  "40%",
		MemoryMax: "64MiB",
		IOMax:     "8:0 rbps=1048576",
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if len(ops) != 3 {
		t.Fatalf("expected 3 ops, got %d", len(ops))
	}

	cpuRaw, _ := os.ReadFile(filepath.Join(root, "app-svc", "cpu.max"))
	if strings.TrimSpace(string(cpuRaw)) != "40000 100000" {
		t.Fatalf("cpu.max = %q", string(cpuRaw))
	}
	memRaw, _ := os.ReadFile(filepath.Join(root, "app-svc", "memory.max"))
	if strings.TrimSpace(string(memRaw)) != "67108864" {
		t.Fatalf("memory.max = %q", string(memRaw))
	}

	if cleared := d.Clear(); cleared != 1 {
		t.Fatalf("Clear = %d, want 1", cleared)
	}
	cpuRaw, _ = os.ReadFile(filepath.Join(root, "app-svc", "cpu.max"))
	if strings.TrimSpace(string(cpuRaw)) != "max 100000" {
		t.Fatalf("post-clear cpu.max = %q", string(cpuRaw))
	}
}
