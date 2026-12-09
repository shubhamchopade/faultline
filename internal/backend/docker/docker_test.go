package docker

import (
	"slices"
	"testing"

	"github.com/faultline-dev/faultline/internal/backend"
)

func TestContainerName(t *testing.T) {
	if got := ContainerName(""); got != "faultline-default" {
		t.Fatalf("got %q", got)
	}
	if got := ContainerName("ci"); got != "faultline-ci" {
		t.Fatalf("got %q", got)
	}
	if got := ContainerName("faultline-ci"); got != "faultline-ci" {
		t.Fatalf("got %q", got)
	}
}

func TestNormalizeMemoryAndArch(t *testing.T) {
	if got := NormalizeMemory("2GiB"); got != "2g" {
		t.Fatalf("got %q, want 2g", got)
	}
	if got := NormalizeMemory("512MiB"); got != "512m" {
		t.Fatalf("got %q, want 512m", got)
	}
	if got := NormalizeArch("aarch64"); got != "arm64" {
		t.Fatalf("got %q, want arm64", got)
	}
	if got := NormalizeArch("x86_64"); got != "amd64" {
		t.Fatalf("got %q, want amd64", got)
	}
}

func TestParsePublishedPort(t *testing.T) {
	ep, err := ParsePublishedPort("127.0.0.1:54321\n[::]:54321\n")
	if err != nil || ep != "127.0.0.1:54321" {
		t.Fatalf("got %q err=%v", ep, err)
	}
	if _, err := ParsePublishedPort("invalid"); err == nil {
		t.Fatalf("expected error on invalid port output")
	}
}

func TestBuildRunArgs(t *testing.T) {
	args := BuildRunArgs("faultline-test", backend.SandboxConfig{
		Name:   "test",
		CPUs:   2,
		Memory: "2GiB",
	})
	for _, want := range []string{"--cap-add", "NET_ADMIN", "SYS_ADMIN", "--cpus", "2", "--memory", "2g", DefaultImage} {
		if !slices.Contains(args, want) {
			t.Fatalf("missing %q in %v", want, args)
		}
	}
}
