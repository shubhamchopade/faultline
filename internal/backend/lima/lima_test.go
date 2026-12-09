package lima

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/faultline-dev/faultline/internal/backend"
)

func TestLimaInstanceName(t *testing.T) {
	if got := LimaInstanceName(""); got != "faultline-default" {
		t.Fatalf("got %q", got)
	}
	if got := LimaInstanceName("dev"); got != "faultline-dev" {
		t.Fatalf("got %q", got)
	}
	if got := LimaInstanceName("faultline-dev"); got != "faultline-dev" {
		t.Fatalf("got %q", got)
	}
}

func TestTemplateParamsAndRender(t *testing.T) {
	cfg := backend.SandboxConfig{
		Name:   "test",
		CPUs:   4,
		Memory: "4GiB",
		Disk:   "20GiB",
	}

	darwinParams := TemplateParams("darwin", cfg, "/tmp/agent.sock")
	if darwinParams["VMType"] != "vz" || darwinParams["MountType"] != "virtiofs" {
		t.Fatalf("unexpected darwin params: %+v", darwinParams)
	}

	linuxParams := TemplateParams("linux", cfg, "/tmp/agent.sock")
	if linuxParams["VMType"] != "qemu" || linuxParams["MountType"] != "9p" {
		t.Fatalf("unexpected linux params: %+v", linuxParams)
	}

	tmplPath := filepath.Join("..", "..", "..", "templates", "faultline-base.yaml")
	outPath := filepath.Join(t.TempDir(), "lima.yaml")
	if err := renderTemplate(tmplPath, outPath, linuxParams); err != nil {
		t.Fatalf("renderTemplate: %v", err)
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read rendered: %v", err)
	}
	content := string(raw)
	for _, needle := range []string{`vmType: "qemu"`, `mountType: "9p"`, `cpus: 4`, `memory: "4GiB"`, `hostSocket: "/tmp/agent.sock"`} {
		if !strings.Contains(content, needle) {
			t.Fatalf("rendered template missing %q:\n%s", needle, content)
		}
	}
}
