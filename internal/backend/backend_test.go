package backend

import (
	"context"
	"errors"
	"testing"

	"github.com/faultline-dev/faultline/internal/protocol"
)

type fakeBackend struct {
	name      string
	availErr  error
	caps      Capabilities
}

func (f *fakeBackend) Name() string               { return f.name }
func (f *fakeBackend) Available(context.Context) error { return f.availErr }
func (f *fakeBackend) Capabilities() Capabilities { return f.caps }
func (f *fakeBackend) Up(context.Context, SandboxConfig) (*protocol.HealthResult, error) {
	return &protocol.HealthResult{OK: true}, nil
}
func (f *fakeBackend) Down(context.Context, string, bool) error { return nil }
func (f *fakeBackend) Info(context.Context, string) (*SandboxInfo, error) {
	return &SandboxInfo{Name: "default", Backend: f.name, Status: "Running", Capabilities: f.caps}, nil
}
func (f *fakeBackend) Exec(context.Context, string, []string) error { return nil }
func (f *fakeBackend) Client(context.Context, string) (*protocol.Client, error) {
	return protocol.NewClient("/tmp/fake.sock"), nil
}

func TestCapabilitiesList(t *testing.T) {
	caps := Capabilities{Netem: true, NFTables: true, DNS: true, Pcap: true}
	list := caps.List()
	want := []string{"tc-netem", "nftables", "dns", "pcap"}
	if len(list) != len(want) {
		t.Fatalf("got %v, want %v", list, want)
	}
	for i := range want {
		if list[i] != want[i] {
			t.Fatalf("idx %d: got %q, want %q", i, list[i], want[i])
		}
	}
}

func TestPreferredOrder(t *testing.T) {
	tests := map[string][]string{
		"linux":   {"native", "docker", "lima"},
		"darwin":  {"lima", "docker"},
		"windows": {"docker"},
	}
	for goos, want := range tests {
		got := PreferredOrder(goos)
		if len(got) != len(want) {
			t.Fatalf("%s: got %v, want %v", goos, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s[%d]: got %q, want %q", goos, i, got[i], want[i])
			}
		}
	}
}

func TestMetaSaveLoadRemoveAndResolve(t *testing.T) {
	t.Setenv("FAULTLINE_STATE_DIR", t.TempDir())

	// Backup and restore registry around test.
	regMu.Lock()
	orig := registry
	registry = map[string]Factory{
		"lima": func() (Backend, error) {
			return &fakeBackend{name: "lima", availErr: errors.New("not installed")}, nil
		},
		"docker": func() (Backend, error) {
			return &fakeBackend{name: "docker"}, nil
		},
		"native": func() (Backend, error) {
			return &fakeBackend{name: "native"}, nil
		},
	}
	regMu.Unlock()
	t.Cleanup(func() {
		regMu.Lock()
		registry = orig
		regMu.Unlock()
	})

	// Explicit selection works.
	b, err := Resolve(context.Background(), "docker", "test1")
	if err != nil || b.Name() != "docker" {
		t.Fatalf("explicit resolve failed: b=%v err=%v", b, err)
	}

	// Unavailable explicit backend errors clearly.
	if _, err := Resolve(context.Background(), "lima", "test1"); err == nil {
		t.Fatalf("expected error for unavailable lima backend")
	}

	// Saved metadata pins sandbox to its backend under auto.
	if err := SaveMeta(SandboxMeta{Name: "pinned", Backend: "docker", Endpoint: "tcp://127.0.0.1:9999"}); err != nil {
		t.Fatalf("SaveMeta: %v", err)
	}
	loaded, err := LoadMeta("pinned")
	if err != nil || loaded.Backend != "docker" {
		t.Fatalf("LoadMeta: got %+v err=%v", loaded, err)
	}
	b, err = Resolve(context.Background(), "auto", "pinned")
	if err != nil || b.Name() != "docker" {
		t.Fatalf("auto resolve with meta failed: b=%v err=%v", b, err)
	}

	// OS-specific resolution picks native on linux, docker fallback on darwin when lima unavailable.
	b, err = resolveForOS(context.Background(), "linux")
	if err != nil || b.Name() != "native" {
		t.Fatalf("linux resolve: got %v err=%v", b, err)
	}
	b, err = resolveForOS(context.Background(), "darwin")
	if err != nil || b.Name() != "docker" {
		t.Fatalf("darwin fallback resolve: got %v err=%v", b, err)
	}

	if err := RemoveMeta("pinned"); err != nil {
		t.Fatalf("RemoveMeta: %v", err)
	}
	if _, err := LoadMeta("pinned"); err == nil {
		t.Fatalf("expected error loading removed metadata")
	}
}
