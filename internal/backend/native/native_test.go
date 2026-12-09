package native

import (
	"context"
	"runtime"
	"strings"
	"testing"
)

func TestNamingAndVethLength(t *testing.T) {
	if got := NetnsName(""); got != "faultline-default" {
		t.Fatalf("got %q", got)
	}
	if got := NetnsName("ci-long-sandbox-name-12345"); got != "faultline-ci-long-sandbox-name-12345" {
		t.Fatalf("got %q", got)
	}
	// Linux IFNAMSIZ limit is 15 chars (excluding NUL).
	for _, name := range []string{"", "default", "a-very-long-sandbox-name-for-ci-pipeline"} {
		if h := HostVethName(name); len(h) > 15 {
			t.Fatalf("HostVethName(%q) = %q exceeds 15 chars", name, h)
		}
		if p := PeerVethName(name); len(p) > 15 {
			t.Fatalf("PeerVethName(%q) = %q exceeds 15 chars", name, p)
		}
	}
}

func TestDeriveSubnet(t *testing.T) {
	h1, s1, gw1 := DeriveSubnet("alpha", "")
	if !strings.HasSuffix(h1, ".1/30") || !strings.HasSuffix(s1, ".2/30") || !strings.HasSuffix(gw1, ".1") {
		t.Fatalf("unexpected subnet: %s %s %s", h1, s1, gw1)
	}

	h2, s2, gw2 := DeriveSubnet("alpha", "10.250.9.0/30")
	if h2 != "10.250.9.1/30" || s2 != "10.250.9.2/30" || gw2 != "10.250.9.1" {
		t.Fatalf("override failed: %s %s %s", h2, s2, gw2)
	}
}

func TestPlanSetupAndTeardown(t *testing.T) {
	setup := PlanSetup("ci", "10.210.5.0/30")
	if len(setup) != 10 {
		t.Fatalf("expected 10 setup commands, got %d", len(setup))
	}
	if strings.Join(setup[0], " ") != "ip netns add faultline-ci" {
		t.Fatalf("unexpected first command: %v", setup[0])
	}
	if strings.Join(setup[len(setup)-1], " ") != "ip netns exec faultline-ci ip route add default via 10.210.5.1" {
		t.Fatalf("unexpected last command: %v", setup[len(setup)-1])
	}

	td := PlanTeardown("ci")
	if len(td) != 2 || strings.Join(td[1], " ") != "ip netns del faultline-ci" {
		t.Fatalf("unexpected teardown: %v", td)
	}
}

func TestAvailableOnNonLinux(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("linux host")
	}
	m, err := NewManager()
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	if err := m.Available(context.Background()); err == nil {
		t.Fatalf("expected Available() error on %s", runtime.GOOS)
	}
}
