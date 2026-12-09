package pcap

import (
	"slices"
	"testing"
)

func TestBuildArgs(t *testing.T) {
	args := BuildArgs("eth0", "/tmp/out.pcap", "tcp port 443", 0)
	want := []string{"-i", "eth0", "-s", "262144", "-U", "-w", "/tmp/out.pcap", "tcp", "port", "443"}
	if !slices.Equal(args, want) {
		t.Fatalf("got %v, want %v", args, want)
	}
}

func TestStopWhenInactive(t *testing.T) {
	m := NewManager(t.TempDir())
	if _, err := m.Stop(); err == nil {
		t.Fatal("expected error stopping inactive capture")
	}
}
