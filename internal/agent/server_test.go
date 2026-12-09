package agent

import (
	"testing"
)

func TestParseListenAddr(t *testing.T) {
	tests := []struct {
		raw     string
		wantNet string
		wantAdr string
	}{
		{"/run/faultline/agent.sock", "unix", "/run/faultline/agent.sock"},
		{"unix:///tmp/test.sock", "unix", "/tmp/test.sock"},
		{"tcp://0.0.0.0:7434", "tcp", "0.0.0.0:7434"},
	}
	for _, tc := range tests {
		netw, addr := ParseListenAddr(tc.raw)
		if netw != tc.wantNet || addr != tc.wantAdr {
			t.Fatalf("ParseListenAddr(%q) = (%q, %q), want (%q, %q)", tc.raw, netw, addr, tc.wantNet, tc.wantAdr)
		}
	}
}
