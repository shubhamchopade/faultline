package netem

import (
	"strings"
	"testing"

	"github.com/faultline-dev/faultline/internal/protocol"
)

func TestPlanApply_UnscopedWithSSHExclusion(t *testing.T) {
	spec := protocol.NetworkFaultSpec{
		Interface:       "eth0",
		Latency:         "200ms",
		Jitter:          "50ms",
		Distribution:    "normal",
		Loss:            10,
		LossCorrelation: 25,
		Bandwidth:       "512kbps",
	}
	cmds, err := PlanApply(spec)
	if err != nil {
		t.Fatalf("PlanApply failed: %v", err)
	}
	if len(cmds) != 5 {
		t.Fatalf("expected 5 commands, got %d", len(cmds))
	}

	// Verify prio root routes default to band 1 (1:2).
	if !strings.Contains(cmds[1].String(), "prio bands 3 priomap 1 1 1") {
		t.Errorf("unexpected prio root cmd: %s", cmds[1].String())
	}
	// Verify SSH sport/dport 22 bypass to 1:1.
	if !strings.Contains(cmds[2].String(), "sport 22 0xffff flowid 1:1") {
		t.Errorf("missing SSH sport bypass: %s", cmds[2].String())
	}
	if !strings.Contains(cmds[3].String(), "dport 22 0xffff flowid 1:1") {
		t.Errorf("missing SSH dport bypass: %s", cmds[3].String())
	}
	// Verify netem arguments including normalized rate.
	gotNetem := cmds[4].String()
	wantParts := []string{
		"parent 1:2 handle 20: netem",
		"delay 200ms 50ms distribution normal",
		"loss 10% 25%",
		"rate 512kbit",
	}
	for _, p := range wantParts {
		if !strings.Contains(gotNetem, p) {
			t.Errorf("netem cmd %q missing %q", gotNetem, p)
		}
	}
}

func TestPlanApply_ScopedTargetCIDRAndPort(t *testing.T) {
	spec := protocol.NetworkFaultSpec{
		Interface:  "eth0",
		Latency:    "150ms",
		TargetCIDR: "1.1.1.1",
		TargetPort: 443,
		Protocol:   "tcp",
	}
	cmds, err := PlanApply(spec)
	if err != nil {
		t.Fatalf("PlanApply failed: %v", err)
	}
	if len(cmds) != 6 {
		t.Fatalf("expected 6 commands, got %d", len(cmds))
	}
	// Scoped mode must default priomap to 0 (unfaulted 1:1).
	if !strings.Contains(cmds[1].String(), "priomap 0 0 0") {
		t.Errorf("expected scoped priomap 0s, got: %s", cmds[1].String())
	}
	// Target filter should match 1.1.1.1/32 tcp dport 443 -> 1:2.
	filterCmd := cmds[4].String()
	if !strings.Contains(filterCmd, "match ip dst 1.1.1.1/32") ||
		!strings.Contains(filterCmd, "match ip dport 443 0xffff") ||
		!strings.Contains(filterCmd, "flowid 1:2") {
		t.Errorf("unexpected target filter: %s", filterCmd)
	}
}

func TestValidateSpec_Errors(t *testing.T) {
	cases := []protocol.NetworkFaultSpec{
		{Interface: "eth0; rm -rf /", Latency: "100ms"},
		{Interface: "eth0", Jitter: "20ms"}, // jitter without latency
		{Interface: "eth0", Reorder: 5},     // reorder without latency
		{Interface: "eth0", Loss: 150},
		{Interface: "eth0", Latency: "100ms", Bandwidth: "fast"},
	}
	for _, tc := range cases {
		if err := ValidateSpec(tc); err == nil {
			t.Errorf("expected validation error for %+v", tc)
		}
	}
}
