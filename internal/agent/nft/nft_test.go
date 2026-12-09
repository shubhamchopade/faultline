package nft

import (
	"strings"
	"testing"

	"github.com/faultline-dev/faultline/internal/protocol"
)

func TestBuildRuleset_BlackholeAndReset(t *testing.T) {
	specs := []protocol.NetworkFaultSpec{
		{
			Action:     "blackhole",
			TargetCIDR: "1.1.1.1/32",
			Direction:  "both",
		},
		{
			Action:     "reset",
			TargetPort: 5432,
			Protocol:   "tcp",
		},
	}

	rules, err := BuildRuleset(specs)
	if err != nil {
		t.Fatalf("BuildRuleset failed: %v", err)
	}

	required := []string{
		"table inet faultline",
		`oifname "lo" accept`,
		"tcp sport 22 accept",
		"tcp dport 22 accept",
		"ip daddr 1.1.1.1/32 drop",
		"ip saddr 1.1.1.1/32 drop",
		"tcp dport 5432 reject with tcp reset",
	}
	for _, r := range required {
		if !strings.Contains(rules, r) {
			t.Errorf("ruleset missing %q:\n%s", r, rules)
		}
	}
}

func TestBuildRuleset_InvalidResetProtocol(t *testing.T) {
	_, err := BuildRuleset([]protocol.NetworkFaultSpec{
		{Action: "reset", Protocol: "udp"},
	})
	if err == nil {
		t.Fatal("expected error when using tcp reset with udp protocol")
	}
}
