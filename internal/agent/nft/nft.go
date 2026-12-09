package nft

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os/exec"
	"strings"

	"github.com/faultline-dev/faultline/internal/protocol"
)

const TableName = "faultline"

// Runner executes nft commands with optional stdin.
type Runner interface {
	RunStdin(ctx context.Context, stdin string, name string, args ...string) (string, error)
}

type ExecRunner struct{}

func (ExecRunner) RunStdin(ctx context.Context, stdin string, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return strings.TrimSpace(buf.String()), err
}

// Driver manages the isolated `table inet faultline` nftables ruleset.
type Driver struct {
	runner Runner
}

func NewDriver(runner Runner) *Driver {
	if runner == nil {
		runner = ExecRunner{}
	}
	return &Driver{runner: runner}
}

// IsNFTAction reports whether the spec requires an nftables rule (blackhole or reset).
func IsNFTAction(spec protocol.NetworkFaultSpec) bool {
	a := strings.ToLower(strings.TrimSpace(spec.Action))
	return a == "blackhole" || a == "drop" || a == "reset" || a == "tcp-reset"
}

// BuildRuleset renders an atomic nftables script for all active nft fault specs.
// Management traffic (loopback and SSH port 22) is always accepted first.
func BuildRuleset(specs []protocol.NetworkFaultSpec) (string, error) {
	var outRules []string
	var inRules []string

	for _, spec := range specs {
		if !IsNFTAction(spec) {
			continue
		}
		dir := strings.ToLower(strings.TrimSpace(spec.Direction))
		if dir == "" {
			dir = "egress"
		}
		if dir == "egress" || dir == "both" {
			rule, err := buildRule(spec, "egress")
			if err != nil {
				return "", err
			}
			outRules = append(outRules, rule)
		}
		if dir == "ingress" || dir == "both" {
			rule, err := buildRule(spec, "ingress")
			if err != nil {
				return "", err
			}
			inRules = append(inRules, rule)
		}
	}

	var b strings.Builder
	b.WriteString("add table inet faultline\n")
	b.WriteString("flush table inet faultline\n")
	b.WriteString("table inet faultline {\n")
	b.WriteString("    chain output {\n")
	b.WriteString("        type filter hook output priority 0; policy accept;\n")
	b.WriteString("        oifname \"lo\" accept\n")
	b.WriteString("        tcp sport 22 accept\n")
	b.WriteString("        tcp dport 22 accept\n")
	for _, r := range outRules {
		b.WriteString("        " + r + "\n")
	}
	b.WriteString("    }\n")
	b.WriteString("    chain input {\n")
	b.WriteString("        type filter hook input priority 0; policy accept;\n")
	b.WriteString("        iifname \"lo\" accept\n")
	b.WriteString("        tcp dport 22 accept\n")
	b.WriteString("        tcp sport 22 accept\n")
	for _, r := range inRules {
		b.WriteString("        " + r + "\n")
	}
	b.WriteString("    }\n")
	b.WriteString("}\n")
	return b.String(), nil
}

func buildRule(spec protocol.NetworkFaultSpec, direction string) (string, error) {
	var parts []string

	if spec.TargetCIDR != "" {
		addr, isV6, err := parseTargetAddr(spec.TargetCIDR)
		if err != nil {
			return "", err
		}
		family := "ip"
		if isV6 {
			family = "ip6"
		}
		field := "daddr"
		if direction == "ingress" {
			field = "saddr"
		}
		parts = append(parts, fmt.Sprintf("%s %s %s", family, field, addr))
	}

	action := strings.ToLower(strings.TrimSpace(spec.Action))
	proto := strings.ToLower(strings.TrimSpace(spec.Protocol))

	// TCP reset requires TCP packets.
	if action == "reset" || action == "tcp-reset" {
		if proto != "" && proto != "tcp" {
			return "", fmt.Errorf("action %q only supports protocol tcp (got %q)", spec.Action, spec.Protocol)
		}
		proto = "tcp"
	}

	if spec.TargetPort > 0 {
		if spec.TargetPort > 65535 {
			return "", fmt.Errorf("invalid target_port %d", spec.TargetPort)
		}
		if proto == "" || proto == "all" {
			proto = "tcp"
		}
		if proto != "tcp" && proto != "udp" {
			return "", fmt.Errorf("target_port requires tcp or udp protocol (got %q)", proto)
		}
		portField := "dport"
		if direction == "ingress" {
			portField = "sport"
		}
		parts = append(parts, fmt.Sprintf("%s %s %d", proto, portField, spec.TargetPort))
	} else if proto != "" && proto != "all" {
		switch proto {
		case "tcp", "udp", "icmp":
			parts = append(parts, fmt.Sprintf("meta l4proto %s", proto))
		default:
			return "", fmt.Errorf("unsupported protocol %q", spec.Protocol)
		}
	}

	switch action {
	case "blackhole", "drop":
		parts = append(parts, "drop")
	case "reset", "tcp-reset":
		parts = append(parts, "reject with tcp reset")
	default:
		return "", fmt.Errorf("unsupported nft action %q", spec.Action)
	}

	return strings.Join(parts, " "), nil
}

func parseTargetAddr(raw string) (string, bool, error) {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "/") {
		ip, ipnet, err := net.ParseCIDR(s)
		if err != nil {
			return "", false, fmt.Errorf("invalid target_cidr %q: %w", raw, err)
		}
		return ipnet.String(), ip.To4() == nil, nil
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return "", false, fmt.Errorf("invalid target IP %q", raw)
	}
	return ip.String(), ip.To4() == nil, nil
}

// Apply atomically loads the faultline nftables table with the given specs.
func (d *Driver) Apply(ctx context.Context, specs []protocol.NetworkFaultSpec) (string, error) {
	ruleset, err := BuildRuleset(specs)
	if err != nil {
		return "", err
	}
	out, err := d.runner.RunStdin(ctx, ruleset, "nft", "-f", "-")
	if err != nil {
		return ruleset, fmt.Errorf("nft apply failed: %w (%s)", err, out)
	}
	return ruleset, nil
}

// Clear atomically deletes `table inet faultline` if it exists.
func (d *Driver) Clear(ctx context.Context) (bool, error) {
	out, err := d.runner.RunStdin(ctx, "", "nft", "delete", "table", "inet", TableName)
	if err != nil {
		lower := strings.ToLower(out)
		if strings.Contains(lower, "no such file") || strings.Contains(lower, "does not exist") {
			return false, nil
		}
		return false, fmt.Errorf("nft delete table failed: %w (%s)", err, out)
	}
	return true, nil
}
