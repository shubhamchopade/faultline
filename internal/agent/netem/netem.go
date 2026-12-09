package netem

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/faultline-dev/faultline/internal/protocol"
)

var validIfaceRe = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)
var validRateRe = regexp.MustCompile(`^([0-9]+(?:\.[0-9]+)?)(bps|bit|kbps|kbit|mbps|mbit|gbps|gbit)$`)

// Runner executes system commands (mockable in tests).
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
}

type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// Driver manages tc-netem qdiscs with management-traffic bypass.
type Driver struct {
	runner Runner
}

func NewDriver(runner Runner) *Driver {
	if runner == nil {
		runner = ExecRunner{}
	}
	return &Driver{runner: runner}
}

// Command represents a single tc invocation.
type Command struct {
	Args         []string
	IgnoreErrors bool
}

func (c Command) String() string {
	return "tc " + strings.Join(c.Args, " ")
}

// HasNetemParams reports whether the spec contains any tc-netem parameters.
func HasNetemParams(spec protocol.NetworkFaultSpec) bool {
	return spec.Latency != "" ||
		spec.Jitter != "" ||
		spec.Loss > 0 ||
		spec.Corrupt > 0 ||
		spec.Duplicate > 0 ||
		spec.Reorder > 0 ||
		spec.Bandwidth != ""
}

// NormalizeRate converts user-friendly bandwidth strings (e.g. "512kbps", "1mbps")
// to tc-netem bit-rate units ("512kbit", "1mbit").
func NormalizeRate(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", nil
	}
	m := validRateRe.FindStringSubmatch(s)
	if m == nil {
		return "", fmt.Errorf("invalid bandwidth %q (expected e.g. 512kbps, 2mbps, 10mbit)", raw)
	}
	num, unit := m[1], m[2]
	switch unit {
	case "bps":
		unit = "bit"
	case "kbps":
		unit = "kbit"
	case "mbps":
		unit = "mbit"
	case "gbps":
		unit = "gbit"
	}
	return num + unit, nil
}

// ValidateSpec checks a NetworkFaultSpec for netem validity.
func ValidateSpec(spec protocol.NetworkFaultSpec) error {
	if spec.Interface == "" || !validIfaceRe.MatchString(spec.Interface) {
		return fmt.Errorf("invalid interface name %q", spec.Interface)
	}
	if spec.Latency != "" {
		if _, err := time.ParseDuration(spec.Latency); err != nil {
			return fmt.Errorf("invalid latency %q: %w", spec.Latency, err)
		}
	}
	if spec.Jitter != "" {
		if _, err := time.ParseDuration(spec.Jitter); err != nil {
			return fmt.Errorf("invalid jitter %q: %w", spec.Jitter, err)
		}
		if spec.Latency == "" {
			return fmt.Errorf("jitter requires latency to be set")
		}
	}
	if spec.Distribution != "" {
		switch spec.Distribution {
		case "normal", "pareto", "paretonormal":
		default:
			return fmt.Errorf("invalid distribution %q (must be normal, pareto, or paretonormal)", spec.Distribution)
		}
		if spec.Latency == "" || spec.Jitter == "" {
			return fmt.Errorf("distribution %q requires both latency and jitter", spec.Distribution)
		}
	}
	for name, val := range map[string]float64{
		"loss":             spec.Loss,
		"loss_correlation": spec.LossCorrelation,
		"corrupt":          spec.Corrupt,
		"duplicate":        spec.Duplicate,
		"reorder":          spec.Reorder,
	} {
		if val < 0 || val > 100 {
			return fmt.Errorf("%s must be between 0 and 100 (got %v)", name, val)
		}
	}
	if spec.Reorder > 0 && spec.Latency == "" {
		return fmt.Errorf("reorder requires latency to be set")
	}
	if spec.Bandwidth != "" {
		if _, err := NormalizeRate(spec.Bandwidth); err != nil {
			return err
		}
	}
	if spec.TargetCIDR != "" {
		if _, err := normalizeCIDR(spec.TargetCIDR); err != nil {
			return err
		}
	}
	if spec.TargetPort < 0 || spec.TargetPort > 65535 {
		return fmt.Errorf("target_port must be 1..65535 (got %d)", spec.TargetPort)
	}
	return nil
}

func normalizeCIDR(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "/") {
		_, ipnet, err := net.ParseCIDR(s)
		if err != nil {
			return "", fmt.Errorf("invalid target_cidr %q: %w", raw, err)
		}
		if ipnet.IP.To4() == nil {
			return "", fmt.Errorf("only IPv4 CIDR is currently supported for tc filters (got %q)", raw)
		}
		return ipnet.String(), nil
	}
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil {
		return "", fmt.Errorf("invalid target IPv4 address %q", raw)
	}
	return ip.To4().String() + "/32", nil
}

// PlanApply builds the sequence of tc commands to safely apply a netem fault
// while always excluding SSH (TCP port 22) management traffic.
func PlanApply(spec protocol.NetworkFaultSpec) ([]Command, error) {
	if err := ValidateSpec(spec); err != nil {
		return nil, err
	}
	if !HasNetemParams(spec) {
		return nil, fmt.Errorf("no netem fault parameters specified")
	}

	iface := spec.Interface
	scoped := spec.TargetCIDR != "" || spec.TargetPort > 0

	cmds := []Command{
		// Clear any existing root qdisc cleanly first.
		{Args: []string{"qdisc", "del", "dev", iface, "root"}, IgnoreErrors: true},
	}

	// Band 1 (1:1) = management bypass / unfaulted traffic.
	// Band 2 (1:2) = faulted traffic (netem attached here).
	// If unscoped, default priomap sends all traffic to band 1 (1:2).
	// If scoped, default priomap sends all traffic to band 0 (1:1), and explicit filters route matching traffic to 1:2.
	priomap := []string{"1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1", "1"}
	if scoped {
		priomap = []string{"0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0"}
	}
	rootArgs := append([]string{"qdisc", "add", "dev", iface, "root", "handle", "1:", "prio", "bands", "3", "priomap"}, priomap...)
	cmds = append(cmds, Command{Args: rootArgs})

	// Management bypass: always exempt SSH (TCP sport 22 and dport 22) into band 1:1 at highest priority.
	cmds = append(cmds,
		Command{Args: []string{"filter", "add", "dev", iface, "protocol", "ip", "parent", "1:", "prio", "1", "u32",
			"match", "ip", "protocol", "6", "0xff",
			"match", "ip", "sport", "22", "0xffff",
			"flowid", "1:1"}},
		Command{Args: []string{"filter", "add", "dev", iface, "protocol", "ip", "parent", "1:", "prio", "1", "u32",
			"match", "ip", "protocol", "6", "0xff",
			"match", "ip", "dport", "22", "0xffff",
			"flowid", "1:1"}},
	)

	// If scoped to a target CIDR and/or port, add a u32 filter directing matching traffic into band 1:2.
	if scoped {
		filterArgs := []string{"filter", "add", "dev", iface, "protocol", "ip", "parent", "1:", "prio", "10", "u32"}
		if spec.TargetCIDR != "" {
			cidr, err := normalizeCIDR(spec.TargetCIDR)
			if err != nil {
				return nil, err
			}
			filterArgs = append(filterArgs, "match", "ip", "dst", cidr)
		}
		proto := strings.ToLower(strings.TrimSpace(spec.Protocol))
		if spec.TargetPort > 0 {
			switch proto {
			case "udp":
				filterArgs = append(filterArgs, "match", "ip", "protocol", "17", "0xff")
			case "tcp":
				filterArgs = append(filterArgs, "match", "ip", "protocol", "6", "0xff")
			}
			filterArgs = append(filterArgs, "match", "ip", "dport", strconv.Itoa(spec.TargetPort), "0xffff")
		} else if proto == "tcp" {
			filterArgs = append(filterArgs, "match", "ip", "protocol", "6", "0xff")
		} else if proto == "udp" {
			filterArgs = append(filterArgs, "match", "ip", "protocol", "17", "0xff")
		} else if proto == "icmp" {
			filterArgs = append(filterArgs, "match", "ip", "protocol", "1", "0xff")
		}
		filterArgs = append(filterArgs, "flowid", "1:2")
		cmds = append(cmds, Command{Args: filterArgs})
	}

	// Build netem qdisc attached to band 1:2.
	netemArgs := []string{"qdisc", "add", "dev", iface, "parent", "1:2", "handle", "20:", "netem"}
	if spec.Latency != "" {
		netemArgs = append(netemArgs, "delay", spec.Latency)
		if spec.Jitter != "" {
			netemArgs = append(netemArgs, spec.Jitter)
			if spec.Distribution != "" {
				netemArgs = append(netemArgs, "distribution", spec.Distribution)
			}
		}
	}
	if spec.Loss > 0 {
		netemArgs = append(netemArgs, "loss", fmt.Sprintf("%g%%", spec.Loss))
		if spec.LossCorrelation > 0 {
			netemArgs = append(netemArgs, fmt.Sprintf("%g%%", spec.LossCorrelation))
		}
	}
	if spec.Corrupt > 0 {
		netemArgs = append(netemArgs, "corrupt", fmt.Sprintf("%g%%", spec.Corrupt))
	}
	if spec.Duplicate > 0 {
		netemArgs = append(netemArgs, "duplicate", fmt.Sprintf("%g%%", spec.Duplicate))
	}
	if spec.Reorder > 0 {
		netemArgs = append(netemArgs, "reorder", fmt.Sprintf("%g%%", spec.Reorder))
	}
	if spec.Bandwidth != "" {
		rate, err := NormalizeRate(spec.Bandwidth)
		if err != nil {
			return nil, err
		}
		netemArgs = append(netemArgs, "rate", rate)
	}
	cmds = append(cmds, Command{Args: netemArgs})

	return cmds, nil
}

// Apply executes the planned tc commands for the given spec.
func (d *Driver) Apply(ctx context.Context, spec protocol.NetworkFaultSpec) ([]string, error) {
	cmds, err := PlanApply(spec)
	if err != nil {
		return nil, err
	}
	executed := make([]string, 0, len(cmds))
	for _, c := range cmds {
		out, err := d.runner.Run(ctx, "tc", c.Args...)
		executed = append(executed, c.String())
		if err != nil && !c.IgnoreErrors {
			// Best-effort rollback on failure so we never leave partial qdiscs.
			_, _ = d.runner.Run(ctx, "tc", "qdisc", "del", "dev", spec.Interface, "root")
			return executed, fmt.Errorf("command %q failed: %w (%s)", c.String(), err, out)
		}
	}
	return executed, nil
}

// Clear removes the root qdisc from the specified interface.
func (d *Driver) Clear(ctx context.Context, iface string) error {
	if iface == "" || !validIfaceRe.MatchString(iface) {
		return fmt.Errorf("invalid interface %q", iface)
	}
	out, err := d.runner.Run(ctx, "tc", "qdisc", "del", "dev", iface, "root")
	if err != nil {
		// "Cannot delete qdisc with handle of zero" or "No such file or directory" means already clean.
		lower := strings.ToLower(out)
		if strings.Contains(lower, "cannot delete qdisc") ||
			strings.Contains(lower, "no such file") ||
			strings.Contains(lower, "invalid argument") {
			return nil
		}
		return fmt.Errorf("tc clear on %s failed: %w (%s)", iface, err, out)
	}
	return nil
}
