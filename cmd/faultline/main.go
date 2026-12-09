package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/faultline-dev/faultline/internal/lima"
	"github.com/faultline-dev/faultline/internal/presets"
	"github.com/faultline-dev/faultline/internal/protocol"
)

var version = "0.1.0-dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "up":
		err = cmdUp(ctx, args)
	case "down":
		err = cmdDown(ctx, args)
	case "status":
		err = cmdStatus(ctx, args)
	case "inject":
		err = cmdInject(ctx, args)
	case "preset":
		err = cmdPreset(ctx, args)
	case "reset":
		err = cmdReset(ctx, args)
	case "exec":
		err = cmdExec(ctx, args)
	case "version", "--version", "-v":
		fmt.Printf("faultline %s\n", version)
		return
	case "help", "--help", "-h":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		printUsage()
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`Faultline — Mac Network Chaos & MicroVM Sandbox

Usage:
  faultline <command> [flags]

Commands:
  up       Create/boot the Lima Linux microVM and start faultline-agent
  status   Show sandbox health, active faults, and interface telemetry
  inject   Inject kernel network faults (tc-netem / nftables)
  preset   Apply a built-in realistic chaos profile (or --list to view)
  reset    Atomically clear all injected faults inside the sandbox
  exec     Run a command inside the sandbox VM (e.g. faultline exec -- ping -c 4 1.1.1.1)
  down     Stop (or --destroy) the sandbox microVM
  version  Print version info

Run "faultline <command> --help" for command-specific flags.`)
}

func cmdUp(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	name := fs.String("name", lima.DefaultSandboxName, "Sandbox name")
	cpus := fs.Int("cpus", 2, "Number of vCPUs")
	memory := fs.String("memory", "2GiB", "Memory allocation (e.g. 2GiB)")
	disk := fs.String("disk", "10GiB", "Disk size (e.g. 10GiB)")
	tmpl := fs.String("template", "", "Path to Lima YAML template")
	agentBin := fs.String("agent-bin", "", "Path to Linux faultline-agent binary")
	if err := fs.Parse(args); err != nil {
		return err
	}

	mgr, err := lima.NewManager()
	if err != nil {
		return err
	}

	health, err := mgr.Up(ctx, lima.SandboxConfig{
		Name:   *name,
		CPUs:   *cpus,
		Memory: *memory,
		Disk:   *disk,
	}, *tmpl, *agentBin)
	if err != nil {
		return err
	}

	fmt.Printf("\nSandbox %q is ready!\n", *name)
	fmt.Printf("  Agent:        %s (kernel %s)\n", health.Version, health.Kernel)
	fmt.Printf("  Interface:    %s\n", health.DefaultInterface)
	fmt.Printf("  Capabilities: %s\n", strings.Join(health.Capabilities, ", "))
	fmt.Printf("  Socket:       %s\n", mgr.HostSocketPath(*name))
	if !health.HasNetem {
		fmt.Println("  WARNING: sch_netem is not available in this VM kernel!")
	}
	if !health.HasNFT {
		fmt.Println("  WARNING: nftables is not available in this VM kernel!")
	}
	return nil
}

func cmdDown(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("down", flag.ExitOnError)
	name := fs.String("name", lima.DefaultSandboxName, "Sandbox name")
	destroy := fs.Bool("destroy", false, "Delete the Lima microVM and sandbox state completely")
	if err := fs.Parse(args); err != nil {
		return err
	}

	mgr, err := lima.NewManager()
	if err != nil {
		return err
	}
	if err := mgr.Down(ctx, *name, *destroy); err != nil {
		return err
	}
	if *destroy {
		fmt.Printf("Sandbox %q destroyed.\n", *name)
	} else {
		fmt.Printf("Sandbox %q stopped.\n", *name)
	}
	return nil
}

func cmdStatus(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	name := fs.String("name", lima.DefaultSandboxName, "Sandbox name")
	asJSON := fs.Bool("json", false, "Output status as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	mgr, err := lima.NewManager()
	if err != nil {
		return err
	}

	inst, err := mgr.GetInstance(ctx, *name)
	if err != nil {
		return err
	}
	if inst == nil {
		fmt.Printf("Sandbox %q: Not created (run `faultline up`)\n", *name)
		return nil
	}
	if inst.Status != "Running" {
		fmt.Printf("Sandbox %q (%s): %s\n", *name, inst.Name, inst.Status)
		return nil
	}

	client := protocol.NewClient(mgr.HostSocketPath(*name))
	st, err := client.Status(ctx)
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(st)
	}

	fmt.Printf("Sandbox:      %s (%s — Running)\n", *name, inst.Name)
	fmt.Printf("Agent:        %s | Kernel: %s | Uptime: %ds\n", st.Version, st.Kernel, st.UptimeSeconds)
	fmt.Printf("Default Iface:%s | netem=%v | nft=%v\n", " "+st.DefaultInterface, st.HasNetem, st.HasNFT)

	fmt.Println("\nActive Faults:")
	if len(st.ActiveFaults) == 0 {
		fmt.Println("  (none — network is clean)")
	} else {
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "  ID\tKIND\tIFACE\tSUMMARY\tLABEL")
		for _, f := range st.ActiveFaults {
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n",
				f.ID, f.Kind, f.Spec.Interface, summarizeSpec(f.Spec), f.Spec.Label)
		}
		_ = tw.Flush()
	}

	fmt.Println("\nInterfaces:")
	tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "  NAME\tIPV4\tRX PKTS\tTX PKTS\tTX DROPS")
	for _, iface := range st.Interfaces {
		marker := ""
		if iface.IsDefault {
			marker = "*"
		}
		fmt.Fprintf(tw, "  %s%s\t%s\t%d\t%d\t%d\n",
			iface.Name, marker, iface.IPv4, iface.RxPackets, iface.TxPackets, iface.TxDrops)
	}
	_ = tw.Flush()
	return nil
}

func cmdInject(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("inject", flag.ExitOnError)
	name := fs.String("name", lima.DefaultSandboxName, "Sandbox name")
	iface := fs.String("iface", "", "Target interface inside VM (default: auto-detected primary)")
	latency := fs.String("latency", "", "Fixed delay (e.g. 200ms)")
	jitter := fs.String("jitter", "", "Delay jitter (e.g. 50ms)")
	dist := fs.String("distribution", "", "Jitter distribution: normal, pareto, paretonormal")
	loss := fs.Float64("loss", 0, "Packet loss percentage (0..100)")
	lossCorr := fs.Float64("loss-corr", 0, "Packet loss correlation percentage (0..100)")
	corrupt := fs.Float64("corrupt", 0, "Packet corruption percentage (0..100)")
	duplicate := fs.Float64("duplicate", 0, "Packet duplication percentage (0..100)")
	reorder := fs.Float64("reorder", 0, "Packet reordering percentage (0..100)")
	bandwidth := fs.String("bandwidth", "", "Bandwidth cap (e.g. 512kbps, 2mbps)")
	action := fs.String("action", "", "Packet action: blackhole or reset (TCP RST)")
	targetCIDR := fs.String("target-cidr", "", "Scope fault to destination IP/CIDR (e.g. 1.1.1.1/32)")
	targetPort := fs.Int("target-port", 0, "Scope fault to destination TCP/UDP port")
	proto := fs.String("protocol", "", "Protocol filter: tcp, udp, icmp, all")
	direction := fs.String("direction", "egress", "Direction for nftables actions: egress, ingress, both")
	label := fs.String("label", "", "Optional label for this fault")
	verbose := fs.Bool("verbose", false, "Print executed kernel tc/nft commands")
	if err := fs.Parse(args); err != nil {
		return err
	}

	spec := protocol.NetworkFaultSpec{
		Interface:       *iface,
		Latency:         *latency,
		Jitter:          *jitter,
		Distribution:    *dist,
		Loss:            *loss,
		LossCorrelation: *lossCorr,
		Corrupt:         *corrupt,
		Duplicate:       *duplicate,
		Reorder:         *reorder,
		Bandwidth:       *bandwidth,
		Action:          *action,
		TargetCIDR:      *targetCIDR,
		TargetPort:      *targetPort,
		Protocol:        *proto,
		Direction:       *direction,
		Label:           *label,
	}

	return applyFault(ctx, *name, spec, *verbose)
}

func cmdPreset(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("preset", flag.ExitOnError)
	name := fs.String("name", lima.DefaultSandboxName, "Sandbox name")
	list := fs.Bool("list", false, "List built-in presets")
	iface := fs.String("iface", "", "Override target interface")
	targetCIDR := fs.String("target-cidr", "", "Scope preset to destination IP/CIDR")
	targetPort := fs.Int("target-port", 0, "Scope preset to destination port")
	verbose := fs.Bool("verbose", false, "Print executed kernel tc/nft commands")

	// Allow positional preset name before flags (e.g. `faultline preset blackhole --target-cidr 1.1.1.1/32`).
	var presetName string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		presetName = args[0]
		args = args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if presetName == "" && fs.NArg() > 0 {
		presetName = fs.Arg(0)
	}

	if *list || presetName == "" {
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "PRESET\tDESCRIPTION")
		for _, p := range presets.List() {
			fmt.Fprintf(tw, "%s\t%s\n", p.Name, p.Description)
		}
		_ = tw.Flush()
		return nil
	}

	p, err := presets.Get(presetName)
	if err != nil {
		return err
	}
	spec := p.Spec
	if *iface != "" {
		spec.Interface = *iface
	}
	if *targetCIDR != "" {
		spec.TargetCIDR = *targetCIDR
	}
	if *targetPort > 0 {
		spec.TargetPort = *targetPort
	}
	return applyFault(ctx, *name, spec, *verbose)
}

func applyFault(ctx context.Context, sandbox string, spec protocol.NetworkFaultSpec, verbose bool) error {
	mgr, err := lima.NewManager()
	if err != nil {
		return err
	}
	client := protocol.NewClient(mgr.HostSocketPath(sandbox))
	res, err := client.InjectNetwork(ctx, spec)
	if err != nil {
		return err
	}

	fmt.Printf("Injected fault %s (%s) on %s in %dms: %s\n",
		res.Fault.ID, res.Fault.Kind, res.Fault.Spec.Interface, res.DurationMs, summarizeSpec(res.Fault.Spec))
	if verbose {
		fmt.Println("\nExecuted kernel commands:")
		for _, c := range res.Commands {
			fmt.Printf("  $ %s\n", c)
		}
	}
	return nil
}

func cmdReset(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("reset", flag.ExitOnError)
	name := fs.String("name", lima.DefaultSandboxName, "Sandbox name")
	if err := fs.Parse(args); err != nil {
		return err
	}

	mgr, err := lima.NewManager()
	if err != nil {
		return err
	}
	client := protocol.NewClient(mgr.HostSocketPath(*name))
	res, err := client.Reset(ctx)
	if err != nil {
		return err
	}

	fmt.Printf("Reset sandbox %q in %dms (cleared %d fault(s), interfaces=%v, nft_cleared=%v)\n",
		*name, res.DurationMs, res.ClearedFaults, res.Interfaces, res.NFTCleared)
	return nil
}

func cmdExec(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("exec", flag.ExitOnError)
	name := fs.String("name", lima.DefaultSandboxName, "Sandbox name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		return fmt.Errorf("usage: faultline exec [--name <sandbox>] -- <command...>")
	}
	mgr, err := lima.NewManager()
	if err != nil {
		return err
	}
	return mgr.Exec(ctx, *name, cmdArgs)
}

func summarizeSpec(s protocol.NetworkFaultSpec) string {
	var parts []string
	if s.Action != "" {
		parts = append(parts, "action="+s.Action)
	}
	if s.Latency != "" {
		if s.Jitter != "" {
			parts = append(parts, fmt.Sprintf("delay=%s±%s", s.Latency, s.Jitter))
		} else {
			parts = append(parts, "delay="+s.Latency)
		}
	}
	if s.Loss > 0 {
		if s.LossCorrelation > 0 {
			parts = append(parts, fmt.Sprintf("loss=%g%%(corr=%g%%)", s.Loss, s.LossCorrelation))
		} else {
			parts = append(parts, fmt.Sprintf("loss=%g%%", s.Loss))
		}
	}
	if s.Corrupt > 0 {
		parts = append(parts, fmt.Sprintf("corrupt=%g%%", s.Corrupt))
	}
	if s.Duplicate > 0 {
		parts = append(parts, fmt.Sprintf("dup=%g%%", s.Duplicate))
	}
	if s.Reorder > 0 {
		parts = append(parts, fmt.Sprintf("reorder=%g%%", s.Reorder))
	}
	if s.Bandwidth != "" {
		parts = append(parts, "bw="+s.Bandwidth)
	}
	if s.TargetCIDR != "" {
		parts = append(parts, "dst="+s.TargetCIDR)
	}
	if s.TargetPort > 0 {
		parts = append(parts, fmt.Sprintf("port=%d", s.TargetPort))
	}
	if len(parts) == 0 {
		return "(empty)"
	}
	return strings.Join(parts, " ")
}
