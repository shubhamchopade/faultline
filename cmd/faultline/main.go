package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"text/tabwriter"

	"github.com/faultline-dev/faultline/internal/backend"
	_ "github.com/faultline-dev/faultline/internal/backend/docker"
	_ "github.com/faultline-dev/faultline/internal/backend/lima"
	_ "github.com/faultline-dev/faultline/internal/backend/native"
	"github.com/faultline-dev/faultline/internal/manifest"
	"github.com/faultline-dev/faultline/internal/presets"
	"github.com/faultline-dev/faultline/internal/protocol"
)

var version = "0.2.0-dev"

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
	case "dns":
		err = cmdDNS(ctx, args)
	case "disk":
		err = cmdDisk(ctx, args)
	case "resource":
		err = cmdResource(ctx, args)
	case "pcap":
		err = cmdPcap(ctx, args)
	case "preset":
		err = cmdPreset(ctx, args)
	case "reset":
		err = cmdReset(ctx, args)
	case "exec":
		err = cmdExec(ctx, args)
	case "run":
		err = cmdRun(ctx, args)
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
	fmt.Printf(`Faultline — Universal Local & CI Chaos Engineering Sandbox

Usage:
  faultline <command> [flags]

Commands:
  up       Create/boot an isolated chaos sandbox and start faultline-agent
  status   Show sandbox health, backend capabilities, active faults, and telemetry
  inject   Inject kernel network faults (tc-netem / nftables)
  dns      Inject domain-scoped DNS faults (nxdomain, servfail, delay, timeout, spoof)
  disk     Inject scoped loopback ext4 ENOSPC disk-full fault
  resource Apply cgroups v2 CPU, memory, and I/O throttling limits
  pcap     Start/stop on-demand packet capture and pull .pcap to host
  preset   Apply a built-in realistic chaos profile (or --list to view)
  reset    Atomically clear all injected faults inside the sandbox
  exec     Run a command inside the sandbox (e.g. faultline exec -- ping -c 4 1.1.1.1)
  run      Execute a declarative chaos scenario from faultline.yaml
  down     Stop (or --destroy) the sandbox
  version  Print version info

Backends (--backend):
  auto     Auto-detect best backend for this OS (registered: %s)

Run "faultline <command> --help" for command-specific flags.
`, strings.Join(backend.RegisteredNames(), ", "))
}

func cmdUp(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("up", flag.ExitOnError)
	name := fs.String("name", backend.DefaultSandboxName, "Sandbox name")
	backendName := fs.String("backend", backend.BackendAuto, "Sandbox backend: auto, native, docker, lima")
	cpus := fs.Int("cpus", 2, "Number of vCPUs")
	memory := fs.String("memory", "2GiB", "Memory allocation (e.g. 2GiB)")
	disk := fs.String("disk", "10GiB", "Disk size (e.g. 10GiB)")
	tmpl := fs.String("template", "", "Path to Lima YAML template (lima backend)")
	agentBin := fs.String("agent-bin", "", "Path to Linux faultline-agent binary")
	image := fs.String("image", "", "Container image override (docker backend)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	b, err := backend.Resolve(ctx, *backendName, *name)
	if err != nil {
		return err
	}

	health, err := b.Up(ctx, backend.SandboxConfig{
		Name:         *name,
		CPUs:         *cpus,
		Memory:       *memory,
		Disk:         *disk,
		TemplatePath: *tmpl,
		AgentBinPath: *agentBin,
		Image:        *image,
	})
	if err != nil {
		return err
	}

	info, _ := b.Info(ctx, *name)
	endpoint := ""
	if info != nil {
		endpoint = info.Endpoint
	}

	fmt.Printf("\nSandbox %q is ready!\n", *name)
	fmt.Printf("  Backend:      %s\n", b.Name())
	fmt.Printf("  Agent:        %s (kernel %s)\n", health.Version, health.Kernel)
	fmt.Printf("  Interface:    %s\n", health.DefaultInterface)
	fmt.Printf("  Capabilities: %s\n", strings.Join(b.Capabilities().List(), ", "))
	if endpoint != "" {
		fmt.Printf("  Endpoint:     %s\n", endpoint)
	}
	if !health.HasNetem {
		fmt.Println("  WARNING: sch_netem is not available in this sandbox kernel!")
	}
	if !health.HasNFT {
		fmt.Println("  WARNING: nftables is not available in this sandbox kernel!")
	}
	return nil
}

func cmdDown(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("down", flag.ExitOnError)
	name := fs.String("name", backend.DefaultSandboxName, "Sandbox name")
	backendName := fs.String("backend", backend.BackendAuto, "Sandbox backend: auto, native, docker, lima")
	destroy := fs.Bool("destroy", false, "Delete the sandbox and state completely")
	if err := fs.Parse(args); err != nil {
		return err
	}

	b, err := backend.Resolve(ctx, *backendName, *name)
	if err != nil {
		return err
	}
	if err := b.Down(ctx, *name, *destroy); err != nil {
		return err
	}
	if *destroy {
		_ = backend.RemoveMeta(*name)
		fmt.Printf("Sandbox %q (%s) destroyed.\n", *name, b.Name())
	} else {
		fmt.Printf("Sandbox %q (%s) stopped.\n", *name, b.Name())
	}
	return nil
}

func cmdStatus(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	name := fs.String("name", backend.DefaultSandboxName, "Sandbox name")
	backendName := fs.String("backend", backend.BackendAuto, "Sandbox backend: auto, native, docker, lima")
	asJSON := fs.Bool("json", false, "Output status as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}

	b, err := backend.Resolve(ctx, *backendName, *name)
	if err != nil {
		return err
	}

	info, err := b.Info(ctx, *name)
	if err != nil {
		return err
	}
	if info == nil || info.Status == "NotCreated" {
		fmt.Printf("Sandbox %q (backend=%s): Not created (run `faultline up`)\n", *name, b.Name())
		return nil
	}
	if info.Status != "Running" {
		fmt.Printf("Sandbox %q (%s, backend=%s): %s\n", *name, info.InstanceName, info.Backend, info.Status)
		return nil
	}

	client, err := b.Client(ctx, *name)
	if err != nil {
		return err
	}
	st, err := client.Status(ctx)
	if err != nil {
		return err
	}

	if *asJSON {
		out := struct {
			Sandbox *backend.SandboxInfo   `json:"sandbox"`
			Agent   *protocol.StatusResult `json:"agent"`
		}{
			Sandbox: info,
			Agent:   st,
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}

	fmt.Printf("Sandbox:      %s (%s — Running)\n", *name, info.InstanceName)
	fmt.Printf("Backend:      %s | Capabilities: %s\n", info.Backend, strings.Join(info.Capabilities.List(), ", "))
	fmt.Printf("Agent:        %s | Kernel: %s | Uptime: %ds\n", st.Version, st.Kernel, st.UptimeSeconds)
	fmt.Printf("Default Iface: %s | netem=%v | nft=%v\n", st.DefaultInterface, st.HasNetem, st.HasNFT)

	fmt.Println("\nActive Faults:")
	if len(st.ActiveFaults) == 0 {
		fmt.Println("  (none — sandbox is clean)")
	} else {
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "  ID\tKIND\tTARGET\tSUMMARY\tLABEL")
		for _, f := range st.ActiveFaults {
			target := f.Spec.Interface
			if target == "" {
				target = "-"
			}
			summary := f.Summary
			if summary == "" {
				summary = summarizeSpec(f.Spec)
			}
			label := f.Spec.Label
			if label == "" && f.DNSSpec != nil {
				label = f.DNSSpec.Label
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\n",
				f.ID, f.Kind, target, summary, label)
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
	name := fs.String("name", backend.DefaultSandboxName, "Sandbox name")
	backendName := fs.String("backend", backend.BackendAuto, "Sandbox backend: auto, native, docker, lima")
	iface := fs.String("iface", "", "Target interface inside sandbox (default: auto-detected primary)")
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

	return applyFault(ctx, *backendName, *name, spec, *verbose)
}

func cmdDNS(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("dns", flag.ExitOnError)
	name := fs.String("name", backend.DefaultSandboxName, "Sandbox name")
	backendName := fs.String("backend", backend.BackendAuto, "Sandbox backend: auto, native, docker, lima")
	match := fs.String("match", "", "Comma-separated domain globs (e.g. '*.stripe.com,db.internal')")
	action := fs.String("action", "servfail", "DNS fault action: nxdomain, servfail, delay, timeout, spoof")
	delay := fs.String("delay", "", "Artificial DNS delay for action=delay (e.g. 2000ms)")
	spoofIP := fs.String("spoof-ip", "", "Spoofed IP address for action=spoof (e.g. 127.0.0.1)")
	label := fs.String("label", "", "Optional label for this fault")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var patterns []string
	for _, p := range strings.Split(*match, ",") {
		if p = strings.TrimSpace(p); p != "" {
			patterns = append(patterns, p)
		}
	}
	if len(patterns) == 0 {
		return fmt.Errorf("specify --match with one or more domain globs (e.g. --match '*.api.example.com')")
	}

	b, err := backend.Resolve(ctx, *backendName, *name)
	if err != nil {
		return err
	}
	client, err := b.Client(ctx, *name)
	if err != nil {
		return err
	}
	res, err := client.InjectDNS(ctx, protocol.DNSFaultSpec{
		Match:   patterns,
		Action:  *action,
		Delay:   *delay,
		SpoofIP: *spoofIP,
		Label:   *label,
	})
	if err != nil {
		return err
	}
	fmt.Printf("Injected DNS fault %s in %dms: %s\n", res.Fault.ID, res.DurationMs, res.Fault.Summary)
	return nil
}

func cmdDisk(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("disk", flag.ExitOnError)
	name := fs.String("name", backend.DefaultSandboxName, "Sandbox name")
	backendName := fs.String("backend", backend.BackendAuto, "Sandbox backend: auto, native, docker, lima")
	path := fs.String("path", "", "Absolute mount path inside sandbox (e.g. /var/lib/app/data)")
	sizeMB := fs.Int("size-mb", 64, "Loopback ext4 image size in MB")
	fill := fs.Float64("fill", 100, "Percentage of loopback disk to fill (default 100 -> ENOSPC)")
	label := fs.String("label", "", "Optional label for this fault")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" {
		return fmt.Errorf("specify --path (e.g. --path /var/lib/app/data)")
	}
	b, err := backend.Resolve(ctx, *backendName, *name)
	if err != nil {
		return err
	}
	client, err := b.Client(ctx, *name)
	if err != nil {
		return err
	}
	res, err := client.InjectDisk(ctx, protocol.DiskFaultSpec{
		Path:        *path,
		SizeMB:      *sizeMB,
		FillPercent: *fill,
		Label:       *label,
	})
	if err != nil {
		return err
	}
	fmt.Printf("Injected disk fault %s in %dms: %s\n", res.Fault.ID, res.DurationMs, res.Fault.Summary)
	return nil
}

func cmdResource(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("resource", flag.ExitOnError)
	name := fs.String("name", backend.DefaultSandboxName, "Sandbox name")
	backendName := fs.String("backend", backend.BackendAuto, "Sandbox backend: auto, native, docker, lima")
	target := fs.String("target", "faultline", "Target cgroup v2 relative path")
	cpu := fs.String("cpu", "", "CPU quota (e.g. '25%' or '25000 100000')")
	memory := fs.String("memory", "", "Memory max limit (e.g. '128M', '512MiB')")
	ioMax := fs.String("io", "", "Block I/O limit for io.max (e.g. '8:0 rbps=1048576 wbps=1048576')")
	label := fs.String("label", "", "Optional label for this fault")
	if err := fs.Parse(args); err != nil {
		return err
	}
	b, err := backend.Resolve(ctx, *backendName, *name)
	if err != nil {
		return err
	}
	client, err := b.Client(ctx, *name)
	if err != nil {
		return err
	}
	res, err := client.InjectCgroup(ctx, protocol.CgroupFaultSpec{
		Target:    *target,
		CPUQuota:  *cpu,
		MemoryMax: *memory,
		IOMax:     *ioMax,
		Label:     *label,
	})
	if err != nil {
		return err
	}
	fmt.Printf("Injected cgroup fault %s in %dms: %s\n", res.Fault.ID, res.DurationMs, res.Fault.Summary)
	return nil
}

func cmdPcap(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: faultline pcap <start|stop> [flags]")
	}
	sub := args[0]
	subArgs := args[1:]

	switch sub {
	case "start":
		fs := flag.NewFlagSet("pcap start", flag.ExitOnError)
		name := fs.String("name", backend.DefaultSandboxName, "Sandbox name")
		backendName := fs.String("backend", backend.BackendAuto, "Sandbox backend: auto, native, docker, lima")
		iface := fs.String("iface", "", "Interface to capture on (default: sandbox primary)")
		filter := fs.String("filter", "", "Optional BPF filter (e.g. 'tcp port 443')")
		snapLen := fs.Int("snaplen", 262144, "Snapshot length in bytes")
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		b, err := backend.Resolve(ctx, *backendName, *name)
		if err != nil {
			return err
		}
		client, err := b.Client(ctx, *name)
		if err != nil {
			return err
		}
		res, err := client.PcapStart(ctx, protocol.PcapStartParams{
			Interface: *iface,
			Filter:    *filter,
			SnapLen:   *snapLen,
		})
		if err != nil {
			return err
		}
		fmt.Printf("Started packet capture on %s (%s)\n", res.Interface, res.FilePath)
		return nil

	case "stop":
		fs := flag.NewFlagSet("pcap stop", flag.ExitOnError)
		name := fs.String("name", backend.DefaultSandboxName, "Sandbox name")
		backendName := fs.String("backend", backend.BackendAuto, "Sandbox backend: auto, native, docker, lima")
		outPath := fs.String("o", "faultline-capture.pcap", "Output .pcap file path on host")
		if err := fs.Parse(subArgs); err != nil {
			return err
		}
		b, err := backend.Resolve(ctx, *backendName, *name)
		if err != nil {
			return err
		}
		client, err := b.Client(ctx, *name)
		if err != nil {
			return err
		}
		res, err := client.PcapStop(ctx)
		if err != nil {
			return err
		}
		data, err := base64.StdEncoding.DecodeString(res.DataBase64)
		if err != nil {
			return fmt.Errorf("decode pcap data: %w", err)
		}
		if err := os.WriteFile(*outPath, data, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", *outPath, err)
		}
		fmt.Printf("Saved %d bytes from %s to %s\n", len(data), res.Interface, *outPath)
		return nil

	default:
		return fmt.Errorf("unknown pcap subcommand %q (expected start or stop)", sub)
	}
}

func cmdPreset(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("preset", flag.ExitOnError)
	name := fs.String("name", backend.DefaultSandboxName, "Sandbox name")
	backendName := fs.String("backend", backend.BackendAuto, "Sandbox backend: auto, native, docker, lima")
	list := fs.Bool("list", false, "List built-in presets")
	iface := fs.String("iface", "", "Override target interface")
	targetCIDR := fs.String("target-cidr", "", "Scope preset to destination IP/CIDR")
	targetPort := fs.Int("target-port", 0, "Scope preset to destination port")
	verbose := fs.Bool("verbose", false, "Print executed kernel tc/nft commands")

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
	return applyFault(ctx, *backendName, *name, spec, *verbose)
}

func applyFault(ctx context.Context, backendName, sandbox string, spec protocol.NetworkFaultSpec, verbose bool) error {
	b, err := backend.Resolve(ctx, backendName, sandbox)
	if err != nil {
		return err
	}
	client, err := b.Client(ctx, sandbox)
	if err != nil {
		return err
	}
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
	name := fs.String("name", backend.DefaultSandboxName, "Sandbox name")
	backendName := fs.String("backend", backend.BackendAuto, "Sandbox backend: auto, native, docker, lima")
	if err := fs.Parse(args); err != nil {
		return err
	}

	b, err := backend.Resolve(ctx, *backendName, *name)
	if err != nil {
		return err
	}
	client, err := b.Client(ctx, *name)
	if err != nil {
		return err
	}
	res, err := client.Reset(ctx)
	if err != nil {
		return err
	}

	fmt.Printf("Reset sandbox %q (%s) in %dms (cleared %d fault(s), interfaces=%v, nft_cleared=%v)\n",
		*name, b.Name(), res.DurationMs, res.ClearedFaults, res.Interfaces, res.NFTCleared)
	return nil
}

func cmdExec(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("exec", flag.ExitOnError)
	name := fs.String("name", backend.DefaultSandboxName, "Sandbox name")
	backendName := fs.String("backend", backend.BackendAuto, "Sandbox backend: auto, native, docker, lima")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		return fmt.Errorf("usage: faultline exec [--name <sandbox>] [--backend <backend>] -- <command...>")
	}
	b, err := backend.Resolve(ctx, *backendName, *name)
	if err != nil {
		return err
	}
	return b.Exec(ctx, *name, cmdArgs)
}

type sandboxExecutor struct {
	backend backend.Backend
	sandbox string
	client  *protocol.Client
}

func (e *sandboxExecutor) InjectNetwork(ctx context.Context, spec protocol.NetworkFaultSpec) error {
	_, err := e.client.InjectNetwork(ctx, spec)
	return err
}

func (e *sandboxExecutor) InjectDNS(ctx context.Context, spec manifest.DNSSpec) error {
	_, err := e.client.InjectDNS(ctx, protocol.DNSFaultSpec{
		Match:   spec.Match,
		Action:  spec.Action,
		Delay:   spec.Delay,
		SpoofIP: spec.SpoofIP,
		Label:   "scenario:dns",
	})
	return err
}

func (e *sandboxExecutor) InjectDisk(ctx context.Context, spec manifest.DiskSpec) error {
	_, err := e.client.InjectDisk(ctx, protocol.DiskFaultSpec{
		Path:        spec.Path,
		SizeMB:      spec.SizeMB,
		FillPercent: float64(spec.FillPercent),
		Label:       "scenario:disk",
	})
	return err
}

func (e *sandboxExecutor) InjectResource(ctx context.Context, spec manifest.ResourceSpec) error {
	_, err := e.client.InjectCgroup(ctx, protocol.CgroupFaultSpec{
		Target:    spec.Target,
		CPUQuota:  spec.CPUQuota,
		MemoryMax: spec.MemoryMax,
		IOMax:     spec.IOMax,
		Label:     "scenario:resource",
	})
	return err
}

func (e *sandboxExecutor) Reset(ctx context.Context) error {
	_, err := e.client.Reset(ctx)
	return err
}

func (e *sandboxExecutor) Exec(ctx context.Context, args []string) error {
	return e.backend.Exec(ctx, e.sandbox, args)
}

func cmdRun(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	file := fs.String("file", "faultline.yaml", "Path to faultline.yaml manifest")
	fileShort := fs.String("f", "", "Shorthand for --file")
	name := fs.String("name", "", "Sandbox name (defaults to manifest name or 'default')")
	backendName := fs.String("backend", "", "Sandbox backend override (defaults to manifest or auto)")
	dryRun := fs.Bool("dry-run", false, "Print scenario timeline without injecting faults")
	list := fs.Bool("list", false, "List scenarios defined in the manifest")

	var scenarioName string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		scenarioName = args[0]
		args = args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if scenarioName == "" && fs.NArg() > 0 {
		scenarioName = fs.Arg(0)
	}

	manifestPath := *file
	if *fileShort != "" {
		manifestPath = *fileShort
	}

	m, err := manifest.Load(manifestPath)
	if err != nil {
		return err
	}

	if *list || scenarioName == "" {
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "SCENARIO\tSTEPS\tDESCRIPTION")
		for _, n := range m.ScenarioNames() {
			sc := m.Scenarios[n]
			fmt.Fprintf(tw, "%s\t%d\t%s\n", n, len(sc.Steps), sc.Description)
		}
		_ = tw.Flush()
		return nil
	}

	sandboxName := *name
	if sandboxName == "" {
		sandboxName = m.Name
	}
	if sandboxName == "" {
		sandboxName = backend.DefaultSandboxName
	}

	bName := *backendName
	if bName == "" {
		bName = m.Sandbox.Backend
	}
	if bName == "" {
		bName = backend.BackendAuto
	}

	var execImpl manifest.Executor
	if !*dryRun {
		b, err := backend.Resolve(ctx, bName, sandboxName)
		if err != nil {
			return err
		}
		client, err := b.Client(ctx, sandboxName)
		if err != nil {
			return err
		}
		execImpl = &sandboxExecutor{
			backend: b,
			sandbox: sandboxName,
			client:  client,
		}
	}

	_, err = manifest.RunScenario(ctx, m, scenarioName, execImpl, manifest.RunOptions{
		DryRun: *dryRun,
		Out:    os.Stdout,
	})
	return err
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
