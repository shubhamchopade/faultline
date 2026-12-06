# Faultline — Overall Architecture & Build Plan

> **Mac Network Chaos & MicroVM Sandbox**
> Declarative, deterministic network, DNS, disk, and resource fault injection on macOS—powered by lightweight Lima Linux microVMs (`Virtualization.framework`), a Go chaos agent, and a native SwiftUI control plane.

---

## 1. Problem & Positioning

macOS does not expose Linux kernel fault-injection primitives (`tc-netem`, `nftables`, `netns`, `cgroups v2`). Engineers on Apple Silicon who need to reproduce distributed-systems, edge, or flaky-network bugs locally are stuck choosing between:
- Awkward host-level `pf`/`dummynet` rules that risk breaking their whole Mac's networking.
- App-level TCP proxies (like Toxiproxy) that require rewriting connection strings and can't simulate packet corruption, DNS failures, asymmetric partitions, or disk-full errors.
- Heavy Kubernetes chaos stacks (Chaos Mesh, Litmus) that are overkill for local iteration.

**Faultline** closes this gap: it gives Mac developers a **zero-host-pollution Linux microVM sandbox** with a one-command CLI and a native macOS GUI to inject, script, and visualize real kernel-level faults in seconds.

---

## 2. Core Design Principles

1. **Zero Host Pollution:** Every fault (`tc-netem`, `nftables`, DNS intercepts, loopback `ENOSPC` disks, `cgroups v2` limits) executes strictly inside isolated Lima Linux microVMs. Deleting a sandbox leaves macOS completely untouched.
2. **CLI-First, Native GUI-Synced:** A single Go host control plane powers both the `faultline` CLI (great for scripts, Makefiles, and reproducible bug reports) and the SwiftUI macOS app (great for live sliders, presets, and timelines).
3. **Never Lock Yourself Out:** Management traffic (Lima SSH, vsock/UDS control plane, host port-forwarding health) is explicitly isolated from fault rules via a dedicated `nftables` table (`inet faultline`) and scoped interfaces/namespaces.
4. **Atomic Reset:** Every injected fault is tracked in state and scoped to Faultline-owned handles so `faultline reset` (or daemon restart) cleanly restores the sandbox in <100ms.
5. **Fast Feedback Loop:** A pre-provisioned base Lima template (`vz` + VirtioFS + Ubuntu/Alpine with `iproute2`, `nftables`, `tcpdump`, `nerdctl`/Docker, and `faultline-agent`) keeps sandbox boot/reset fast.

---

## 3. System Architecture

```text
┌─────────────────────────────────────────────────────────────────────────┐
│  macOS Host (Apple Silicon / Intel)                                     │
│                                                                         │
│  ┌──────────────────────┐       ┌────────────────────────────────────┐  │
│  │  faultline CLI (Go)  │       │  Faultline.app (Swift 6 / SwiftUI) │  │
│  └──────────┬───────────┘       └─────────────────┬──────────────────┘  │
│             │         Unix Socket (JSON-RPC/gRPC) │                     │
│             └──────────────────┬──────────────────┘                     │
│                                ▼                                        │
│                  ┌───────────────────────────┐                          │
│                  │  Host Control Daemon      │                          │
│                  │  (~/.faultline/ctrl.sock) │                          │
│                  │  - Lima lifecycle manager │                          │
│                  │  - Scenario runner        │                          │
│                  │  - Telemetry aggregator   │                          │
│                  └─────────────┬─────────────┘                          │
└────────────────────────────────┼────────────────────────────────────────┘
                                 │ Forwarded UDS / SSH Tunnel (limactl)
                                 ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  Lima Linux MicroVM (Apple Virtualization.framework / vz)               │
│                                                                         │
│  ┌───────────────────────────────────────────────────────────────────┐  │
│  │  faultline-agent (Static Go Linux arm64 binary, systemd root)     │  │
│  │                                                                   │  │
│  │  • Network Engine   : tc-netem (latency/jitter/loss/corrupt/bw)   │  │
│  │                       nftables (blackhole, TCP RST, partitions)   │  │
│  │  • DNS Engine       : Embedded intercepting DNS proxy             │  │
│  │  • Resource Engine  : cgroups v2 (CPU, memory pressure, blkio)    │  │
│  │  • Disk Engine      : Loopback ext4 quota mounts (real ENOSPC)    │  │
│  │  • Telemetry/Pcap   : Interface counters, probes, tcpdump capture │  │
│  └───────────────────────────────────────────────────────────────────┘  │
│                                                                         │
│  ┌──────────────────────┐  ┌──────────────────────┐                     │
│  │  Workload A (app)    │  │  Workload B (db/api) │  (containers/procs) │
│  └──────────────────────┘  └──────────────────────┘                     │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 4. Fault Capabilities

### A. Network Faults (`tc-netem` + `nftables`)
- **Latency & Jitter:** Fixed delay + normal/pareto jitter distribution (e.g., `180ms ± 45ms`).
- **Packet Loss:** Random loss and correlated/bursty loss (Gilbert-Elliott model for realistic mobile/tunnel dropouts).
- **Corruption, Duplication & Reordering:** Percentage-based packet corruption, duplication, and out-of-order delivery.
- **Bandwidth Throttling:** Rate caps (e.g., `256kbps`, `1mbps`) using `tbf` / `htb`.
- **Partitions & Resets:** Silent blackhole (`drop`) vs. immediate `TCP RST` (`reject with tcp reset`), scoped by target CIDR, port, or container/namespace pair (asymmetric partitions supported).

### B. DNS Faults (Embedded DNS Proxy)
- Intercepts DNS inside the sandbox for matching domain globs (e.g., `*.stripe.com`, `db.internal`).
- Modes: `NXDOMAIN`, `SERVFAIL`, artificial resolution delay (e.g., `3000ms`), silent timeout, or spoofed IP override.

### C. Disk & Resource Faults (`cgroups v2` + Loopback Mounts)
- **Real `ENOSPC` (Disk Full):** Mounts a small loopback ext4 image (e.g., `64MB`) at a target path (e.g., `/var/lib/app/data`) and fills/truncates a ballast file inside it to trigger authentic `ENOSPC` without crashing the VM OS.
- **CPU / Memory / I/O Starvation:** Applies `cgroups v2` `cpu.max`, `memory.high`/`memory.max`, and `io.max` throttling to target containers or process groups.

### D. Clock Skew (Phase 4)
- Disables guest NTP and offsets VM clock (or injects `libfaketime` per workload) to test TLS certificate expiry, JWT validation, and distributed lease/lock timeouts.

---

## 5. Declarative Configuration (`faultline.yaml`)

Every project can check in a `faultline.yaml` to make failure reproduction one command (`faultline run flaky-sync`):

```yaml
version: 1
name: edge-sync-sandbox

vm:
  cpus: 2
  memory: 2GiB
  disk: 10GiB
  runtime: docker # or nerdctl / native

workloads:
  compose: ./docker-compose.yml

presets:
  subway-tunnel:
    network:
      target: eth0
      latency: 220ms
      jitter: 80ms
      loss: 12%
      bandwidth: 512kbps
  dns-outage:
    dns:
      match: ["*.api.example.com"]
      action: servfail
  db-partition:
    network:
      from: service:app
      to: service:postgres
      action: blackhole

scenarios:
  flaky-sync:
    description: "Verify client retries cleanly across a 15s network drop and DNS flap"
    steps:
      - at: 0s
        apply: preset:subway-tunnel
      - at: 10s
        apply: preset:db-partition
      - at: 25s
        reset: all
      - at: 30s
        assert:
          http_get: "http://localhost:8080/healthz"
          expect_status: 200
```

---

## 6. Phased Build Roadmap

### Phase 1: Core Engine & CLI MVP
**Goal:** Boot a Lima microVM, inject real kernel network faults, verify with `ping`/`curl`/`iperf3`, and cleanly reset—all from `faultline` CLI.
- [ ] Scaffold Go module (`go.mod`), `cmd/faultline`, `cmd/faultline-agent`, and `Makefile` (builds macOS binary + cross-compiles `GOOS=linux GOARCH=arm64` agent).
- [ ] Create Lima `vz` base template (`templates/faultline-base.yaml`) with Ubuntu cloud image, `iproute2`, `nftables`, `tcpdump`, and `faultline-agent` systemd unit.
- [ ] Verify `sch_netem` and `nf_tables` kernel modules inside Lima `vz` on Apple Silicon.
- [ ] Implement `faultline-agent` JSON-RPC server over Unix socket (forwarded to host via Lima).
- [ ] Implement `tc-netem` + `nftables` (`table inet faultline`) driver with management-traffic exclusion and atomic `reset`.
- [ ] Ship CLI commands: `faultline up`, `faultline status`, `faultline inject`, `faultline preset`, `faultline reset`, `faultline down`.

### Phase 2: Declarative Scenarios, DNS & Disk/Resource Faults
**Goal:** Make Faultline reproducible and useful for real distributed-systems & edge bug reproduction.
- [ ] `faultline.yaml` schema parser and timed scenario runner (`faultline run <scenario>`) with live step output and assertion exit codes.
- [ ] Embedded DNS fault proxy (`NXDOMAIN`, `SERVFAIL`, delay, timeout, spoof).
- [ ] Scoped disk-full engine (loopback ext4 mount + ballast file for safe `ENOSPC`).
- [ ] `cgroups v2` CPU, memory, and I/O throttling driver for container/process targets.
- [ ] Built-in preset library (`3g-poor`, `hotel-wifi`, `satellite`, `packet-storm`, `dns-blackhole`, `disk-full`).
- [ ] On-demand `.pcap` capture (`faultline pcap start/stop`) pulled straight to the host.

### Phase 3: Native SwiftUI macOS Control Plane (`Faultline.app`)
**Goal:** Give Mac developers a fast, zero-Electron visual cockpit that stays 100% synced with the CLI.
- [ ] Host Control Daemon (`~/.faultline/control.sock`) with streaming event/telemetry pub-sub.
- [ ] Swift 6 / SwiftUI macOS app (`macos/Package.swift`, following the `Lima UI` packaging pattern).
- [ ] **Sandbox Sidebar:** Status, CPU/RAM, quick Start/Stop/Reset actions.
- [ ] **Live Fault Console:** One-click preset cards + sliders for latency, jitter, loss, bandwidth, and DNS faults.
- [ ] **Telemetry & Timeline View:** Live RTT/drop sparklines overlaid with fault injection markers and workload logs.

### Phase 4: Multi-Node Topologies, Clock Skew & Release
**Goal:** Support realistic multi-service failure modes and polish for public open-source release.
- [ ] Container/namespace-aware link faults (`from: service:a` → `to: service:b` asymmetric partitions and per-edge degradation).
- [ ] Interactive topology graph in `Faultline.app` (click any edge to degrade or sever).
- [ ] Clock skew engine (VM clock offset + `libfaketime`).
- [ ] Documentation, demo GIFs/videos, Homebrew formula (`brew install faultline`), and GitHub release pipeline.

---

## 7. Planned Repository Structure

```text
faultline/
├── PLAN.md                      # This architecture & roadmap document
├── README.md                    # Quickstart & usage overview
├── Makefile                     # Build host CLI, cross-compile Linux agent, package macOS app
├── go.mod
├── cmd/
│   ├── faultline/               # macOS CLI & host control daemon
│   └── faultline-agent/         # Static Linux in-VM chaos agent
├── internal/
│   ├── protocol/                # Shared RPC request/response & telemetry types
│   ├── lima/                    # limactl wrapper, template rendering, socket forwarding
│   ├── manifest/                # faultline.yaml parser & scenario scheduler
│   ├── presets/                 # Built-in realistic network/fault profiles
│   └── agent/
│       ├── netem/               # tc-netem & htb/flower qdisc driver
│       ├── nft/                 # nftables isolated table driver
│       ├── dns/                 # Embedded intercepting DNS proxy
│       ├── disk/                # Loopback ext4 ENOSPC simulator
│       └── cgroup/              # cgroups v2 CPU/mem/IO limiter
├── templates/
│   └── faultline-base.yaml      # Lima vz microVM template
├── examples/
│   └── basic-flaky-api/         # Sample faultline.yaml + demo workload
└── macos/                       # Swift 6 / SwiftUI native macOS app (Phase 3)
    ├── Package.swift
    ├── Sources/
    └── scripts/build-app.sh
```

---

## 8. Key Technical Risks & Mitigations

| Risk | Mitigation |
| :--- | :--- |
| **Breaking Lima SSH / control plane** when injecting 100% loss or blackhole | Exclude Lima's host-agent interface/port and forwarded UDS/vsock from `nftables` & `tc` filters; prefer targeting container bridge/veth interfaces or destination-filtered `htb` classes rather than blindly dropping all `eth0` traffic. |
| **Missing `sch_netem` kernel module** in minimal Linux cloud images | Verify `modprobe sch_netem` on Ubuntu 24.04 ARM64 under Lima `vz` (`linux-modules-extra` if needed) as the very first Phase 1 spike. |
| **Stale kernel rules after crash** | Scope all `nftables` rules to `table inet faultline` and track `tc` qdiscs per interface; agent runs full cleanup on startup and `SIGTERM`. |
| **Slow VM cold boot hurting DX** | Support a persistent warm sandbox (`faultline up` once, then sub-second `inject`/`reset` iterations) and cache the pre-baked base image. |
