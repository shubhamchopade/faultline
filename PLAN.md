# Faultline — Universal Architecture & Build Plan

> **Universal Local & CI Chaos Engineering Sandbox**
> Declarative, deterministic network, DNS, disk, and resource fault injection on **Linux, macOS, Windows (WSL2 / Docker), and CI runners**—powered by pluggable isolation backends, a static Linux Go chaos agent, a single-binary CLI, and an embedded cross-platform Web UI.

---

## 1. Problem & Positioning

Reproducing distributed-systems, edge, and flaky-network bugs locally or in CI is painful across every OS:
- **macOS & Windows** do not expose Linux kernel fault-injection primitives (`tc-netem`, `nftables`, `netns`, `cgroups v2`), and host-level hacks (`pf`/`dummynet`) risk breaking the entire machine's networking.
- **Linux & CI runners** have the kernel primitives, but wiring up raw `tc`, `nftables`, DNS intercepts, disk quotas, and cleanup by hand is brittle and easy to leave dirty after crashes.
- **App-level proxies** (like Toxiproxy) require rewriting connection strings and cannot simulate packet corruption, asymmetric L3/L4 partitions, DNS `SERVFAIL`/timeouts, or real `ENOSPC` disk-full errors.
- **Heavy Kubernetes chaos stacks** (Chaos Mesh, Litmus) are overkill for fast local iteration and lightweight CI pipelines.

**Faultline** closes this gap with a **universal, zero-host-pollution chaos sandbox**: one CLI, one declarative `faultline.yaml`, and one embedded Web UI that run consistently on **Linux, macOS, Windows, and CI** by automatically selecting the best isolation backend for the host.

---

## 2. Core Design Principles

1. **Universal by Default:** Runs on Linux (native `netns`, Docker, or Lima/QEMU), macOS (Lima `vz` or Docker/Podman), Windows (Docker Desktop / WSL2), and CI (GitHub Actions / GitLab CI) with the exact same CLI commands and `faultline.yaml`.
2. **Zero Host Pollution:** Every fault (`tc-netem`, `nftables`, DNS intercepts, loopback `ENOSPC` disks, `cgroups v2` limits) executes strictly inside an isolated sandbox (microVM, container, or dedicated Linux `netns`). Destroying a sandbox leaves the host OS untouched.
3. **CLI-First, Universal Web UI & TUI Synced:** A single Go binary ships the CLI, the Host Control Daemon, and an embedded (`//go:embed`) Web UI (`faultline ui`) plus optional terminal dashboard (`faultline top`)—zero Electron, zero Xcode/Swift lock-in, works over SSH port forwarding too.
4. **Never Lock Yourself Out:** Management traffic (SSH, control-plane Unix socket / TCP tunnel, host port-forwarding health) is explicitly isolated from fault rules via a dedicated `nftables` table (`inet faultline`) and scoped interfaces/namespaces.
5. **Atomic Reset:** Every injected fault is tracked in state and scoped to Faultline-owned handles so `faultline reset` (or agent restart/exit) cleanly restores the sandbox in <100ms.
6. **Fast Feedback Loop:** Native Linux `netns` boots in milliseconds; container and warm Lima microVM sandboxes keep `inject`/`reset` iterations sub-second.

---

## 3. System Architecture

```text
┌───────────────────────────────────────────────────────────────────────────┐
│  Any Host OS (Linux / macOS / Windows) or CI Runner                       │
│                                                                           │
│  ┌────────────────────┐  ┌─────────────────────────┐  ┌────────────────┐  │
│  │ faultline CLI (Go) │  │ Embedded Web UI (Browser)│  │ faultline top  │  │
│  └─────────┬──────────┘  │ http://127.0.0.1:7433   │  │ (Terminal TUI) │  │
│            │             └────────────┬────────────┘  └───────┬────────┘  │
│            │     HTTP / WebSocket / UDS (JSON-RPC)            │           │
│            └──────────────────────────┼───────────────────────┘           │
│                                       ▼                                   │
│                  ┌────────────────────────────────────┐                   │
│                  │  Host Control Daemon (Go)          │                   │
│                  │  - Backend router & lifecycle      │                   │
│                  │  - Scenario runner & assertions    │                   │
│                  │  - Telemetry pub-sub & Web server  │                   │
│                  └──────────────────┬─────────────────┘                   │
│                                     │ Pluggable Backend Interface         │
│       ┌──────────────────┬──────────┴──────────┬──────────────────┐       │
│       ▼                  ▼                     ▼                  ▼       │
│  [native-netns]      [docker/podman]        [lima-vm]         [remote-ssh]│
│  Linux / CI / WSL2   macOS/Linux/Win     macOS(vz)/Linux(qemu) Remote VM  │
└───────┬──────────────────┬─────────────────────┬──────────────────┬───────┘
        └──────────────────┴──────────┬──────────┴──────────────────┘
                                      │ Forwarded UDS / Pipe / SSH Tunnel
                                      ▼
┌───────────────────────────────────────────────────────────────────────────┐
│  Isolated Linux Sandbox (netns / Container / Lima MicroVM)                │
│                                                                           │
│  ┌─────────────────────────────────────────────────────────────────────┐  │
│  │  faultline-agent (Static Go Linux arm64/amd64 binary)               │  │
│  │                                                                     │  │
│  │  • Network Engine   : tc-netem (latency/jitter/loss/corrupt/bw)     │  │
│  │                       nftables (blackhole, TCP RST, partitions)     │  │
│  │  • DNS Engine       : Embedded intercepting DNS proxy               │  │
│  │  • Resource Engine  : cgroups v2 (CPU, memory pressure, blkio)      │  │
│  │  • Disk Engine      : Loopback ext4 quota mounts (real ENOSPC)      │  │
│  │  • Telemetry/Pcap   : Interface counters, probes, tcpdump capture   │  │
│  └─────────────────────────────────────────────────────────────────────┘  │
│                                                                           │
│  ┌──────────────────────┐  ┌──────────────────────┐                       │
│  │  Workload A (app)    │  │  Workload B (db/api) │  (containers/procs)   │
│  └──────────────────────┘  └──────────────────────┘                       │
└───────────────────────────────────────────────────────────────────────────┘
```

### Pluggable Backend Matrix

| Backend | Target Platforms | Isolation Mechanism | Best For |
| :--- | :--- | :--- | :--- |
| **`native`** | Linux, WSL2, CI runners | Dedicated Linux `netns` + `cgroups v2` slice | Zero-VM overhead, millisecond startup, GitHub Actions / CI |
| **`docker`** | Linux, macOS, Windows | Lightweight Linux sandbox container (`NET_ADMIN`, `SYS_ADMIN`) via Docker/Podman/OrbStack/Colima | Universal one-command setup on any machine with Docker/Podman |
| **`lima`** | macOS (`vz`), Linux (`qemu`) | Full Linux microVM via Lima (`arm64` / `amd64`) | Full kernel isolation (real loopback `ENOSPC` ext4 mounts, clock skew, nested containers) |
| **`ssh`** *(Phase 4)* | Any remote Linux host | SSH-forwarded UDS to `faultline-agent` | Staging VMs, Raspberry Pi / edge hardware, cloud testbeds |

Auto-detection order (`--backend auto`):
- **Linux (with `CAP_NET_ADMIN` / rootless netns):** `native` → `docker` → `lima`
- **macOS:** `lima` (if `limactl` installed) → `docker`
- **Windows:** `docker` (or `native` when invoked inside WSL2)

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
- **Real `ENOSPC` (Disk Full):** Mounts a small loopback ext4 image (e.g., `64MB`) at a target path (e.g., `/var/lib/app/data`) and fills/truncates a ballast file inside it to trigger authentic `ENOSPC` without crashing the sandbox OS.
- **CPU / Memory / I/O Starvation:** Applies `cgroups v2` `cpu.max`, `memory.high`/`memory.max`, and `io.max` throttling to target containers or process groups.

### D. Clock Skew (Phase 4)
- Disables guest NTP and offsets sandbox clock (or injects `libfaketime` per workload) to test TLS certificate expiry, JWT validation, and distributed lease/lock timeouts.

---

## 5. Declarative Configuration (`faultline.yaml`)

Every project can check in a `faultline.yaml` to make failure reproduction one command (`faultline run flaky-sync`) on any developer laptop or CI runner:

```yaml
version: 1
name: edge-sync-sandbox

sandbox:
  backend: auto # auto | native | docker | lima
  cpus: 2
  memory: 2GiB
  disk: 10GiB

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

### Phase 1: Core Engine & CLI MVP (Complete)
**Goal:** Boot an isolated Linux microVM, inject real kernel network faults, verify with `ping`/`curl`/`iperf3`, and cleanly reset—all from `faultline` CLI.
- [x] Scaffold Go module (`go.mod`), `cmd/faultline`, `cmd/faultline-agent`, and `Makefile` (host CLI + cross-compiled static Linux `arm64`/`amd64` agent).
- [x] Create Lima base template (`templates/faultline-base.yaml`) with Ubuntu 24.04 cloud image, `iproute2`, `nftables`, `tcpdump`, and `faultline-agent` systemd unit.
- [x] Verify `sch_netem` and `nf_tables` kernel modules inside the Linux sandbox.
- [x] Implement `faultline-agent` JSON-RPC server over Unix socket.
- [x] Implement `tc-netem` + `nftables` (`table inet faultline`) driver with management-traffic exclusion and atomic `reset`.
- [x] Ship CLI commands: `faultline up`, `faultline status`, `faultline inject`, `faultline preset`, `faultline exec`, `faultline reset`, `faultline down`.

### Phase 2: Universal Backends, Declarative Scenarios, DNS & Disk/Resource Faults (Complete)
**Goal:** Make Faultline truly cross-platform (Linux, macOS, Windows, CI) and reproducible for real distributed-systems & edge bug reproduction.
- [x] Extract `internal/backend` interface (`Up`, `Down`, `Status`, `Exec`, `DialAgent`) and move Lima into `internal/backend/lima` (supporting both macOS `vz` and Linux `qemu`, `arm64` & `amd64`).
- [x] Implement `internal/backend/native` (Linux `ip netns` + `cgroups v2`, zero-VM mode for Linux workstations, WSL2, and CI).
- [x] Implement `internal/backend/docker` (Docker/Podman/Colima/OrbStack chaos sandbox container for Windows, macOS, and Linux).
- [x] `faultline.yaml` schema parser and timed scenario runner (`faultline run <scenario>`) with live step output and assertion exit codes (CI-friendly).
- [x] Embedded DNS fault proxy (`NXDOMAIN`, `SERVFAIL`, delay, timeout, spoof).
- [x] Scoped disk-full engine (loopback ext4 mount + ballast file for safe `ENOSPC`).
- [x] `cgroups v2` CPU, memory, and I/O throttling driver for container/process targets.
- [x] On-demand `.pcap` capture (`faultline pcap start/stop`) pulled straight to the host.

### Phase 3: Universal Web Cockpit & TUI (`faultline ui` / `faultline top`)
**Goal:** Give every developer (Linux, macOS, Windows, and remote SSH users) a fast, zero-Electron visual cockpit embedded directly in the single `faultline` binary and 100% synced with the CLI.
- [ ] Host Control Daemon (`faultline daemon`) with local HTTP + WebSocket API (and Unix socket / named pipe RPC) for real-time event & telemetry pub-sub.
- [ ] Embedded Web UI (`web/` built to static assets and bundled via `//go:embed`, launched with `faultline ui` on `http://127.0.0.1:7433`):
  - **Sandbox Sidebar:** Active backend (`native`/`docker`/`lima`), status, CPU/RAM, quick Start/Stop/Reset actions.
  - **Live Fault Console:** One-click preset cards + sliders for latency, jitter, loss, bandwidth, DNS, and resource faults.
  - **Telemetry & Timeline View:** Live RTT/drop sparklines overlaid with fault injection markers and workload logs.
- [ ] Optional terminal dashboard (`faultline top`) for headless Linux servers, WSL2, and SSH sessions.

### Phase 4: Multi-Node Topologies, Clock Skew, CI & Universal Release
**Goal:** Support realistic multi-service failure modes and ship polished cross-platform releases.
- [ ] Container/namespace-aware link faults (`from: service:a` → `to: service:b` asymmetric partitions and per-edge degradation).
- [ ] Interactive topology graph in the Web UI (click any edge to degrade or sever).
- [ ] Clock skew engine (VM clock offset + `libfaketime`).
- [ ] Remote SSH backend (`--backend ssh://user@host`) for staging VMs and edge devices.
- [ ] Universal release pipeline: GoReleaser binaries (`linux`/`darwin`/`windows` × `amd64`/`arm64`), Homebrew formula (macOS & Linux), Scoop/Winget (Windows), official Docker image, and a GitHub Action for CI chaos gates.

---

## 7. Planned Repository Structure

```text
faultline/
├── PLAN.md                      # This architecture & roadmap document
├── README.md                    # Quickstart & usage overview
├── Makefile                     # Build host CLI, cross-compile Linux agents, build embedded Web UI
├── go.mod
├── cmd/
│   ├── faultline/               # Universal CLI, host control daemon & embedded Web UI server
│   └── faultline-agent/         # Static Linux chaos agent (arm64 & amd64)
├── internal/
│   ├── protocol/                # Shared RPC request/response & telemetry types
│   ├── backend/                 # Pluggable sandbox backend interface + auto-detection
│   │   ├── lima/                # Lima microVM backend (macOS vz & Linux qemu)
│   │   ├── native/              # Zero-VM Linux netns + cgroups v2 backend (Linux / WSL2 / CI)
│   │   ├── docker/              # Docker/Podman container backend (Linux / macOS / Windows)
│   │   └── ssh/                 # Remote Linux SSH tunnel backend (Phase 4)
│   ├── manifest/                # faultline.yaml parser & scenario scheduler
│   ├── presets/                 # Built-in realistic network/fault profiles
│   ├── ui/                      # HTTP/WebSocket API + go:embed static Web UI handler
│   └── agent/
│       ├── netem/               # tc-netem & htb/flower qdisc driver
│       ├── nft/                 # nftables isolated table driver
│       ├── dns/                 # Embedded intercepting DNS proxy
│       ├── disk/                # Loopback ext4 ENOSPC simulator
│       └── cgroup/              # cgroups v2 CPU/mem/IO limiter
├── web/                         # Cross-platform Web UI source (embedded into cmd/faultline)
├── templates/
│   └── faultline-base.yaml      # Lima microVM template (vz / qemu)
└── examples/
    └── basic-flaky-api/         # Sample faultline.yaml + demo workload
```

---

## 8. Key Technical Risks & Mitigations

| Risk | Mitigation |
| :--- | :--- |
| **Breaking SSH / control plane** when injecting 100% loss or blackhole | Exclude management interfaces/ports and forwarded UDS/vsock from `nftables` & `tc` filters; prefer targeting sandbox veth/bridge interfaces or destination-filtered `htb` classes rather than blindly dropping all `eth0` traffic. |
| **Backend feature parity gaps** (e.g., loopback ext4 mounts or clock skew inside unprivileged Docker vs. Lima VM) | Declare per-backend capability flags (`SupportsDiskENOSPC`, `SupportsClockSkew`, `SupportsNetem`) so `faultline` clearly reports when a scenario needs `lima`/`native` vs. `docker`. |
| **Missing `sch_netem` kernel module** in minimal Linux cloud images or CI kernels | Auto-probe `sch_netem` and `nf_tables` on sandbox boot (`linux-modules-extra` fallback in Lima/VM; clear diagnostic on stripped CI kernels). |
| **Stale kernel rules after crash** | Scope all `nftables` rules to `table inet faultline` and track `tc` qdiscs per interface; agent runs full cleanup on startup and `SIGTERM`, and `native` backend deletes the dedicated `netns` on teardown. |
| **Cross-OS socket/transport differences** (Windows named pipes vs. Unix sockets) | Abstract transport behind `net.Conn` (Unix domain sockets on Linux/macOS, TCP loopback with ephemeral token or named pipes on Windows). |
