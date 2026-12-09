# Faultline

A **universal local & CI chaos engineering sandbox** powered by pluggable Linux isolation backends (Lima microVMs, native Linux `netns`, Docker/Podman), a static Linux Go chaos agent, a single-binary CLI, and an embedded cross-platform Web UI.

Reproduce packet loss, jitter, asymmetric partitions, DNS failures, disk-full (`ENOSPC`), and CPU/memory starvation on **Linux, macOS, Windows (WSL2 / Docker), and CI runners** with **zero host pollution** and one declarative `faultline.yaml`.

## Project Status

- **Phase 1 (Core Engine & CLI MVP):** Complete — Lima microVM lifecycle, static Linux `faultline-agent` (`arm64`/`amd64`), `tc-netem` + `nftables` (`table inet faultline`) with SSH/management bypass, built-in presets, and atomic `reset`.
- **Phase 2 (Universal Backends, Scenarios & Extended Faults):** Complete — Pluggable `internal/backend` (`lima`, `docker`/Podman, `native` Linux `netns`), `--backend auto`, GitHub Actions CI, `faultline.yaml` scenario runner (`faultline run`), embedded DNS fault proxy (`faultline dns`), scoped disk `ENOSPC` (`faultline disk`), `cgroups v2` limits (`faultline resource`), and `.pcap` capture (`faultline pcap start/stop`).
- See [PLAN.md](./PLAN.md) for upcoming phases:
  - **Phase 3:** Universal embedded Web UI (`faultline ui`) + terminal dashboard (`faultline top`) — single Go binary, works on every OS.
  - **Phase 4:** Multi-node topologies, clock skew, remote SSH backend, and cross-platform releases (GoReleaser, Homebrew, Docker, GitHub Action).

## Prerequisites

- **Go 1.23+** (to build the `faultline` CLI and static Linux `faultline-agent`)
- **Sandbox backend** (currently Phase 1 uses [Lima](https://lima-vm.io/) on macOS/Linux; native Linux `netns` and Docker/Podman backends are planned for Phase 2)

## Quickstart

```bash
# Build host CLI and cross-compile static Linux agent (arm64 / amd64)
make build

# Boot the isolated sandbox and start faultline-agent
./bin/faultline up

# Inspect sandbox status & active faults
./bin/faultline status

# Inject kernel-level latency & jitter (SSH/management traffic is always excluded)
./bin/faultline inject --latency 200ms --jitter 30ms --distribution normal --loss 5

# Or apply a built-in realistic chaos preset
./bin/faultline preset --list
./bin/faultline preset subway-tunnel
./bin/faultline preset blackhole --target-cidr 1.1.1.1/32

# Run commands inside the sandbox to observe faults
./bin/faultline exec -- ping -c 4 1.1.1.1

# Atomically clear all kernel rules (<10ms)
./bin/faultline reset

# Stop (or --destroy) the sandbox
./bin/faultline down
```
