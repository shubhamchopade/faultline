# Faultline

A local-first **Mac Network Chaos & MicroVM Sandbox** powered by [Lima](https://lima-vm.io/) (`Virtualization.framework`), a Go in-VM chaos agent, and a native SwiftUI control plane.

Reproduce packet loss, jitter, asymmetric partitions, DNS failures, disk-full (`ENOSPC`), and CPU/memory starvation on macOS with **zero host pollution** and one declarative `faultline.yaml`.

## Project Status

Planning & architecture complete — see [PLAN.md](./PLAN.md) for the full system design, fault capabilities, `faultline.yaml` specification, and phased build roadmap.

## Prerequisites (macOS)

- macOS 14+ (Apple Silicon or Intel)
- [Lima](https://lima-vm.io/) (`brew install lima`)
- Go 1.23+ (for `faultline` CLI and Linux `faultline-agent`)
- Swift 6 toolchain (for `Faultline.app` in Phase 3)
