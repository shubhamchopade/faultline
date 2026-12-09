package agent

import (
	"bufio"
	"context"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/faultline-dev/faultline/internal/protocol"
)

// DetectKernelVersion returns the Linux kernel release string (uname -r).
func DetectKernelVersion(ctx context.Context) string {
	out, err := exec.CommandContext(ctx, "uname", "-r").Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

// DetectDefaultInterface inspects the routing table to find the primary egress interface.
func DetectDefaultInterface(ctx context.Context) string {
	out, err := exec.CommandContext(ctx, "ip", "route", "show", "default").Output()
	if err == nil {
		fields := strings.Fields(string(out))
		for i := 0; i < len(fields)-1; i++ {
			if fields[i] == "dev" {
				return fields[i+1]
			}
		}
	}
	// Fallback: first non-loopback interface that is up.
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagLoopback == 0 && iface.Flags&net.FlagUp != 0 {
				return iface.Name
			}
		}
	}
	return "eth0"
}

// CheckNetemAvailable verifies `tc` exists and `sch_netem` is loaded or loadable.
func CheckNetemAvailable(ctx context.Context) bool {
	if _, err := exec.LookPath("tc"); err != nil {
		return false
	}
	// Try loading sch_netem if not already loaded.
	if err := exec.CommandContext(ctx, "modprobe", "sch_netem").Run(); err == nil {
		return true
	}
	// Fallback check: maybe sch_netem is built into the kernel (not a module).
	data, err := os.ReadFile("/proc/modules")
	if err == nil && strings.Contains(string(data), "sch_netem") {
		return true
	}
	// Check builtin modules list.
	kernel := DetectKernelVersion(ctx)
	builtin, err := os.ReadFile("/lib/modules/" + kernel + "/modules.builtin")
	if err == nil && strings.Contains(string(builtin), "sch_netem") {
		return true
	}
	return false
}

// CheckNFTAvailable verifies `nft` exists and can query the kernel.
func CheckNFTAvailable(ctx context.Context) bool {
	if _, err := exec.LookPath("nft"); err != nil {
		return false
	}
	return exec.CommandContext(ctx, "nft", "list", "tables").Run() == nil
}

// ReadInterfaceStats parses /proc/net/dev and attaches IPv4 addresses.
func ReadInterfaceStats(defaultIface string) []protocol.InterfaceStats {
	ipv4Map := map[string]string{}
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil {
					ipv4Map[iface.Name] = ipnet.IP.String()
					break
				}
			}
		}
	}

	f, err := os.Open("/proc/net/dev")
	if err != nil {
		return nil
	}
	defer f.Close()

	var stats []protocol.InterfaceStats
	scanner := bufio.NewScanner(f)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		if lineNum <= 2 {
			continue // skip headers
		}
		line := strings.TrimSpace(scanner.Text())
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		name := strings.TrimSpace(line[:colon])
		fields := strings.Fields(line[colon+1:])
		if len(fields) < 12 {
			continue
		}
		rxBytes, _ := strconv.ParseUint(fields[0], 10, 64)
		rxPkts, _ := strconv.ParseUint(fields[1], 10, 64)
		rxDrops, _ := strconv.ParseUint(fields[3], 10, 64)
		txBytes, _ := strconv.ParseUint(fields[8], 10, 64)
		txPkts, _ := strconv.ParseUint(fields[9], 10, 64)
		txDrops, _ := strconv.ParseUint(fields[11], 10, 64)

		stats = append(stats, protocol.InterfaceStats{
			Name:      name,
			IPv4:      ipv4Map[name],
			IsDefault: name == defaultIface,
			RxBytes:   rxBytes,
			RxPackets: rxPkts,
			RxDrops:   rxDrops,
			TxBytes:   txBytes,
			TxPackets: txPkts,
			TxDrops:   txDrops,
		})
	}
	return stats
}
