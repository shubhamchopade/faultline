package protocol

import (
	"encoding/json"
	"time"
)

const JSONRPCVersion = "2.0"

// RPC Method names.
const (
	MethodHealth       = "health"
	MethodStatus       = "status"
	MethodNetInject    = "net.inject"
	MethodDNSInject    = "dns.inject"
	MethodDiskInject   = "disk.inject"
	MethodCgroupInject = "cgroup.inject"
	MethodPcapStart    = "pcap.start"
	MethodPcapStop     = "pcap.stop"
	MethodReset        = "reset"
)

// Request is a JSON-RPC 2.0 request envelope.
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      uint64          `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Response is a JSON-RPC 2.0 response envelope.
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      uint64          `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError represents a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *RPCError) Error() string {
	return e.Message
}

// Standard JSON-RPC 2.0 error codes.
const (
	ErrCodeParse          = -32700
	ErrCodeInvalidRequest = -32600
	ErrCodeMethodNotFound = -32601
	ErrCodeInvalidParams  = -32602
	ErrCodeInternal       = -32603
)

// NetworkFaultSpec describes a kernel-level network fault to inject inside the microVM.
type NetworkFaultSpec struct {
	Interface       string  `json:"interface,omitempty"`        // Default: auto-detected primary interface (e.g. eth0)
	Latency         string  `json:"latency,omitempty"`          // e.g. "200ms"
	Jitter          string  `json:"jitter,omitempty"`           // e.g. "50ms"
	Distribution    string  `json:"distribution,omitempty"`     // "normal", "pareto", "paretonormal"
	Loss            float64 `json:"loss,omitempty"`             // Percentage 0..100
	LossCorrelation float64 `json:"loss_correlation,omitempty"` // Percentage 0..100 for bursty loss
	Corrupt         float64 `json:"corrupt,omitempty"`          // Percentage 0..100
	Duplicate       float64 `json:"duplicate,omitempty"`        // Percentage 0..100
	Reorder         float64 `json:"reorder,omitempty"`          // Percentage 0..100
	Bandwidth       string  `json:"bandwidth,omitempty"`        // e.g. "512kbps", "1mbps", "2mbit"
	Action          string  `json:"action,omitempty"`           // "", "degrade", "blackhole", "reset"
	TargetCIDR      string  `json:"target_cidr,omitempty"`      // Optional CIDR scope (e.g. "1.1.1.1/32")
	TargetPort      int     `json:"target_port,omitempty"`      // Optional TCP/UDP destination port
	Protocol        string  `json:"protocol,omitempty"`         // Optional: "tcp", "udp", "icmp", "all"
	Direction       string  `json:"direction,omitempty"`        // Optional: "egress" (default), "ingress", "both"
	Label           string  `json:"label,omitempty"`            // Human label, e.g. "preset:subway-tunnel"
}

// DNSFaultSpec describes an intercepting DNS fault rule inside the sandbox.
type DNSFaultSpec struct {
	Match   []string `json:"match"`              // Domain globs, e.g. ["*.stripe.com", "db.internal"]
	Action  string   `json:"action"`             // "nxdomain", "servfail", "delay", "timeout", "spoof"
	Delay   string   `json:"delay,omitempty"`    // Artificial resolution delay (e.g. "2000ms")
	SpoofIP string   `json:"spoof_ip,omitempty"` // IPv4/IPv6 address for action="spoof"
	Label   string   `json:"label,omitempty"`
}

// DiskFaultSpec describes a scoped loopback ext4 ENOSPC fault.
type DiskFaultSpec struct {
	Path        string  `json:"path"`                   // Target mount path (e.g. "/var/lib/app/data")
	SizeMB      int     `json:"size_mb,omitempty"`      // Loopback ext4 image size in MB (default 64)
	FillPercent float64 `json:"fill_percent,omitempty"` // 0..100 (default 100 -> ENOSPC)
	Label       string  `json:"label,omitempty"`
}

// CgroupFaultSpec describes cgroups v2 CPU/memory/IO throttling limits.
type CgroupFaultSpec struct {
	Target    string `json:"target,omitempty"`     // Cgroup relative path (default: "faultline")
	CPUQuota  string `json:"cpu_quota,omitempty"`  // e.g. "25%" or "25000 100000"
	MemoryMax string `json:"memory_max,omitempty"` // e.g. "128M", "256MiB"
	IOMax     string `json:"io_max,omitempty"`     // e.g. "8:0 rbps=1048576 wbps=1048576"
	Label     string `json:"label,omitempty"`
}

// PcapStartParams configures an on-demand packet capture inside the sandbox.
type PcapStartParams struct {
	Interface string `json:"interface,omitempty"`
	Filter    string `json:"filter,omitempty"`
	SnapLen   int    `json:"snap_len,omitempty"`
}

// PcapResult is returned by pcap.start and pcap.stop.
type PcapResult struct {
	Active     bool   `json:"active"`
	Interface  string `json:"interface,omitempty"`
	FilePath   string `json:"file_path,omitempty"`
	Bytes      int64  `json:"bytes,omitempty"`
	DataBase64 string `json:"data_base64,omitempty"`
}

// ActiveFault represents a currently applied fault tracked by the agent.
type ActiveFault struct {
	ID         string           `json:"id"`
	Kind       string           `json:"kind"` // "netem", "nft", "dns", "disk", "cgroup"
	AppliedAt  time.Time        `json:"applied_at"`
	Spec       NetworkFaultSpec `json:"spec,omitempty"`
	DNSSpec    *DNSFaultSpec    `json:"dns_spec,omitempty"`
	DiskSpec   *DiskFaultSpec   `json:"disk_spec,omitempty"`
	CgroupSpec *CgroupFaultSpec `json:"cgroup_spec,omitempty"`
	Summary    string           `json:"summary,omitempty"`
}

// InterfaceStats reports basic kernel counters from /proc/net/dev.
type InterfaceStats struct {
	Name      string `json:"name"`
	IPv4      string `json:"ipv4,omitempty"`
	IsDefault bool   `json:"is_default,omitempty"`
	RxBytes   uint64 `json:"rx_bytes"`
	RxPackets uint64 `json:"rx_packets"`
	RxDrops   uint64 `json:"rx_drops"`
	TxBytes   uint64 `json:"tx_bytes"`
	TxPackets uint64 `json:"tx_packets"`
	TxDrops   uint64 `json:"tx_drops"`
}

// HealthResult is returned by the "health" RPC method.
type HealthResult struct {
	OK               bool     `json:"ok"`
	Version          string   `json:"version"`
	Hostname         string   `json:"hostname"`
	Kernel           string   `json:"kernel"`
	DefaultInterface string   `json:"default_interface"`
	HasNetem         bool     `json:"has_netem"`
	HasNFT           bool     `json:"has_nft"`
	ActiveFaults     int      `json:"active_faults"`
	Capabilities     []string `json:"capabilities"`
}

// StatusResult is returned by the "status" RPC method.
type StatusResult struct {
	Version          string           `json:"version"`
	Hostname         string           `json:"hostname"`
	Kernel           string           `json:"kernel"`
	UptimeSeconds    int64            `json:"uptime_seconds"`
	DefaultInterface string           `json:"default_interface"`
	HasNetem         bool             `json:"has_netem"`
	HasNFT           bool             `json:"has_nft"`
	ActiveFaults     []ActiveFault    `json:"active_faults"`
	Interfaces       []InterfaceStats `json:"interfaces"`
}

// InjectResult is returned by "net.inject".
type InjectResult struct {
	Fault      ActiveFault `json:"fault"`
	Commands   []string    `json:"commands,omitempty"`
	DurationMs int64       `json:"duration_ms"`
}

// ResetResult is returned by "reset".
type ResetResult struct {
	ClearedFaults int      `json:"cleared_faults"`
	Interfaces    []string `json:"interfaces,omitempty"`
	NFTCleared    bool     `json:"nft_cleared"`
	DurationMs    int64    `json:"duration_ms"`
}
