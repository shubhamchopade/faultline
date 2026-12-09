package presets

import (
	"fmt"
	"sort"

	"github.com/faultline-dev/faultline/internal/protocol"
)

// Preset is a named, realistic fault profile.
type Preset struct {
	Name        string
	Description string
	Spec        protocol.NetworkFaultSpec
}

var registry = map[string]Preset{
	"3g-poor": {
		Name:        "3g-poor",
		Description: "Congested 3G cellular link: 300ms ± 100ms, 5% loss, 384kbps",
		Spec: protocol.NetworkFaultSpec{
			Latency:         "300ms",
			Jitter:          "100ms",
			Distribution:    "normal",
			Loss:            5,
			LossCorrelation: 25,
			Bandwidth:       "384kbit",
			Label:           "preset:3g-poor",
		},
	},
	"hotel-wifi": {
		Name:        "hotel-wifi",
		Description: "Flaky hotel Wi-Fi: 90ms ± 40ms, 3% bursty loss, 1% reorder, 2mbps",
		Spec: protocol.NetworkFaultSpec{
			Latency:         "90ms",
			Jitter:          "40ms",
			Distribution:    "normal",
			Loss:            3,
			LossCorrelation: 25,
			Reorder:         1,
			Bandwidth:       "2mbit",
			Label:           "preset:hotel-wifi",
		},
	},
	"satellite": {
		Name:        "satellite",
		Description: "High-latency GEO satellite link: 650ms ± 60ms, 1.5% loss, 1.5mbps",
		Spec: protocol.NetworkFaultSpec{
			Latency:      "650ms",
			Jitter:       "60ms",
			Distribution: "normal",
			Loss:         1.5,
			Bandwidth:    "1500kbit",
			Label:        "preset:satellite",
		},
	},
	"subway-tunnel": {
		Name:        "subway-tunnel",
		Description: "Severe mobile dropout: 220ms ± 80ms, 12% correlated loss, 512kbps",
		Spec: protocol.NetworkFaultSpec{
			Latency:         "220ms",
			Jitter:          "80ms",
			Distribution:    "normal",
			Loss:            12,
			LossCorrelation: 40,
			Bandwidth:       "512kbit",
			Label:           "preset:subway-tunnel",
		},
	},
	"packet-storm": {
		Name:        "packet-storm",
		Description: "Aggressive impairment: 80ms ± 30ms, 15% loss, 5% corrupt, 5% duplicate",
		Spec: protocol.NetworkFaultSpec{
			Latency:   "80ms",
			Jitter:    "30ms",
			Loss:      15,
			Corrupt:   5,
			Duplicate: 5,
			Label:     "preset:packet-storm",
		},
	},
	"blackhole": {
		Name:        "blackhole",
		Description: "Silent packet drop (SSH/management traffic excluded)",
		Spec: protocol.NetworkFaultSpec{
			Action: "blackhole",
			Label:  "preset:blackhole",
		},
	},
	"tcp-reset": {
		Name:        "tcp-reset",
		Description: "Immediate TCP RST on outbound connections (SSH/management excluded)",
		Spec: protocol.NetworkFaultSpec{
			Action:   "reset",
			Protocol: "tcp",
			Label:    "preset:tcp-reset",
		},
	},
}

// Get returns a preset by name.
func Get(name string) (Preset, error) {
	p, ok := registry[name]
	if !ok {
		return Preset{}, fmt.Errorf("unknown preset %q (run 'faultline preset --list' to see available presets)", name)
	}
	return p, nil
}

// List returns all built-in presets sorted by name.
func List() []Preset {
	names := make([]string, 0, len(registry))
	for k := range registry {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make([]Preset, 0, len(names))
	for _, n := range names {
		out = append(out, registry[n])
	}
	return out
}
