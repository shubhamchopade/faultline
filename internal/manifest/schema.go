package manifest

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/faultline-dev/faultline/internal/presets"
	"github.com/faultline-dev/faultline/internal/protocol"
)

// Percent unmarshals either numeric values (12.5) or percentage strings ("12.5%").
type Percent float64

func (p *Percent) UnmarshalYAML(value *yaml.Node) error {
	s := strings.TrimSpace(value.Value)
	s = strings.TrimSuffix(s, "%")
	if s == "" {
		*p = 0
		return nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return fmt.Errorf("invalid percentage %q: %w", value.Value, err)
	}
	if v < 0 || v > 100 {
		return fmt.Errorf("percentage %g out of range [0, 100]", v)
	}
	*p = Percent(v)
	return nil
}

// Manifest is the top-level declarative faultline.yaml schema.
type Manifest struct {
	Version   int                     `yaml:"version"`
	Name      string                  `yaml:"name"`
	Sandbox   SandboxSpec             `yaml:"sandbox"`
	Workloads WorkloadsSpec           `yaml:"workloads"`
	Presets   map[string]PresetSpec   `yaml:"presets"`
	Scenarios map[string]ScenarioSpec `yaml:"scenarios"`
}

type SandboxSpec struct {
	Backend string `yaml:"backend"`
	CPUs    int    `yaml:"cpus"`
	Memory  string `yaml:"memory"`
	Disk    string `yaml:"disk"`
	Image   string `yaml:"image"`
}

type WorkloadsSpec struct {
	Compose string `yaml:"compose"`
}

type PresetSpec struct {
	Description string        `yaml:"description"`
	Network     *NetworkSpec  `yaml:"network,omitempty"`
	DNS         *DNSSpec      `yaml:"dns,omitempty"`
	Disk        *DiskSpec     `yaml:"disk,omitempty"`
	Resource    *ResourceSpec `yaml:"resource,omitempty"`
}

type NetworkSpec struct {
	Target          string  `yaml:"target,omitempty"`
	Interface       string  `yaml:"interface,omitempty"`
	Latency         string  `yaml:"latency,omitempty"`
	Jitter          string  `yaml:"jitter,omitempty"`
	Distribution    string  `yaml:"distribution,omitempty"`
	Loss            Percent `yaml:"loss,omitempty"`
	LossCorrelation Percent `yaml:"loss_correlation,omitempty"`
	Corrupt         Percent `yaml:"corrupt,omitempty"`
	Duplicate       Percent `yaml:"duplicate,omitempty"`
	Reorder         Percent `yaml:"reorder,omitempty"`
	Bandwidth       string  `yaml:"bandwidth,omitempty"`
	Action          string  `yaml:"action,omitempty"`
	TargetCIDR      string  `yaml:"target_cidr,omitempty"`
	TargetPort      int     `yaml:"target_port,omitempty"`
	Protocol        string  `yaml:"protocol,omitempty"`
	Direction       string  `yaml:"direction,omitempty"`
}

func (n *NetworkSpec) ToProtocol(label string) protocol.NetworkFaultSpec {
	iface := n.Interface
	if iface == "" {
		iface = n.Target
	}
	return protocol.NetworkFaultSpec{
		Interface:       iface,
		Latency:         n.Latency,
		Jitter:          n.Jitter,
		Distribution:    n.Distribution,
		Loss:            float64(n.Loss),
		LossCorrelation: float64(n.LossCorrelation),
		Corrupt:         float64(n.Corrupt),
		Duplicate:       float64(n.Duplicate),
		Reorder:         float64(n.Reorder),
		Bandwidth:       n.Bandwidth,
		Action:          n.Action,
		TargetCIDR:      n.TargetCIDR,
		TargetPort:      n.TargetPort,
		Protocol:        n.Protocol,
		Direction:       n.Direction,
		Label:           label,
	}
}

type DNSSpec struct {
	Match   []string `yaml:"match"`
	Action  string   `yaml:"action"` // nxdomain, servfail, delay, timeout, spoof
	Delay   string   `yaml:"delay,omitempty"`
	SpoofIP string   `yaml:"spoof_ip,omitempty"`
}

type DiskSpec struct {
	Path        string  `yaml:"path"`
	SizeMB      int     `yaml:"size_mb"`
	FillPercent Percent `yaml:"fill_percent"`
}

type ResourceSpec struct {
	Target    string `yaml:"target,omitempty"`
	CPUQuota  string `yaml:"cpu_quota,omitempty"`  // e.g. "25%" or "25000 100000"
	MemoryMax string `yaml:"memory_max,omitempty"` // e.g. "128M"
	IOMax     string `yaml:"io_max,omitempty"`     // e.g. "rbps=1048576 wbps=1048576"
}

type ScenarioSpec struct {
	Description string     `yaml:"description"`
	Steps       []StepSpec `yaml:"steps"`
}

type StepSpec struct {
	At       string        `yaml:"at"`
	Apply    string        `yaml:"apply,omitempty"` // e.g. "preset:subway-tunnel"
	Network  *NetworkSpec  `yaml:"network,omitempty"`
	DNS      *DNSSpec      `yaml:"dns,omitempty"`
	Disk     *DiskSpec     `yaml:"disk,omitempty"`
	Resource *ResourceSpec `yaml:"resource,omitempty"`
	Reset    string        `yaml:"reset,omitempty"` // "all"
	Exec     []string      `yaml:"exec,omitempty"`
	Assert   *AssertSpec   `yaml:"assert,omitempty"`

	atDuration time.Duration
}

func (s StepSpec) AtDuration() time.Duration {
	return s.atDuration
}

type AssertSpec struct {
	HTTPGet      string   `yaml:"http_get,omitempty"`
	ExpectStatus int      `yaml:"expect_status,omitempty"`
	Timeout      string   `yaml:"timeout,omitempty"`
	Command      []string `yaml:"command,omitempty"`
}

// Load reads, parses, and validates a faultline.yaml file.
func Load(path string) (*Manifest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read manifest %s: %w", path, err)
	}
	return Parse(raw)
}

// Parse unmarshals and validates YAML bytes into a Manifest.
func Parse(raw []byte) (*Manifest, error) {
	var m Manifest
	if err := yaml.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse faultline.yaml: %w", err)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// Validate checks schema invariants, parses durations, and sorts scenario steps chronologically.
func (m *Manifest) Validate() error {
	if m.Version == 0 {
		m.Version = 1
	}
	if m.Version != 1 {
		return fmt.Errorf("unsupported manifest version %d (supported: 1)", m.Version)
	}

	for name, sc := range m.Scenarios {
		if len(sc.Steps) == 0 {
			return fmt.Errorf("scenario %q has no steps", name)
		}
		for i := range sc.Steps {
			st := &sc.Steps[i]
			if st.At == "" {
				st.atDuration = 0
			} else {
				d, err := time.ParseDuration(st.At)
				if err != nil {
					return fmt.Errorf("scenario %q step %d: invalid duration %q: %w", name, i, st.At, err)
				}
				if d < 0 {
					return fmt.Errorf("scenario %q step %d: negative duration %q", name, i, st.At)
				}
				st.atDuration = d
			}

			hasAction := st.Apply != "" || st.Network != nil || st.DNS != nil ||
				st.Disk != nil || st.Resource != nil || st.Reset != "" ||
				len(st.Exec) > 0 || st.Assert != nil
			if !hasAction {
				return fmt.Errorf("scenario %q step %d (at %s): step must define at least one action", name, i, st.At)
			}

			if st.Apply != "" {
				if !strings.HasPrefix(st.Apply, "preset:") {
					return fmt.Errorf("scenario %q step %d: unsupported apply target %q (expected preset:<name>)", name, i, st.Apply)
				}
				pName := strings.TrimPrefix(st.Apply, "preset:")
				if _, ok := m.Presets[pName]; !ok {
					if _, err := presets.Get(pName); err != nil {
						return fmt.Errorf("scenario %q step %d: unknown preset %q", name, i, pName)
					}
				}
			}
		}

		sort.SliceStable(sc.Steps, func(i, j int) bool {
			return sc.Steps[i].atDuration < sc.Steps[j].atDuration
		})
		m.Scenarios[name] = sc
	}
	return nil
}

// ScenarioNames returns sorted scenario names defined in the manifest.
func (m *Manifest) ScenarioNames() []string {
	names := make([]string, 0, len(m.Scenarios))
	for k := range m.Scenarios {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}
