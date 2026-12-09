package manifest

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/faultline-dev/faultline/internal/protocol"
)

type recordingExecutor struct {
	events []string
}

func (r *recordingExecutor) InjectNetwork(_ context.Context, spec protocol.NetworkFaultSpec) error {
	r.events = append(r.events, "net:"+spec.Label)
	return nil
}
func (r *recordingExecutor) InjectDNS(_ context.Context, spec DNSSpec) error {
	r.events = append(r.events, "dns:"+spec.Action)
	return nil
}
func (r *recordingExecutor) InjectDisk(_ context.Context, spec DiskSpec) error {
	r.events = append(r.events, "disk:"+spec.Path)
	return nil
}
func (r *recordingExecutor) InjectResource(_ context.Context, _ ResourceSpec) error {
	r.events = append(r.events, "resource")
	return nil
}
func (r *recordingExecutor) Reset(_ context.Context) error {
	r.events = append(r.events, "reset")
	return nil
}
func (r *recordingExecutor) Exec(_ context.Context, args []string) error {
	r.events = append(r.events, "exec:"+strings.Join(args, " "))
	return nil
}

const sampleYAML = `
version: 1
name: edge-sync-sandbox
sandbox:
  backend: auto
  cpus: 2
  memory: 2GiB
presets:
  custom-flaky:
    network:
      target: eth0
      latency: 180ms
      jitter: 40ms
      loss: 12%
      bandwidth: 512kbps
  dns-outage:
    dns:
      match: ["*.api.example.com"]
      action: servfail
scenarios:
  flaky-sync:
    description: "Verify retries across flaky network and DNS outage"
    steps:
      - at: 20ms
        apply: preset:dns-outage
      - at: 0s
        apply: preset:custom-flaky
      - at: 40ms
        reset: all
`

func TestParseAndValidate(t *testing.T) {
	m, err := Parse([]byte(sampleYAML))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if m.Name != "edge-sync-sandbox" {
		t.Fatalf("unexpected name %q", m.Name)
	}
	if m.Presets["custom-flaky"].Network.Loss != 12 {
		t.Fatalf("expected loss=12, got %v", m.Presets["custom-flaky"].Network.Loss)
	}
	// Steps should be sorted chronologically (0s, 20ms, 40ms).
	sc := m.Scenarios["flaky-sync"]
	if sc.Steps[0].At != "0s" || sc.Steps[1].At != "20ms" || sc.Steps[2].At != "40ms" {
		t.Fatalf("steps not sorted chronologically: %+v", sc.Steps)
	}
}

func TestParseValidationErrors(t *testing.T) {
	cases := []string{
		"version: 99\n",
		"version: 1\nscenarios:\n  bad:\n    steps:\n      - at: 0s\n        apply: preset:does-not-exist\n",
		"version: 1\nscenarios:\n  bad:\n    steps:\n      - at: nope\n        reset: all\n",
		"version: 1\nscenarios:\n  bad:\n    steps:\n      - at: 0s\n",
	}
	for i, c := range cases {
		if _, err := Parse([]byte(c)); err == nil {
			t.Fatalf("case %d: expected validation error", i)
		}
	}
}

func TestRunScenarioWithHTTPAssertion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	yml := sampleYAML + `      - at: 50ms
        assert:
          http_get: "` + srv.URL + `/healthz"
          expect_status: 200
`
	m, err := Parse([]byte(yml))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	exec := &recordingExecutor{}
	var out bytes.Buffer
	report, err := RunScenario(context.Background(), m, "flaky-sync", exec, RunOptions{
		Out:        &out,
		Speed:      10,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("RunScenario failed: %v\n%s", err, out.String())
	}
	if !report.Passed || len(report.Steps) != 4 {
		t.Fatalf("unexpected report: %+v", report)
	}
	wantEvents := []string{"net:preset:custom-flaky", "dns:servfail", "reset"}
	if strings.Join(exec.events, ",") != strings.Join(wantEvents, ",") {
		t.Fatalf("events = %v, want %v", exec.events, wantEvents)
	}

	// Failing assertion should return non-nil error and Passed=false.
	badYML := `
version: 1
scenarios:
  fail-check:
    steps:
      - at: 0s
        assert:
          http_get: "` + srv.URL + `/broken"
          expect_status: 200
`
	m2, err := Parse([]byte(badYML))
	if err != nil {
		t.Fatalf("Parse badYML: %v", err)
	}
	report2, err := RunScenario(context.Background(), m2, "fail-check", exec, RunOptions{
		Out:        &out,
		HTTPClient: srv.Client(),
	})
	if err == nil || report2.Passed {
		t.Fatalf("expected assertion failure, got err=%v passed=%v", err, report2.Passed)
	}
}
