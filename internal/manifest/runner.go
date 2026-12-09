package manifest

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/faultline-dev/faultline/internal/presets"
	"github.com/faultline-dev/faultline/internal/protocol"
)

// Executor abstracts sandbox fault & command operations for scenario execution and testing.
type Executor interface {
	InjectNetwork(ctx context.Context, spec protocol.NetworkFaultSpec) error
	InjectDNS(ctx context.Context, spec DNSSpec) error
	InjectDisk(ctx context.Context, spec DiskSpec) error
	InjectResource(ctx context.Context, spec ResourceSpec) error
	Reset(ctx context.Context) error
	Exec(ctx context.Context, args []string) error
}

// RunOptions configures scenario execution.
type RunOptions struct {
	DryRun     bool
	Speed      float64 // 1.0 = real time; >1 speeds up waits (useful for testing)
	Out        io.Writer
	HTTPClient *http.Client
}

// StepResult captures the outcome of a single scenario step.
type StepResult struct {
	At       time.Duration
	Summary  string
	Duration time.Duration
	Err      error
}

// RunReport summarizes a completed scenario run.
type RunReport struct {
	Scenario string
	Passed   bool
	Duration time.Duration
	Steps    []StepResult
}

// RunScenario executes a named scenario from the manifest chronologically.
func RunScenario(ctx context.Context, m *Manifest, scenarioName string, exec Executor, opts RunOptions) (*RunReport, error) {
	sc, ok := m.Scenarios[scenarioName]
	if !ok {
		return nil, fmt.Errorf("scenario %q not found in manifest (available: %s)", scenarioName, strings.Join(m.ScenarioNames(), ", "))
	}
	if opts.Out == nil {
		opts.Out = os.Stdout
	}
	if opts.Speed <= 0 {
		opts.Speed = 1.0
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: 5 * time.Second}
	}

	report := &RunReport{
		Scenario: scenarioName,
		Passed:   true,
	}
	runStart := time.Now()

	fmt.Fprintf(opts.Out, "Running scenario %q (%d steps)", scenarioName, len(sc.Steps))
	if sc.Description != "" {
		fmt.Fprintf(opts.Out, " — %s", sc.Description)
	}
	if opts.DryRun {
		fmt.Fprint(opts.Out, " [DRY RUN]")
	}
	fmt.Fprintln(opts.Out)

	var prevAt time.Duration
	for _, step := range sc.Steps {
		wait := step.atDuration - prevAt
		if wait > 0 && !opts.DryRun {
			scaled := time.Duration(float64(wait) / opts.Speed)
			select {
			case <-ctx.Done():
				report.Passed = false
				report.Duration = time.Since(runStart)
				return report, ctx.Err()
			case <-time.After(scaled):
			}
		}
		prevAt = step.atDuration

		stepStart := time.Now()
		summary := describeStep(step)
		fmt.Fprintf(opts.Out, "  [+%4.1fs] %s ... ", step.atDuration.Seconds(), summary)

		var stepErr error
		if !opts.DryRun {
			stepErr = executeStep(ctx, m, step, exec, opts.HTTPClient)
		}

		sr := StepResult{
			At:       step.atDuration,
			Summary:  summary,
			Duration: time.Since(stepStart),
			Err:      stepErr,
		}
		report.Steps = append(report.Steps, sr)

		if stepErr != nil {
			fmt.Fprintf(opts.Out, "FAIL (%v)\n", stepErr)
			report.Passed = false
			report.Duration = time.Since(runStart)
			return report, fmt.Errorf("step at %s (%s) failed: %w", step.At, summary, stepErr)
		}
		fmt.Fprintf(opts.Out, "OK (%dms)\n", sr.Duration.Milliseconds())
	}

	report.Duration = time.Since(runStart)
	fmt.Fprintf(opts.Out, "Scenario %q PASSED in %s.\n", scenarioName, report.Duration.Round(time.Millisecond))
	return report, nil
}

func executeStep(ctx context.Context, m *Manifest, step StepSpec, exec Executor, httpClient *http.Client) error {
	if step.Apply != "" {
		pName := strings.TrimPrefix(step.Apply, "preset:")
		if custom, ok := m.Presets[pName]; ok {
			if custom.Network != nil {
				if err := exec.InjectNetwork(ctx, custom.Network.ToProtocol("preset:"+pName)); err != nil {
					return err
				}
			}
			if custom.DNS != nil {
				if err := exec.InjectDNS(ctx, *custom.DNS); err != nil {
					return err
				}
			}
			if custom.Disk != nil {
				if err := exec.InjectDisk(ctx, *custom.Disk); err != nil {
					return err
				}
			}
			if custom.Resource != nil {
				if err := exec.InjectResource(ctx, *custom.Resource); err != nil {
					return err
				}
			}
		} else {
			p, err := presets.Get(pName)
			if err != nil {
				return err
			}
			if err := exec.InjectNetwork(ctx, p.Spec); err != nil {
				return err
			}
		}
	}

	if step.Network != nil {
		if err := exec.InjectNetwork(ctx, step.Network.ToProtocol("scenario:inline")); err != nil {
			return err
		}
	}
	if step.DNS != nil {
		if err := exec.InjectDNS(ctx, *step.DNS); err != nil {
			return err
		}
	}
	if step.Disk != nil {
		if err := exec.InjectDisk(ctx, *step.Disk); err != nil {
			return err
		}
	}
	if step.Resource != nil {
		if err := exec.InjectResource(ctx, *step.Resource); err != nil {
			return err
		}
	}
	if step.Reset != "" {
		if err := exec.Reset(ctx); err != nil {
			return err
		}
	}
	if len(step.Exec) > 0 {
		if err := exec.Exec(ctx, step.Exec); err != nil {
			return err
		}
	}
	if step.Assert != nil {
		if err := runAssert(ctx, *step.Assert, exec, httpClient); err != nil {
			return err
		}
	}
	return nil
}

func runAssert(ctx context.Context, a AssertSpec, exec Executor, httpClient *http.Client) error {
	assertCtx := ctx
	if a.Timeout != "" {
		if d, err := time.ParseDuration(a.Timeout); err == nil && d > 0 {
			var cancel context.CancelFunc
			assertCtx, cancel = context.WithTimeout(ctx, d)
			defer cancel()
		}
	}

	if a.HTTPGet != "" {
		req, err := http.NewRequestWithContext(assertCtx, http.MethodGet, a.HTTPGet, nil)
		if err != nil {
			return fmt.Errorf("build http assertion request: %w", err)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("http_get %s failed: %w", a.HTTPGet, err)
		}
		defer resp.Body.Close()
		want := a.ExpectStatus
		if want == 0 {
			want = http.StatusOK
		}
		if resp.StatusCode != want {
			return fmt.Errorf("http_get %s returned status %d, expected %d", a.HTTPGet, resp.StatusCode, want)
		}
	}

	if len(a.Command) > 0 {
		if err := exec.Exec(assertCtx, a.Command); err != nil {
			return fmt.Errorf("command assertion %q failed: %w", strings.Join(a.Command, " "), err)
		}
	}
	return nil
}

func describeStep(s StepSpec) string {
	var parts []string
	if s.Apply != "" {
		parts = append(parts, "apply "+s.Apply)
	}
	if s.Network != nil {
		parts = append(parts, "inject network")
	}
	if s.DNS != nil {
		parts = append(parts, "inject dns ("+s.DNS.Action+")")
	}
	if s.Disk != nil {
		parts = append(parts, "inject disk ("+s.Disk.Path+")")
	}
	if s.Resource != nil {
		parts = append(parts, "inject resource")
	}
	if s.Reset != "" {
		parts = append(parts, "reset "+s.Reset)
	}
	if len(s.Exec) > 0 {
		parts = append(parts, "exec "+strings.Join(s.Exec, " "))
	}
	if s.Assert != nil {
		if s.Assert.HTTPGet != "" {
			parts = append(parts, fmt.Sprintf("assert HTTP %s == %d", s.Assert.HTTPGet, s.Assert.ExpectStatus))
		}
		if len(s.Assert.Command) > 0 {
			parts = append(parts, "assert cmd "+strings.Join(s.Assert.Command, " "))
		}
	}
	return strings.Join(parts, "; ")
}
