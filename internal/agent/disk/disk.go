package disk

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"

	"github.com/faultline-dev/faultline/internal/protocol"
)

// Runner executes system commands (mockable in tests).
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
}

type execRunner struct{}

func (execRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

type mountRecord struct {
	mountPath string
	imgPath   string
}

// Driver manages scoped loopback ext4 mounts and ballast files to simulate authentic ENOSPC.
type Driver struct {
	runner  Runner
	workDir string

	mu     sync.Mutex
	mounts map[string]mountRecord
}

func NewDriver(runner Runner, workDir string) *Driver {
	if runner == nil {
		runner = execRunner{}
	}
	if workDir == "" {
		workDir = "/run/faultline/disks"
	}
	return &Driver{
		runner:  runner,
		workDir: workDir,
		mounts:  make(map[string]mountRecord),
	}
}

var forbiddenPaths = map[string]bool{
	"/": true, "/bin": true, "/boot": true, "/dev": true, "/etc": true,
	"/lib": true, "/lib64": true, "/proc": true, "/root": true, "/run": true,
	"/sbin": true, "/sys": true, "/usr": true,
}

// ValidateSpec verifies the target path is safe and parameters are valid.
func ValidateSpec(spec protocol.DiskFaultSpec) (protocol.DiskFaultSpec, error) {
	p := filepath.Clean(strings.TrimSpace(spec.Path))
	if !filepath.IsAbs(p) || p == "" {
		return spec, fmt.Errorf("disk fault path must be an absolute path (got %q)", spec.Path)
	}
	if forbiddenPaths[p] {
		return spec, fmt.Errorf("refusing to mount ENOSPC loopback disk on critical system path %q", p)
	}
	spec.Path = p
	if spec.SizeMB <= 0 {
		spec.SizeMB = 64
	}
	if spec.FillPercent <= 0 {
		spec.FillPercent = 100
	}
	if spec.FillPercent > 100 {
		return spec, fmt.Errorf("fill_percent must be between 0 and 100 (got %g)", spec.FillPercent)
	}
	return spec, nil
}

// PlanApply builds the ordered commands to create, mount, and fill a scoped loopback ext4 disk.
func PlanApply(spec protocol.DiskFaultSpec, imgPath string) ([][]string, error) {
	s, err := ValidateSpec(spec)
	if err != nil {
		return nil, err
	}
	ballastPath := filepath.Join(s.Path, ".faultline-ballast")
	fillMB := int(math.Ceil(float64(s.SizeMB) * (s.FillPercent / 100.0)))
	if fillMB < 1 {
		fillMB = 1
	}

	cmds := [][]string{
		{"truncate", "-s", fmt.Sprintf("%dM", s.SizeMB), imgPath},
		{"mkfs.ext4", "-F", "-q", imgPath},
		{"mkdir", "-p", s.Path},
		{"mount", "-o", "loop", imgPath, s.Path},
		{"dd", "if=/dev/zero", "of=" + ballastPath, "bs=1M", fmt.Sprintf("count=%d", fillMB)},
	}
	return cmds, nil
}

func (d *Driver) imagePath(targetPath string) string {
	sum := sha256.Sum256([]byte(targetPath))
	return filepath.Join(d.workDir, "disk-"+hex.EncodeToString(sum[:])[:12]+".img")
}

// Apply creates and mounts a scoped loopback ext4 filesystem and fills it to trigger ENOSPC.
func (d *Driver) Apply(ctx context.Context, spec protocol.DiskFaultSpec) ([]string, error) {
	s, err := ValidateSpec(spec)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(d.workDir, 0o755); err != nil {
		return nil, fmt.Errorf("create disk workdir: %w", err)
	}

	imgPath := d.imagePath(s.Path)
	cmds, err := PlanApply(s, imgPath)
	if err != nil {
		return nil, err
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	var executed []string
	for i, argv := range cmds {
		out, err := d.runner.Run(ctx, argv[0], argv[1:]...)
		executed = append(executed, strings.Join(argv, " "))
		if err != nil {
			// For `dd` at 100% fill, ENOSPC ("No space left on device") is the expected success outcome!
			if i == len(cmds)-1 && s.FillPercent >= 99 && strings.Contains(strings.ToLower(out), "no space left") {
				break
			}
			return executed, fmt.Errorf("disk step %q failed: %w (%s)", strings.Join(argv, " "), err, out)
		}
	}

	d.mounts[s.Path] = mountRecord{mountPath: s.Path, imgPath: imgPath}
	return executed, nil
}

// Clear unmounts all Faultline loopback disks and deletes their backing images.
func (d *Driver) Clear(ctx context.Context) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	cleared := len(d.mounts)
	var firstErr error
	for path, rec := range d.mounts {
		ballast := filepath.Join(rec.mountPath, ".faultline-ballast")
		_ = os.Remove(ballast)
		if _, err := d.runner.Run(ctx, "umount", "-l", rec.mountPath); err != nil && firstErr == nil {
			firstErr = err
		}
		_ = os.Remove(rec.imgPath)
		delete(d.mounts, path)
	}
	return cleared, firstErr
}
