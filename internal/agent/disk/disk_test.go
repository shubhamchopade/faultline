package disk

import (
	"context"
	"strings"
	"testing"

	"github.com/faultline-dev/faultline/internal/protocol"
)

type fakeRunner struct {
	cmds []string
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	f.cmds = append(f.cmds, name+" "+strings.Join(args, " "))
	return "", nil
}

func TestValidateAndPlanApply(t *testing.T) {
	for _, bad := range []string{"", "relative/path", "/", "/etc", "/usr"} {
		if _, err := ValidateSpec(protocol.DiskFaultSpec{Path: bad}); err == nil {
			t.Fatalf("expected error for forbidden/invalid path %q", bad)
		}
	}

	cmds, err := PlanApply(protocol.DiskFaultSpec{
		Path:        "/var/lib/app/data",
		SizeMB:      32,
		FillPercent: 100,
	}, "/run/faultline/disks/test.img")
	if err != nil {
		t.Fatalf("PlanApply: %v", err)
	}
	if len(cmds) != 5 {
		t.Fatalf("expected 5 commands, got %d", len(cmds))
	}
	if strings.Join(cmds[0], " ") != "truncate -s 32M /run/faultline/disks/test.img" {
		t.Fatalf("unexpected cmd[0]: %v", cmds[0])
	}
	if strings.Join(cmds[3], " ") != "mount -o loop /run/faultline/disks/test.img /var/lib/app/data" {
		t.Fatalf("unexpected cmd[3]: %v", cmds[3])
	}
}

func TestApplyAndClearWithFakeRunner(t *testing.T) {
	fr := &fakeRunner{}
	d := NewDriver(fr, t.TempDir())

	executed, err := d.Apply(context.Background(), protocol.DiskFaultSpec{
		Path:        "/tmp/faultline-data",
		SizeMB:      16,
		FillPercent: 95,
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if len(executed) != 5 {
		t.Fatalf("expected 5 executed cmds, got %d", len(executed))
	}

	cleared, err := d.Clear(context.Background())
	if err != nil || cleared != 1 {
		t.Fatalf("Clear: cleared=%d err=%v", cleared, err)
	}
	if !strings.HasPrefix(fr.cmds[len(fr.cmds)-1], "umount -l /tmp/faultline-data") {
		t.Fatalf("expected umount command, got %q", fr.cmds[len(fr.cmds)-1])
	}
}
