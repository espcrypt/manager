package vmachine

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestWindowBundleRuns(t *testing.T) {
	if runtime.GOOS != "darwin" || os.Getenv("VM_BUNDLE_TEST") == "" {
		t.Skip()
	}
	bin := Locate("qemu-system-aarch64")
	got := WindowBinary(bin, VM{ID: "testbundle", Name: "Test VM"})
	if !strings.Contains(got, "testbundle.app") {
		t.Fatalf("no bundle: %s", got)
	}
	cmd := exec.Command(got, "-L", "/opt/homebrew/share/qemu", "-accel", "hvf", "-machine", "virt", "-cpu", "host", "-S", "-display", "none", "-qmp", "unix:"+filepath.Join(t.TempDir(), "q.sock")+",server=on,wait=off")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		t.Fatalf("exited: %v", err)
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
	}
}
