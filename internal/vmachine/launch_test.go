package vmachine

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestLaunchAndQuit(t *testing.T) {
	info := Detect()
	if !info.Installed {
		t.Skip("QEMU is not installed")
	}
	dir := t.TempDir()
	disk := filepath.Join(dir, "disk.qcow2")
	if out, err := exec.Command(Locate("qemu-img"), "create", "-f", "qcow2", disk, "1G").CombinedOutput(); err != nil {
		t.Fatalf("qemu-img: %s", out)
	}
	vm := VM{Name: "test", OS: "linux", Arch: info.HostArch, MemoryMB: 512, CPUs: 1, Network: "nat", GPU: "none", SSHPort: 0}
	vars := filepath.Join(dir, "vars.fd")
	if vm.Arch == "aarch64" {
		_ = os.WriteFile(vars, make([]byte, 64<<20), 0o600)
	} else {
		vars = ""
	}
	port, err := freePort()
	if err != nil {
		t.Fatal(err)
	}
	l, err := BuildLaunch(vm, Paths{Disk: disk, Vars: vars}, port, 0, false, "")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(l.Binary, l.Args...)
	if out, err := cmd.StdoutPipe(); err == nil {
		_ = out
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var qerr error
	for i := 0; i < 40; i++ {
		time.Sleep(250 * time.Millisecond)
		if qerr = qmpCommand(port, "query-status"); qerr == nil {
			break
		}
	}
	if qerr != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("QMP never answered: %v (args %v)", qerr, l.Args)
	}
	if err := qmpCommand(port, "quit"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("QEMU did not quit")
	}
}
