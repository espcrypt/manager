package vmachine

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestGPUModes(t *testing.T) {
	info := Detect()
	if !info.Installed || os.Getenv("VM_GPU_TEST") == "" {
		t.Skip()
	}
	for _, gpu := range []string{"std", "virtio", "virtio-gl"} {
		dir := t.TempDir()
		disk := filepath.Join(dir, "d.qcow2")
		_ = exec.Command(Locate("qemu-img"), "create", "-f", "qcow2", disk, "1G").Run()
		vars := filepath.Join(dir, "vars.fd")
		_ = makeVars(info.HostArch, vars, map[string]int64{"aarch64": armFlash, "x86_64": 540672}[info.HostArch])
		vm := VM{Name: "g", OS: "linux", Arch: info.HostArch, MemoryMB: 1024, CPUs: 2, Network: "nat", GPU: gpu}
		l, err := BuildLaunch(vm, Paths{Disk: disk, Vars: vars}, 0, false, "")
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(l.Binary, l.Args...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		q, err := attachMonitor(cmd, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			t.Logf("%s: exited early: %v: %s", gpu, err, stderr.String())
		case <-time.After(6 * time.Second):
			t.Logf("%s: still running after 6s", gpu)
			_ = q.run("quit")
			<-done
		}
	}
}
