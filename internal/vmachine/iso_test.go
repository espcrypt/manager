package vmachine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func bootISO(t *testing.T, osName string) string {
	info := Detect()
	if !info.Installed || os.Getenv("VM_ISO_TEST") == "" {
		t.Skip()
	}
	m := &Manager{}
	src, err := Resolve(context.Background(), "alpine", info.HostArch, false)
	if err != nil {
		t.Fatal(err)
	}
	iso, err := m.Download(context.Background(), src)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	disk := filepath.Join(dir, "d.qcow2")
	if out, err := exec.Command(Locate("qemu-img"), "create", "-f", "qcow2", disk, "2G").CombinedOutput(); err != nil {
		t.Fatalf("%s", out)
	}
	vars := ""
	if info.HostArch == "aarch64" {
		vars = filepath.Join(dir, "vars.fd")
		_ = os.WriteFile(vars, make([]byte, 64<<20), 0o600)
	}
	serial := filepath.Join(dir, "serial.log")
	vm := VM{Name: "t", OS: osName, Arch: info.HostArch, MemoryMB: 1024, CPUs: 2, Network: "nat", GPU: "none"}
	l, err := BuildLaunch(vm, Paths{Disk: disk, Vars: vars, ISO: iso}, 0, false, serial)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(l.Binary, l.Args...)
	q, err := attachMonitor(cmd, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = q.run("quit"); _ = cmd.Wait() }()
	var data []byte
	for i := 0; i < 60; i++ {
		time.Sleep(time.Second)
		data, _ = os.ReadFile(serial)
		if strings.Contains(string(data), "Alpine") || strings.Contains(string(data), "alpine") || strings.Contains(string(data), "Linux version") {
			return "ok"
		}
	}
	return string(data)
}

func TestISOLinux(t *testing.T) {
	if r := bootISO(t, "linux"); r != "ok" {
		t.Fatalf("ISO did not boot:\n%s", r)
	}
}

func TestISOWindowsStyle(t *testing.T) {
	if r := bootISO(t, "windows"); r != "ok" {
		t.Fatalf("ISO did not boot:\n%s", r)
	}
}
