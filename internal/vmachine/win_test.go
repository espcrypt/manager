package vmachine

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestWindowsISOScreen(t *testing.T) {
	iso, shot := os.Getenv("WIN_ISO"), os.Getenv("WIN_SHOT")
	if iso == "" || shot == "" || !Detect().Installed {
		t.Skip()
	}
	dir := t.TempDir()
	disk := filepath.Join(dir, "d.qcow2")
	_ = exec.Command(Locate("qemu-img"), "create", "-f", "qcow2", disk, "20G").Run()
	vars := filepath.Join(dir, "vars.fd")
	if err := makeVars("x86_64", vars); err != nil {
		t.Fatal(err)
	}
	un := filepath.Join(dir, "un")
	_ = os.MkdirAll(un, 0o700)
	_ = os.WriteFile(filepath.Join(un, "autounattend.xml"), []byte(Win11Unattend("x86_64")), 0o600)
	port, _ := freePort()
	vm := VM{Name: "w", OS: "windows", Arch: "x86_64", MemoryMB: 4096, CPUs: 4, Network: "nat", GPU: "std", Bypass: true}
	l, err := BuildLaunch(vm, Paths{Disk: disk, Vars: vars, ISO: iso, Unattend: un}, port, 0, false, "")
	if err != nil {
		t.Fatal(err)
	}
	args := append([]string{}, l.Args...)
	for i, a := range args {
		if a == "-display" {
			args[i+1] = "none"
		}
	}
	cmd := exec.Command(l.Binary, args...)
	cmd.Stderr = os.Stderr
	t.Log(args)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	defer func() { close(done); _ = qmpCommand(port, "quit"); _ = cmd.Wait() }()
	go pressAnyKey(port, done)
	for i := 1; i <= 4; i++ {
		time.Sleep(45 * time.Second)
		if err := qmpRaw(port, `{"execute":"screendump","arguments":{"filename":"`+shot+`-`+string(rune('0'+i))+`.ppm"}}`); err != nil {
			t.Log(err)
		}
	}
}
