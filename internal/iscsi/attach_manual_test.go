//go:build windows

package iscsi

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

type countDisk struct {
	fileDisk
	r, w atomic.Int64
}

func (c *countDisk) ReadAt(p []byte, off int64) (int, error)  { c.r.Add(int64(len(p))); return c.File.ReadAt(p, off) }
func (c *countDisk) WriteAt(p []byte, off int64) (int, error) { c.w.Add(int64(len(p))); return c.File.WriteAt(p, off) }

func drives() string {
	s := ""
	for l := 'D'; l <= 'Z'; l++ {
		if _, err := os.Stat(string(l) + `:\`); err == nil {
			s += string(l)
		}
	}
	return s
}

// TestAttachVeraCrypt: ISCSI_VC=<folder with vault.hc> go test -run TestAttachVeraCrypt ./internal/iscsi
func TestAttachVeraCrypt(t *testing.T) {
	dir := os.Getenv("ISCSI_VC")
	if dir == "" {
		t.Skip("manual test")
	}
	f, err := os.OpenFile(filepath.Join(dir, "vault.hc"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, _ := f.Stat()
	disk := &countDisk{fileDisk: fileDisk{f}}
	tg := &Target{IQN: "iqn.2026-12.nl.espcrypt:vc-" + strconv.FormatInt(time.Now().Unix(), 36), Serial: "ESPVTEST0003", Size: info.Size(), Disk: disk, Log: t.Logf}
	t.Log("drives before", drives())
	device, detach, err := Attach(context.Background(), tg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := detach(); err != nil {
			t.Log("detach:", err)
		}
		t.Logf("read %d written %d", disk.r.Load(), disk.w.Load())
	}()
	t.Log("device", device, "drives", drives(), "read so far", disk.r.Load())
	vc := `C:\Program Files\VeraCrypt\VeraCrypt.exe`
	cmd := exec.Command(vc, "/v", device, "/l", "Y", "/p", "test1234", "/q", "/s")
	err = cmd.Run()
	t.Logf("mount: %v; drives %s; read %d", err, drives(), disk.r.Load())
	if err := os.WriteFile(`Y:\hello.txt`, []byte("live!"), 0o600); err != nil {
		t.Error("write on Y:", err)
	}
	time.Sleep(2 * time.Second)
	out, err := exec.Command(vc, "/d", "Y", "/q", "/s").CombinedOutput()
	t.Logf("dismount: %v %s; drives %s; written %d", err, out, drives(), disk.w.Load())
}
