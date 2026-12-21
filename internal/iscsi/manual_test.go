package iscsi

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

type fileDisk struct{ *os.File }

func (f fileDisk) Flush() error { return f.Sync() }

// TestServeFile serves a file for a manual test with a real initiator:
// ISCSI_MANUAL=<folder> go test -run TestServeFile ./internal/iscsi
func TestServeFile(t *testing.T) {
	dir := os.Getenv("ISCSI_MANUAL")
	if dir == "" {
		t.Skip("manual test")
	}
	f, err := os.OpenFile(filepath.Join(dir, "disk.bin"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	head := bytes.Repeat([]byte("ESPCRYPT"), 64)
	_, _ = f.WriteAt(head, 0)
	_ = f.Truncate(64 << 20)
	iqn := "iqn.2026-12.nl.espcrypt:test-" + strconv.FormatInt(time.Now().Unix(), 36)
	_ = os.WriteFile(filepath.Join(dir, "iqn"), []byte(iqn), 0o600)
	tg := &Target{IQN: iqn, Serial: "ESPTEST0001", Size: 64 << 20, Disk: fileDisk{f}, Log: t.Logf}
	port, err := tg.Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer tg.Close()
	_ = os.WriteFile(filepath.Join(dir, "port"), []byte(strconv.Itoa(port)), 0o600)
	for i := 0; i < 600; i++ {
		if _, err := os.Stat(filepath.Join(dir, "stop")); err == nil {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}
