package app

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"espcrypt/internal/espcrypt"
)

func TestJoinPauseGrowsAndStops(t *testing.T) {
	last := time.Duration(0)
	for fails := 1; fails < 40; fails++ {
		p := joinPause(fails)
		if p < last || p < 4*time.Second || p > time.Minute {
			t.Fatalf("%d fails: %v after %v", fails, p, last)
		}
		last = p
	}
	if last != time.Minute {
		t.Fatal(last)
	}
}

func TestJoinErrorSaysWhatToDo(t *testing.T) {
	if s := joinError("espcrypt 49EF", os.ErrDeadlineExceeded).Error(); !strings.Contains(s, "closer to the router") {
		t.Fatal(s)
	}
	if s := joinError("espcrypt 49EF", errors.New("dial tcp: connect: connection refused")).Error(); !strings.Contains(s, "no free place") {
		t.Fatal(s)
	}
}

func TestOwnsSerial(t *testing.T) {
	a := &App{vaultdevs: map[string]*vaultDeviceConnection{"s3": {Info: VaultDeviceInfo{ID: "s3", Chip: "ESP32-S3", Serial: "AABBCCDDEEFF"}, Device: &espcrypt.Device{}}}}
	if !a.ownsSerial("ESP32-C3 112233445566") {
		t.Fatal("without a chosen espvault everything shows")
	}
	a.activeVaultID = "s3"
	for serial, want := range map[string]bool{"": true, "ESP32-S3 AABBCCDDEEFF": true, "ESP32-S3 DDEEFF": true, "ESP32-C3 112233445566": false} {
		if a.ownsSerial(serial) != want {
			t.Fatalf("%q: not %v", serial, want)
		}
	}
}
