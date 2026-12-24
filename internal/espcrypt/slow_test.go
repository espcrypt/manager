package espcrypt

import (
	"errors"
	"testing"
	"time"
)

type slowLink struct{ wait time.Duration }

func (l slowLink) Dial() (*Session, error) {
	time.Sleep(l.wait)
	return nil, errors.New("no answer")
}
func (slowLink) Transport() string { return "wifi" }
func (slowLink) Address() string   { return "192.0.2.1" }

func TestSlowBoardDoesNotHoldItsCaller(t *testing.T) {
	st := DeviceStatus{Chip: "ESP32-C3", DeviceID: "112233445566", Serial: "445566", StorageReady: true, Initialized: true, Unlocked: true}
	d := &Device{Link: slowLink{3 * time.Second}, last: st, lastAt: time.Now().Add(-time.Minute), who: identityOf(st)}
	began := time.Now()
	for range 5 {
		if got, err := d.CachedStatus(time.Second); err != nil || got.DeviceID != st.DeviceID {
			t.Fatalf("%+v %v", got, err)
		}
		if !d.PinVerified() || d.Serial() != "ESP32-C3 112233445566" || d.LegacySerial() != "ESP32-C3 445566" {
			t.Fatal("the last known status was lost")
		}
	}
	if took := time.Since(began); took > 1500*time.Millisecond {
		t.Fatalf("it took %v", took)
	}
}

func TestCachedStatusStillTellsOfAFailure(t *testing.T) {
	d := &Device{Link: slowLink{}, last: DeviceStatus{Unlocked: true}, lastAt: time.Now().Add(-time.Minute)}
	if _, err := d.CachedStatus(time.Second); err == nil {
		t.Fatal("a board that is gone gave a status")
	}
	if d.PinVerified() {
		t.Fatal("a board that is gone counts as unlocked")
	}
}
