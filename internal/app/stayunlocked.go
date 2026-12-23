package app

import (
	"strings"
	"sync"
	"time"

	"espcrypt/internal/front"
)

var pins = struct {
	sync.Mutex
	m      map[string]string
	failed map[string]bool
	held   map[string]bool
}{m: map[string]string{}, failed: map[string]bool{}, held: map[string]bool{}}

// holdLocked keeps a board the user locked from being unlocked by the app.
func holdLocked(deviceID string) {
	pins.Lock()
	pins.held[strings.ToUpper(deviceID)] = true
	pins.Unlock()
}

func releaseLock(deviceID string) {
	pins.Lock()
	delete(pins.held, strings.ToUpper(deviceID))
	pins.Unlock()
}

func heldLocked(deviceID string) bool {
	pins.Lock()
	defer pins.Unlock()
	return pins.held[strings.ToUpper(deviceID)]
}

func (a *App) rememberPIN(deviceID, pin string) {
	if deviceID == "" || !a.GetSettings().StayUnlocked {
		return
	}
	pins.Lock()
	pins.m[strings.ToUpper(deviceID)] = pin
	delete(pins.failed, strings.ToUpper(deviceID))
	pins.Unlock()
}

func (a *App) forgetPIN(deviceID string) {
	pins.Lock()
	delete(pins.m, strings.ToUpper(deviceID))
	pins.Unlock()
}

// holdAll forgets every remembered passphrase, also of a board that is not
// connected now: it would open again by itself when it comes back.
func holdAll(connected []*vaultDeviceConnection) {
	pins.Lock()
	defer pins.Unlock()
	for id := range pins.m {
		pins.held[id] = true
	}
	clear(pins.m)
	for _, e := range connected {
		pins.held[strings.ToUpper(e.Info.Serial)] = true
	}
}

func remembered(id string) bool {
	pins.Lock()
	defer pins.Unlock()
	_, ok := pins.m[id]
	return ok
}

func (a *App) keepUnlocked(e *vaultDeviceConnection) {
	id := strings.ToUpper(e.Info.Serial)
	pins.Lock()
	pin, ok := pins.m[id]
	failed := pins.failed[id]
	held := pins.held[id]
	pins.Unlock()
	if !ok || failed || held || !a.GetSettings().StayUnlocked {
		return
	}
	st, err := e.Device.CachedStatus(statusFreshness(e, 2*time.Second))
	if err != nil || st.Busy || st.Unlocked || !st.Initialized {
		return
	}
	if err := a.unlockDevice(e, pin); err != nil {
		if !strings.Contains(err.Error(), "incorrect passphrase") {
			return
		}
		pins.Lock()
		pins.failed[id] = true
		pins.Unlock()
		a.logf("warn", "%s locked itself and the remembered passphrase no longer opens it: %v", e.Info.Label, err)
		return
	}
	if !remembered(id) {
		// It was locked on purpose while this was unlocking it.
		holdLocked(e.Info.Serial)
		_ = e.Device.Lock()
		return
	}
	why := "restart, sleep or USB reset"
	if st.ResetReason != "" {
		why = "restarted " + time.Duration(st.Uptime*float64(time.Second)).Round(time.Second).String() + " ago, reason: " + st.ResetReason
	}
	a.logf("info", "%s had locked itself (%s); unlocked it again", e.Info.Label, why)
	front.Emit("devices:changed", nil)
	front.Emit("device:changed", true)
}
