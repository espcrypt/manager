package main

import (
	"sort"
	"sync"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// Boards the app is unlocking right now, by itself (a remembered passphrase,
// after a restore) or for the user. The UI shows every Unlock button for
// such a board as busy, so nobody starts a second unlock on top of it.
var unlockingDevs = struct {
	sync.Mutex
	m map[string]int
}{m: map[string]int{}}

func (a *App) unlockDevice(e *vaultDeviceConnection, pin string) error {
	a.markUnlocking(e.Info.ID, 1)
	defer a.markUnlocking(e.Info.ID, -1)
	err := e.Device.Unlock(pin)
	if err == nil {
		releaseLock(e.Info.Serial)
	}
	return err
}

func (a *App) markUnlocking(id string, d int) {
	unlockingDevs.Lock()
	unlockingDevs.m[id] += d
	if unlockingDevs.m[id] <= 0 {
		delete(unlockingDevs.m, id)
	}
	unlockingDevs.Unlock()
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "unlocking:changed", a.GetUnlocking())
	}
}

// GetUnlocking lists the IDs of the boards being unlocked right now.
func (a *App) GetUnlocking() []string {
	unlockingDevs.Lock()
	defer unlockingDevs.Unlock()
	ids := make([]string, 0, len(unlockingDevs.m))
	for id := range unlockingDevs.m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}
