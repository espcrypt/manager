package app

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"espcrypt/internal/away"
	"espcrypt/internal/espcrypt"
	"espcrypt/internal/front"
	"espcrypt/internal/vmachine"
)

func (a *App) awayLoop() {
	away.Watch(a.ctxOrBg(), a.awayRules, a.lockAway)
}

func (a *App) awayRules() away.Rules {
	s := a.GetSettings()
	return away.Rules{ScreenLock: s.LockOnScreenLock, Sleep: s.LockOnSleep, After: time.Duration(s.LockAfterMinutes) * time.Minute, Used: files.LastUsed}
}

var lockingAway atomic.Bool

// lockAway closes the vaults and locks the boards because nobody is there; a
// board that another computer uses stays open for that one. As
// after Lock, only the user unlocks them again, also with Stay unlocked on.
// It never loses work: a vault a program uses closes when that program is done.
func (a *App) lockAway(why away.Reason) {
	a.mu.Lock()
	entries := make([]*vaultDeviceConnection, 0, len(a.vaultdevs))
	for _, e := range a.vaultdevs {
		entries = append(entries, e)
	}
	a.mu.Unlock()
	open := a.anyVaultOpen()
	var unlocked []*vaultDeviceConnection
	for _, e := range entries {
		if st, ok := e.Device.LastStatus(10 * time.Minute); ok && st.Unlocked {
			unlocked = append(unlocked, e)
		}
	}
	holdAll(entries)
	forgetPasswords()
	revokeBridge()
	if len(unlocked) == 0 && !open {
		return
	}
	a.logf("info", "Locking: %s", why)
	front.Emit("app:away", nil)

	closed := make(chan struct{})
	go func() {
		defer close(closed)
		if a.closeUnused() || !lockingAway.CompareAndSwap(false, true) {
			return
		}
		a.notifyForce("A vault is still open", "Something still uses it. It closes as soon as that is done.", "vaults")
		go a.closeWhenUnused(entries)
	}()
	// Vaults first, as they may have to tell their server; but the board does
	// not wait for a slow one, and not at all when the computer goes to sleep.
	if why != away.Asleep {
		wait(closed, 10*time.Second)
	}
	boards := make(chan struct{})
	go func() {
		defer close(boards)
		var each sync.WaitGroup
		for _, e := range unlocked {
			each.Go(func() { a.lockHeld([]*vaultDeviceConnection{e}) })
		}
		each.Wait()
	}()
	if why == away.Asleep {
		wait(boards, 1500*time.Millisecond)
		wait(closed, 1500*time.Millisecond)
	}
}

func wait(done <-chan struct{}, limit time.Duration) {
	select {
	case <-done:
	case <-time.After(limit):
	}
}

// lockHeld locks boards, and tries again for one that does not answer now, for
// example because the computer went to sleep halfway. One the user unlocked
// meanwhile stays unlocked.
func (a *App) lockHeld(boards []*vaultDeviceConnection) {
	for try := 0; len(boards) > 0 && try < 20; try++ {
		if try > 0 {
			time.Sleep(3 * time.Second)
		}
		// A firmware update first ends.
		for a.romBusy.Load() != 0 {
			time.Sleep(time.Second)
		}
		var left []*vaultDeviceConnection
		for _, e := range boards {
			// It may be back under a new connection.
			if now := a.entryByDeviceID(e.Info.Serial); now != nil {
				e = now
			}
			if !heldLocked(e.Info.Serial) {
				continue
			}
			how, err := e.Device.Leave(a.pairedAs(e.Info.Serial))
			switch {
			case err != nil:
				left = append(left, e)
			case how == espcrypt.LeftLocked:
				a.logf("info", "%s locked", e.Info.Label)
			case how == espcrypt.LeftShared:
				a.logf("info", "%s stays open: another computer uses it", e.Info.Label)
				go a.lockAfterOthers(e.Info.Serial)
			default:
				a.logf("warn", "%s stays open: its firmware cannot tell whether another computer uses it", e.Info.Label)
				a.notifyForce(e.Info.Label+" stays open", "Another computer may be using it. Update its firmware so that it can tell.", "esp32")
			}
		}
		boards = left
		front.Emit("devices:changed", nil)
		front.Emit("device:changed", true)
	}
	for _, e := range boards {
		a.logf("warn", "%s could not be locked: it does not answer", e.Info.Label)
	}
}

// leaving has the boards that lockAfterOthers is busy with.
var leaving sync.Map

// lockAfterOthers locks a board as soon as the other computers are done with
// it too, for as long as nobody is back here.
func (a *App) lockAfterOthers(serial string) {
	id := strings.ToUpper(serial)
	if _, busy := leaving.LoadOrStore(id, true); busy {
		return
	}
	defer leaving.Delete(id)
	for {
		select {
		case <-a.ctxOrBg().Done():
			return
		case <-time.After(away.Again):
		}
		if !heldLocked(serial) || !away.Still(a.awayRules()) {
			return
		}
		e := a.entryByDeviceID(serial)
		if e == nil || a.romBusy.Load() != 0 {
			continue
		}
		if how, err := e.Device.Leave(a.pairedAs(serial)); err == nil && how != espcrypt.LeftShared {
			if how == espcrypt.LeftLocked {
				a.logf("info", "%s locked, now that no other computer uses it", e.Info.Label)
			}
			front.Emit("devices:changed", nil)
			front.Emit("device:changed", true)
			return
		}
	}
}

func (a *App) pairedAs(serial string) string {
	p, _ := a.pairing(serial)
	return p.KeyID
}

func (a *App) anyVaultOpen() bool {
	if len(a.desk().List()) > 0 {
		return true
	}
	for _, v := range a.vm.List() {
		if v.Mounted {
			return true
		}
	}
	return false
}

// closeUnused closes what nothing uses: not the vault of a running virtual
// machine, nor the servers while one runs or files are still copied.
func (a *App) closeUnused() bool {
	used := map[string]bool{}
	for _, m := range a.machines().List() {
		if m.Running {
			used[m.VaultID] = true
		}
	}
	all := true
	for _, v := range a.vm.List() {
		if !v.Mounted {
			continue
		}
		if used[v.ID] {
			all = false
			continue
		}
		if err := a.vm.Lock(a.ctxOrBg(), v.ID); err != nil {
			all = false
		}
	}
	a.mu.Lock()
	servers := a.srv
	a.mu.Unlock()
	if !all || servers == nil {
		a.emit("vaults:changed", nil)
		return all
	}
	if vmachine.AnyRunning() {
		return false
	}
	for _, t := range servers.Transfers() {
		if t.Ended == 0 {
			return false
		}
	}
	a.closeServers("", true)
	a.emit("vaults:changed", nil)
	return true
}

func (a *App) closeWhenUnused(boards []*vaultDeviceConnection) {
	defer lockingAway.Store(false)
	for {
		select {
		case <-a.ctxOrBg().Done():
			return
		case <-time.After(5 * time.Second):
		}
		for _, e := range boards {
			if !heldLocked(e.Info.Serial) {
				return // the user is back
			}
			// The same, at a board that stayed open for another computer.
			if st, ok := e.Device.LastStatus(time.Minute); ok && st.Unlocked && !away.Still(a.awayRules()) {
				return
			}
		}
		if a.closeUnused() {
			a.logf("info", "Closed the vaults, now that nothing uses them")
			return
		}
	}
}
