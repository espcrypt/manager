package app

import (
	"errors"
	"sort"
	"strings"
	"time"

	"espcrypt/internal/esp"
	"espcrypt/internal/espcrypt"
	"espcrypt/internal/firmware"
	"espcrypt/internal/front"
)

// Plugging in or unplugging an espvault shows within about two seconds: the
// ports are listed every second, and a port has to be missing twice in a row
// (a board that restarts drops off the bus for a moment).
const (
	portWatchInterval   = time.Second
	autoConnectInterval = 3 * time.Second
	vanishScans         = 2
)

var missingScans = map[string]int{}

func (a *App) autoConnectLoop() {
	go a.portWatchLoop()
	for {
		if a.ctx != nil {
			select {
			case <-a.ctx.Done():
				return
			default:
			}
		}
		if a.romBusy.Load() == 0 {
			a.restorePendingPasskeys()
			a.mirrorTick(false)
		}
		time.Sleep(autoConnectInterval)
	}
}

func (a *App) portWatchLoop() {
	failed := map[string]time.Time{}
	for {
		if a.ctx != nil {
			select {
			case <-a.ctx.Done():
				return
			default:
			}
		}
		if a.romBusy.Load() == 0 {
			a.autoConnectOnce(failed, a.GetSettings().AutoConnect)
		}
		time.Sleep(portWatchInterval)
	}
}

// Notices unplugged boards always, and connects new ones when connect is true.
func (a *App) autoConnectOnce(failed map[string]time.Time, connect bool) {
	ports, err := esp.ListPorts()
	if err != nil {
		return
	}
	present := map[string]bool{}
	for _, p := range ports {
		present[strings.ToUpper(p.Name)] = true
	}
	a.dropVanishedDevices(present)
	for port := range silentBoards {
		if !present[strings.ToUpper(port)] {
			delete(silentBoards, port)
		}
	}
	a.mu.Lock()
	for port := range a.userDisconnected {
		if !present[port] {
			delete(a.userDisconnected, port)
		}
	}
	a.mu.Unlock()
	if !connect {
		return
	}

	type found struct {
		dev *espcrypt.Device
		st  espcrypt.DeviceStatus
	}
	var answered []found
	for _, p := range ports {
		if !p.USBJTAG && !p.Vault {
			continue
		}
		a.mu.Lock()
		skip := a.userDisconnected[strings.ToUpper(p.Name)]
		a.mu.Unlock()
		if skip {
			continue
		}
		if _, registered := a.vaultDeviceForPort(p.Name); registered {
			delete(failed, p.Name)
			delete(silentBoards, p.Name)
			continue
		}

		if t, ok := failed[p.Name]; ok && time.Since(t) < 4*time.Second {
			continue
		}
		if a.romBusy.Load() != 0 {
			break
		}

		probe := &espcrypt.Device{Port: p.Name}
		st, err := probe.Status()
		if err == nil && st.Recovery {
			a.restoreFirmware(probe, st)
			failed[p.Name] = time.Now()
			continue
		}
		if err != nil || (!espcrypt.SupportedChip(st.Chip)) {
			probe.Close()
			if err != nil && p.USBJTAG && a.isKnownBoard(p.Serial) {
				a.reviveBoard(p.Name)
			}
			failed[p.Name] = time.Now()
			continue
		}
		delete(failed, p.Name)
		delete(silentBoards, p.Name)
		answered = append(answered, found{probe, st})
	}

	preferred := a.GetSettings().ActiveVaultID
	sort.SliceStable(answered, func(i, j int) bool {
		return vaultDeviceID(answered[i].st, answered[i].dev.Port) == preferred
	})
	for _, f := range answered {
		if a.romBusy.Load() != 0 {
			f.dev.Close()
			continue
		}
		a.deviceSwitchMu.Lock()
		err := a.registerVaultDevice(f.dev, f.st)
		a.deviceSwitchMu.Unlock()
		if err != nil {
			a.logf("warn", "Auto-connect on %s failed: %v", f.dev.Port, err)
		}
	}
}

// silentBoards: espvaults on USB that do not answer. Only used by the port
// watch loop.
type silentBoard struct {
	since  time.Time
	forced int
}

var silentBoards = map[string]*silentBoard{}

// reviveBoard restarts an espvault that is plugged in but says nothing, so
// that nobody has to pull it out or look for it under Firmware. An ESP32-C3
// can start in the loader of the chip, where it waits for new firmware; that
// one is restarted at once. Any other gets time first: it may be busy.
func (a *App) reviveBoard(port string) {
	b := silentBoards[port]
	if b == nil {
		b = &silentBoard{since: time.Now()}
		silentBoards[port] = b
	}
	force := b.forced < 2 && time.Since(b.since) > time.Duration(b.forced+1)*20*time.Second
	a.romBusy.Add(1)
	defer a.romBusy.Add(-1)
	restarted, err := esp.Revive(port, force, nil)
	if force {
		b.forced++
	}
	switch {
	case restarted && err == nil:
		a.logf("info", "[ESP32] The espvault on %s did not answer; it was restarted", port)
	case restarted:
		a.logf("warn", "[ESP32] The espvault on %s does not answer, also not after a restart: %v", port, err)
	}
}

// restoreFirmware puts the firmware back on a board that stays in its
// recovery: an update broke off, or its firmware is damaged. The first sight
// of it is left alone, since another program may be updating it.
func (a *App) restoreFirmware(dev *espcrypt.Device, st espcrypt.DeviceStatus) {
	defer dev.Close()
	first, seen := recoverySeen[st.DeviceID]
	if !seen || time.Since(first) > 10*time.Minute {
		recoverySeen[st.DeviceID] = time.Now()
		return
	}
	if time.Since(first) < 20*time.Second {
		return
	}
	a.romBusy.Add(1)
	defer a.romBusy.Add(-1)
	a.logf("warn", "[ESP32] %s is in its recovery; putting the firmware back (its data stays)", st.DeviceID)
	err := firmware.Restore(dev, st, func(done, total int) { a.progress("vaultupdate", done, total, "Putting the firmware back…") })
	delete(recoverySeen, st.DeviceID)
	if err != nil && !errors.Is(err, espcrypt.ErrNoUpdateReply) {
		a.logf("error", "[ESP32] Could not put the firmware back on %s: %v", st.DeviceID, err)
		return
	}
	a.logf("info", "[ESP32] Firmware put back on %s; it restarts", st.DeviceID)
}

// Only used by the port watch loop.
var recoverySeen = map[string]time.Time{}

func (a *App) dropVanishedDevices(present map[string]bool) {
	type gone struct {
		id    string
		entry *vaultDeviceConnection
	}
	var removed []gone
	activeGone := false
	a.mu.Lock()
	for id, entry := range a.vaultdevs {
		port := strings.ToUpper(entry.Info.Port)
		if present[port] || isRemotePort(entry.Info.Port) {
			delete(missingScans, port)
			continue
		}
		missingScans[port]++
		if missingScans[port] < vanishScans {
			continue
		}
		delete(missingScans, port)
		delete(a.vaultdevs, id)
		if a.activeVaultID == id {
			a.activeVaultID = ""
			activeGone = true
		}
		removed = append(removed, gone{id, entry})
	}
	a.mu.Unlock()
	if len(removed) == 0 {
		return
	}
	for _, g := range removed {
		a.lockVaultsOnRemoval(g.entry.Info)
	}
	for _, g := range removed {
		g.entry.Device.Retire()
		a.logf("warn", "%s was unplugged from %s", g.entry.Info.Label, g.entry.Info.Port)
	}
	front.Emit("devices:changed", nil)
	front.Emit("device:changed", !activeGone)
}
