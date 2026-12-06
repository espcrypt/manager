package main

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"espcrypt/internal/espcrypt"
)

type WirelessPairing struct {
	espcrypt.Pairing
	Chip   string `json:"chip"`
	LastIP string `json:"lastIp,omitempty"`

	WiFi bool `json:"wifi"`
	// BLE: the espvault has Bluetooth on; the app looks for it there when it
	// is not on USB or Wi-Fi.
	BLE bool `json:"ble"`
}

type WirelessInfo struct {
	DeviceID  string                `json:"deviceId"`
	Label     string                `json:"label"`
	Transport string                `json:"transport"`
	Supported bool                  `json:"supported"`
	Radio     *espcrypt.RadioStatus `json:"radio"`
	Paired    bool                  `json:"paired"`
	PairedAs  string                `json:"pairedAs"`
	Name      string                `json:"name"`
	LastCrash string                `json:"lastCrash"`
}

type WirelessConfig struct {
	Features map[string]bool `json:"features"`
	SSID     *string         `json:"ssid"`
	Password *string         `json:"password"`
	NewName  bool            `json:"newName"`
}

const (
	remoteScanInterval = 5 * time.Second

	remoteLostAfter  = 30 * time.Second
	remotePrefixWiFi = "wifi://"
	remotePrefixBLE  = "ble://"
	// A Bluetooth search takes seconds and the radio; not every round.
	bleRetryInterval = 20 * time.Second
)

func isRemotePort(port string) bool {
	return strings.HasPrefix(port, remotePrefixWiFi) || strings.HasPrefix(port, remotePrefixBLE)
}

func transportOf(port string) string {
	switch {
	case strings.HasPrefix(port, remotePrefixWiFi):
		return "wifi"
	case strings.HasPrefix(port, remotePrefixBLE):
		return "ble"
	}
	return "usb"
}

var bleTried = map[string]time.Time{}

// A Bluetooth search for boards not on Wi-Fi, as often as the TUI does it;
// lastBLEScan is only touched with bleBusy held.
const bleScanEvery = 15 * time.Second

var lastBLEScan time.Time

func (a *App) entryByDeviceID(deviceID string) *vaultDeviceConnection {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, e := range a.vaultdevs {
		if strings.EqualFold(e.Info.Serial, deviceID) {
			return e
		}
	}
	return nil
}

func (a *App) pairing(deviceID string) (WirelessPairing, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	p, ok := a.settings.Wireless[strings.ToUpper(deviceID)]
	return p, ok
}

func (a *App) savePairing(p WirelessPairing) {
	a.mu.Lock()
	if a.settings.Wireless == nil {
		a.settings.Wireless = map[string]WirelessPairing{}
	}
	a.settings.Wireless[strings.ToUpper(p.DeviceID)] = p
	a.mu.Unlock()
	_ = a.persistSettings()
}

func (a *App) usbEntry(id string) (*vaultDeviceConnection, error) {
	a.mu.Lock()
	e := a.vaultdevs[id]
	a.mu.Unlock()
	if e == nil {
		return nil, errors.New("connect this espvault first")
	}
	if isRemotePort(e.Info.Port) {
		return nil, errors.New("wireless settings can only be changed over USB: plug the ESP32 in")
	}
	return e, nil
}

func (a *App) GetWireless(id string) (WirelessInfo, error) {
	a.mu.Lock()
	e := a.vaultdevs[id]
	a.mu.Unlock()
	if e == nil {
		return WirelessInfo{}, errors.New("connect this espvault first")
	}
	info := WirelessInfo{DeviceID: e.Info.Serial, Label: e.Info.Label, Transport: transportOf(e.Info.Port)}
	if p, ok := a.pairing(e.Info.Serial); ok {
		info.Paired, info.PairedAs, info.Name = true, p.KeyID, p.Name
	}
	if st, err := e.Device.CachedStatus(5 * time.Second); err == nil {
		info.LastCrash = st.LastCrash
	}
	if info.Transport != "usb" {
		st, err := e.Device.CachedStatus(5 * time.Second)
		if err != nil {
			return info, err
		}
		info.Supported, info.Radio = st.Radio != nil, st.Radio
		return info, nil
	}
	var r espcrypt.RadioStatus
	if err := e.Device.Command("radio_get", "", "", "", "", &r); err != nil {
		if strings.Contains(err.Error(), "unknown command") {
			return info, nil
		}
		return info, err
	}
	info.Supported, info.Radio, info.Name = r.Supported, &r, r.Name

	if info.Paired {
		found := false
		for _, c := range r.Clients {
			found = found || c.KeyID == info.PairedAs
		}
		if !found {
			a.forgetPairing(e.Info.Serial)
			info.Paired, info.PairedAs = false, ""
		} else if p, ok := a.pairing(e.Info.Serial); ok {
			p.Name, p.WiFi, p.BLE = r.Name, r.Features["wifiMirror"], r.Features["ble"]
			if r.IP != "" {
				p.LastIP = r.IP
			}
			a.savePairing(p)
		}
	}
	return info, nil
}

func (a *App) SetWireless(id string, cfg WirelessConfig) error {
	e, err := a.usbEntry(id)
	if err != nil {
		return err
	}
	body := map[string]any{"features": cfg.Features}
	if cfg.SSID != nil {
		body["ssid"] = strings.TrimSpace(*cfg.SSID)
	}
	if cfg.Password != nil {
		body["password"] = *cfg.Password
	}
	if cfg.NewName {
		body["newName"] = true
	}
	b, _ := json.Marshal(body)
	runtime.EventsEmit(a.ctx, "wireless:confirm", true)
	defer runtime.EventsEmit(a.ctx, "wireless:confirm", false)
	a.logf("info", "[Wireless] Saving settings on %s; press BOOT on the board if it blinks twice", e.Info.Label)
	if err := e.Device.Command("radio_set", "", string(b), "", "", nil); err != nil {
		return err
	}
	a.logf("info", "[Wireless] %s saved its wireless settings and restarts", e.Info.Label)

	a.dropEntry(id, e)
	return nil
}

func (a *App) PairWireless(id string) error {
	e, err := a.usbEntry(id)
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	label := "espcrypt"
	if host != "" {
		label = strings.TrimSuffix(host, ".local")
		if len(label) > 31 {
			label = label[:31]
		}
	}

	if old, ok := a.pairing(e.Info.Serial); ok {
		_ = e.Device.Command("radio_unpair", old.KeyID, "", "", "", nil)
	}
	runtime.EventsEmit(a.ctx, "wireless:confirm", true)
	defer runtime.EventsEmit(a.ctx, "wireless:confirm", false)
	var p espcrypt.Pairing
	if err := e.Device.Command("radio_pair", label, "", "", "", &p); err != nil {
		return err
	}
	wp := WirelessPairing{Pairing: p, Chip: e.Info.Chip}
	a.savePairing(wp)
	a.logf("info", "[Wireless] This computer is paired with %s (%s)", e.Info.Label, p.Name)
	return nil
}

func (a *App) UnpairWireless(id, keyID string) error {
	a.mu.Lock()
	e := a.vaultdevs[id]
	a.mu.Unlock()
	if e == nil {
		return errors.New("connect this espvault first")
	}
	own, hasOwn := a.pairing(e.Info.Serial)
	if keyID == "" && hasOwn {
		keyID = own.KeyID
	}
	if !isRemotePort(e.Info.Port) && keyID != "" {
		if err := e.Device.Command("radio_unpair", keyID, "", "", "", nil); err != nil && !strings.Contains(err.Error(), "unknown pairing") {
			return err
		}
		a.dropEntry(id, e)
	}
	if hasOwn && own.KeyID == keyID {
		a.forgetPairing(e.Info.Serial)
	}
	return nil
}

func (a *App) forgetPairing(deviceID string) {
	a.mu.Lock()
	delete(a.settings.Wireless, strings.ToUpper(deviceID))
	a.mu.Unlock()
	_ = a.persistSettings()
}

func (a *App) dropEntry(id string, e *vaultDeviceConnection) {
	a.mu.Lock()
	if a.vaultdevs[id] != e {
		a.mu.Unlock()
		return
	}
	delete(a.vaultdevs, id)
	wasActive := a.activeVaultID == id
	if wasActive {
		a.activeVaultID = ""
	}
	a.mu.Unlock()
	if !isRemotePort(e.Info.Port) {
		a.lockVaultsOnRemoval(e.Info)
	}
	e.Device.Retire()
	runtime.EventsEmit(a.ctx, "devices:changed", nil)
	runtime.EventsEmit(a.ctx, "device:changed", false)
}

func (a *App) statusLoop() {
	for {
		if a.ctx != nil {
			select {
			case <-a.ctx.Done():
				return
			default:
			}
		}
		if a.romBusy.Load() == 0 {
			a.mu.Lock()
			entries := make([]*vaultDeviceConnection, 0, len(a.vaultdevs))
			for _, e := range a.vaultdevs {
				entries = append(entries, e)
			}
			a.mu.Unlock()
			for _, e := range entries {
				// Fresh every round, so a board that locked itself (restart,
				// sleep, unlocked elsewhere) shows as locked within 1.5 s.
				before, _ := e.Device.CachedStatus(time.Minute)
				if now, err := e.Device.CachedStatus(statusFreshness(e, time.Second)); err == nil && now.Unlocked != before.Unlocked {
					runtime.EventsEmit(a.ctx, "devices:changed", nil)
					runtime.EventsEmit(a.ctx, "device:changed", true)
				}
				a.keepUnlocked(e)
			}
		}
		time.Sleep(1500 * time.Millisecond)
	}
}

// How old a board's status may be before it is asked again. Over Bluetooth a
// status takes most of a second, and asking every 1.5 s kept the link busy so
// every other command (keyfiles, vaults) waited behind it.
func statusFreshness(e *vaultDeviceConnection, usb time.Duration) time.Duration {
	if isRemotePort(e.Info.Port) {
		return 15 * time.Second
	}
	return usb
}

func (a *App) remoteLoop() {
	failures := map[string]int{}
	for {
		if a.ctx != nil {
			select {
			case <-a.ctx.Done():
				return
			default:
			}
		}
		if a.romBusy.Load() == 0 && a.GetSettings().AutoConnect {
			a.remoteOnce(failures)
		}
		time.Sleep(remoteScanInterval)
	}
}

func (a *App) remoteOnce(failures map[string]int) {

	a.mu.Lock()
	var remote []struct {
		id string
		e  *vaultDeviceConnection
	}
	for id, e := range a.vaultdevs {
		if isRemotePort(e.Info.Port) {
			remote = append(remote, struct {
				id string
				e  *vaultDeviceConnection
			}{id, e})
		}
	}
	pairings := make([]WirelessPairing, 0, len(a.settings.Wireless))
	for _, p := range a.settings.Wireless {
		pairings = append(pairings, p)
	}
	a.mu.Unlock()
	for _, r := range remote {
		// A board that has not answered for a long time is gone, even if a
		// command is still waiting on it (CachedStatus then returns the old
		// status instead of an error).
		last := r.e.Device.LastStatusAt()
		stale := !last.IsZero() && time.Since(last) > 2*remoteLostAfter
		if _, err := r.e.Device.CachedStatus(20 * time.Second); err == nil && !stale {
			delete(failures, r.id)
			continue
		}
		if !last.IsZero() && time.Since(last) < remoteLostAfter {
			continue
		}
		failures[r.id]++
		if failures[r.id] >= 2 {
			a.logf("warn", "[Wireless] Lost %s (no answer for %s)", r.e.Info.Label, remoteLostAfter)
			a.dropEntry(r.id, r.e)
			delete(failures, r.id)
		}
	}

	var missing []WirelessPairing
	for _, p := range pairings {
		if a.entryByDeviceID(p.DeviceID) == nil {
			missing = append(missing, p)
		}
	}
	names := make([]string, 0, len(missing))
	for _, p := range missing {
		names = append(names, p.Name)
	}
	a.searchMu.Lock()
	a.search.Waiting = names
	a.searchMu.Unlock()
	if len(missing) == 0 {
		a.setSearching("", false)
		return
	}

	// Wi-Fi first, every round, and never behind Bluetooth: a broadcast, and
	// for a board that does not answer it the address it had last time.
	a.setSearching("wifi", true)
	wifiBoards, _ := espcrypt.DiscoverWiFi(1500 * time.Millisecond)
	found := map[string]string{}
	for _, b := range wifiBoards {
		found[strings.ToUpper(b.ID)] = b.IP
	}
	for _, p := range missing {
		if found[strings.ToUpper(p.DeviceID)] == "" && p.LastIP != "" {
			if b, err := espcrypt.ProbeWiFi(p.LastIP, 800*time.Millisecond); err == nil && strings.EqualFold(b.ID, p.DeviceID) {
				found[strings.ToUpper(p.DeviceID)] = b.IP
			}
		}
	}
	a.setSearching("wifi", false)
	var viaBLE []WirelessPairing
	for _, p := range missing {
		if ip := found[strings.ToUpper(p.DeviceID)]; ip != "" {
			a.setSearching("connect:"+p.Name, true)
			a.connectRemote(p, &espcrypt.Device{Port: remotePrefixWiFi + ip, Link: &espcrypt.WiFiDialer{Pairing: p.Pairing, Host: ip}})
			a.setSearching("connect:"+p.Name, false)
			continue
		}
		viaBLE = append(viaBLE, p)
	}

	// Bluetooth takes seconds and one adapter: in the background, one at a
	// time, so Wi-Fi and the next round never wait on it.
	if len(viaBLE) == 0 || !a.bleBusy.CompareAndSwap(false, true) {
		return
	}
	if time.Since(lastBLEScan) < bleScanEvery {
		a.bleBusy.Store(false)
		return
	}
	lastBLEScan = time.Now()
	go func() {
		defer a.bleBusy.Store(false)
		a.setSearching("ble", true)
		nearby := map[string]bool{}
		if list, err := espcrypt.DiscoverBLE(3 * time.Second); err == nil {
			for _, b := range list {
				nearby[strings.ToUpper(b.ID)] = true
			}
		}
		a.setSearching("ble", false)
		for _, p := range viaBLE {
			// bleTried is only touched here, with bleBusy held.
			if !nearby[strings.ToUpper(p.DeviceID)] || a.entryByDeviceID(p.DeviceID) != nil || time.Since(bleTried[p.DeviceID]) < bleRetryInterval {
				continue
			}
			bleTried[p.DeviceID] = time.Now()
			a.setSearching("connect:"+p.Name, true)
			a.connectRemote(p, &espcrypt.Device{Port: remotePrefixBLE + strings.ToUpper(p.DeviceID), Link: &espcrypt.BLEDialer{Pairing: p.Pairing}})
			a.setSearching("connect:"+p.Name, false)
		}
	}()
}

func (a *App) connectRemote(p WirelessPairing, dev *espcrypt.Device) {
	st, err := dev.Status()
	if err != nil || !espcrypt.SupportedChip(st.Chip) {
		dev.Close()
		if errors.Is(err, espcrypt.ErrUnknownClient) {
			a.logf("warn", "[Wireless] %s no longer knows this computer; pair it again over USB", p.Name)
			a.forgetPairing(p.DeviceID)
		}
		return
	}
	if a.entryByDeviceID(p.DeviceID) != nil {
		dev.Close()
		return
	}
	a.deviceSwitchMu.Lock()
	err = a.registerVaultDevice(dev, st)
	a.deviceSwitchMu.Unlock()
	if err != nil {
		a.logf("warn", "[Wireless] %s: %v", p.Name, err)
		return
	}
	if ip, ok := strings.CutPrefix(dev.Port, remotePrefixWiFi); ok && ip != p.LastIP {
		p.LastIP = ip
		a.savePairing(p)
	}
	a.logf("info", "[Wireless] Connected to %s over %s", p.Name, transportLabel(transportOf(dev.Port)))
}

// Searching: what the app is looking for right now, for the spinner in the
// window ("wifi", "ble", "connect:<name>").
type WirelessSearch struct {
	WiFi       bool   `json:"wifi"`
	BLE        bool   `json:"ble"`
	Connecting string `json:"connecting"`
	Next       int64  `json:"next"` // unix ms of the next Wi-Fi search
	// Waiting: paired espvaults that are not connected (what is searched for).
	Waiting []string `json:"waiting"`
}

func (a *App) setSearching(what string, on bool) {
	a.searchMu.Lock()
	switch {
	case what == "wifi":
		a.search.WiFi = on
		if !on {
			a.search.Next = time.Now().Add(remoteScanInterval).UnixMilli()
		}
	case what == "ble":
		a.search.BLE = on
	case strings.HasPrefix(what, "connect:"):
		if on {
			a.search.Connecting = strings.TrimPrefix(what, "connect:")
		} else {
			a.search.Connecting = ""
		}
	}
	v := a.search
	a.searchMu.Unlock()
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "wireless:search", v)
	}
}

// GetWirelessSearch: the current search, for a page that just opened.
func (a *App) GetWirelessSearch() WirelessSearch {
	a.searchMu.Lock()
	defer a.searchMu.Unlock()
	return a.search
}

func transportLabel(t string) string {
	switch t {
	case "wifi":
		return "Wi-Fi"
	case "ble":
		return "Bluetooth"
	}
	return "USB"
}
