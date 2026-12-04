package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"espcrypt/internal/esp"
)

// Boards that have been an espvault on this computer, by the serial number
// their USB port reports (on ESP32-C3/C6/S3 native USB that is the MAC).
// An espvault that is still starting, or restarts a few times right after it
// is plugged in, is then never shown as a new board that needs firmware.
var knownBoards = struct {
	sync.Mutex
	m      map[string]bool
	loaded bool
}{m: map[string]bool{}}

func boardKey(serial string) string {
	s := strings.ToUpper(strings.TrimSpace(serial))
	if i := strings.LastIndex(s, ":"); i >= 0 && len(s)-i-1 > 2 {
		s = s[i+1:] // "ESP32-C3:90DA72476A34"
	}
	return strings.NewReplacer(":", "", "-", "", " ", "").Replace(s)
}

func knownBoardsFile() string { return filepath.Join(configDir(), "boards.json") }

func (a *App) loadKnownBoardsLocked() {
	if knownBoards.loaded {
		return
	}
	knownBoards.loaded = true
	var list []string
	if b, err := os.ReadFile(knownBoardsFile()); err == nil {
		_ = json.Unmarshal(b, &list)
	}
	s := a.GetSettings()
	list = append(list, s.ActiveVaultID, s.SecondVaultID, s.Mirror.Main, s.Mirror.Backup)
	for _, v := range list {
		if k := boardKey(v); len(k) >= 6 && !strings.HasPrefix(strings.ToUpper(v), "PORT:") {
			knownBoards.m[k] = true
		}
	}
}

// rememberBoard records the board on port, and its espcrypt serial, as an espvault.
func (a *App) rememberBoard(port, serial string) {
	if isRemotePort(port) {
		return
	}
	keys := []string{boardKey(serial)}
	if ports, err := esp.ListPorts(); err == nil {
		for _, p := range ports {
			if strings.EqualFold(p.Name, port) {
				keys = append(keys, boardKey(p.Serial))
			}
		}
	}
	knownBoards.Lock()
	defer knownBoards.Unlock()
	a.loadKnownBoardsLocked()
	added := false
	for _, k := range keys {
		if len(k) >= 6 && !knownBoards.m[k] {
			knownBoards.m[k] = true
			added = true
		}
	}
	if !added {
		return
	}
	list := make([]string, 0, len(knownBoards.m))
	for k := range knownBoards.m {
		list = append(list, k)
	}
	b, _ := json.MarshalIndent(list, "", "  ")
	_ = os.MkdirAll(configDir(), 0o700)
	_ = os.WriteFile(knownBoardsFile(), b, 0o600)
}

func (a *App) isKnownBoard(usbSerial string) bool {
	k := boardKey(usbSerial)
	if len(k) < 6 {
		return false
	}
	knownBoards.Lock()
	defer knownBoards.Unlock()
	a.loadKnownBoardsLocked()
	return knownBoards.m[k]
}
