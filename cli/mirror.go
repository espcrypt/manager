package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	espbackup "espcrypt/internal/backup"
	"espcrypt/internal/espcrypt"
	"espcrypt/internal/vault"
)

type mirrorCfg struct {
	Main            string `json:"main"`
	Backup          string `json:"backup"`
	Rev             uint32 `json:"rev"`
	PasskeyRev      uint32 `json:"passkeyRev"`
	Hash            string `json:"hash"`
	PasskeysPending bool   `json:"passkeysPending"`
	PasskeyFrom     string `json:"passkeyFrom"`
	LastSync        string `json:"lastSync"`
	// Conflict: set by the app or here when a sync would remove data only
	// one board holds; it waits for a choice in the app.
	Conflict string `json:"conflict,omitempty"`
}

type pairing struct {
	espcrypt.Pairing
	LastIP string `json:"lastIp"`
}

func settingsPath() string { return filepath.Join(vault.ConfigDir(), "settings.json") }

func loadSettings() (map[string]json.RawMessage, mirrorCfg, map[string]pairing, error) {
	raw := map[string]json.RawMessage{}
	var c mirrorCfg
	pairs := map[string]pairing{}
	b, err := os.ReadFile(settingsPath())
	if err != nil {
		return nil, c, nil, errors.New("no espcrypt settings yet: set up the mirror in the app first")
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, c, nil, err
	}
	_ = json.Unmarshal(raw["mirror"], &c)
	for id, p := range knownPairings() {
		pairs[id] = p.pairing
	}
	if c.Main == "" || c.Backup == "" {
		return nil, c, nil, errors.New("no mirror set up: start one on the app's Backup & mirror page")
	}
	return raw, c, pairs, nil
}

func saveMirror(raw map[string]json.RawMessage, c mirrorCfg) error {
	b, _ := json.Marshal(c)
	raw["mirror"] = b
	out, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(settingsPath(), out, 0o600)
}

func serialOf(id string) string {
	if i := strings.LastIndex(id, ":"); i >= 0 {
		return id[i+1:]
	}
	return id
}

type mirrorSide struct {
	name string
	dev  *espcrypt.Device
	via  string
	st   espcrypt.DeviceStatus
}

func reach(name, id string, bs []*board, pairs map[string]pairing) (*mirrorSide, error) {
	serial := serialOf(id)
	for _, b := range bs {
		if strings.EqualFold(b.st.DeviceID, serial) {
			return &mirrorSide{name: name, dev: b.dev, via: "USB", st: b.st}, nil
		}
	}
	p, ok := pairs[strings.ToUpper(serial)]
	if !ok {
		return nil, fmt.Errorf("the %s board (%s) is not on USB and this computer is not paired with it", name, serial)
	}
	host := p.LastIP
	if wifiHost != "" {
		host = wifiHost
	}
	wb, err := dialWiFi(p, host)
	if err != nil {
		return nil, fmt.Errorf("the %s board (%s) is not on USB or reachable over Wi-Fi: %w", name, serial, err)
	}
	return &mirrorSide{name: name, dev: wb.dev, via: wb.port, st: wb.st}, nil
}

// mirrorState is both boards of the mirror, reached over USB or Wi-Fi, and
// which side has newer data ("" in sync, "main", "backup" or "both").
type mirrorState struct {
	raw          map[string]json.RawMessage
	cfg          mirrorCfg
	main, backup *mirrorSide
	side         string
}

func (s *mirrorState) close() {
	for _, x := range []*mirrorSide{s.main, s.backup} {
		if x != nil && x.via != "USB" {
			x.dev.Close()
		}
	}
}

func (s *mirrorState) lines() []string {
	var out []string
	for _, x := range []*mirrorSide{s.main, s.backup} {
		state := "locked"
		if x.st.Unlocked {
			state = "unlocked"
		}
		out = append(out, fmt.Sprintf("%-6s %s  %s  over %s  rev %d  %s", x.name, x.st.DeviceID, state, x.via, x.st.Rev, x.st.ContainerHash))
	}
	return out
}

func (s *mirrorState) summary() string {
	switch s.side {
	case "":
		return "In sync."
	case "both":
		return "Both boards changed since the last sync: choose which one to keep in the app."
	}
	src, dst := s.direction()
	return fmt.Sprintf("Out of sync: %s has newer data than %s.", src.name, dst.name)
}

func (s *mirrorState) direction() (src, dst *mirrorSide) {
	if s.side == "backup" {
		return s.backup, s.main
	}
	return s.main, s.backup
}

func mirrorCheck(bs []*board) (*mirrorState, error) {
	raw, c, pairs, err := loadSettings()
	if err != nil {
		return nil, err
	}
	s := &mirrorState{raw: raw, cfg: c}
	if s.main, err = reach("main", c.Main, bs, pairs); err != nil {
		return nil, err
	}
	if s.backup, err = reach("backup", c.Backup, bs, pairs); err != nil {
		s.close()
		return nil, err
	}
	m, b := s.main, s.backup
	switch {
	case m.st.ContainerHash == b.st.ContainerHash:
	case m.st.ContainerHash != c.Hash && b.st.ContainerHash == c.Hash:
		s.side = "main"
	case b.st.ContainerHash != c.Hash && m.st.ContainerHash == c.Hash:
		s.side = "backup"
	default:
		s.side = "both"
	}
	return s, nil
}

// sync copies the newer side to the other and returns what it did.
func (s *mirrorState) sync() (string, error) {
	switch s.side {
	case "":
		if s.cfg.Hash != s.main.st.ContainerHash {
			s.cfg.Hash = s.main.st.ContainerHash
			_ = saveMirror(s.raw, s.cfg)
		}
		return "In sync.", nil
	case "both":
		return "", errors.New("both boards changed since the last sync: choose which one to keep in the app (nothing was overwritten)")
	}
	if s.cfg.Conflict != "" {
		return "", errors.New(s.cfg.Conflict + " Choose which one to keep in the app (nothing was overwritten).")
	}
	src, dst := s.direction()
	// Never remove on its own what only the other board holds, and keep a
	// copy of what is replaced.
	if only := espbackup.OnlyOn(dst.dev, src.dev); len(only) > 0 {
		s.cfg.Conflict = fmt.Sprintf("%s holds %s that %s does not.", dst.name, strings.Join(only, ", "), src.name)
		_ = saveMirror(s.raw, s.cfg)
		return "", errors.New(s.cfg.Conflict + " Choose which one to keep in the app (nothing was overwritten).")
	}
	if _, err := espbackup.SaveBeforeSync(dst.dev, espbackup.SafetyDir(vault.ConfigDir())); err != nil {
		return "", fmt.Errorf("could not keep a copy of %s before syncing, so nothing was changed: %w", dst.name, err)
	}
	start := time.Now()
	data, rev, err := src.dev.ExportContainer()
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", src.name, err)
	}
	if err := dst.dev.ImportContainer(data, rev); err != nil {
		return "", fmt.Errorf("writing %s: %w", dst.name, err)
	}
	if st, err := dst.dev.Status(); err == nil {
		s.cfg.Hash = st.ContainerHash
	}
	s.cfg.Rev, s.cfg.LastSync = rev, time.Now().Format("2006-01-02 15:04:05")
	if err := saveMirror(s.raw, s.cfg); err != nil {
		return "", err
	}
	s.side = ""
	return fmt.Sprintf("Copied %s -> %s over %s in %.1f s.", src.name, dst.name, dst.via, time.Since(start).Seconds()), nil
}

func mirrorCmd(sync bool, bs []*board) error {
	s, err := mirrorCheck(bs)
	if err != nil {
		return err
	}
	defer s.close()
	for _, l := range s.lines() {
		fmt.Println(l)
	}
	if !sync || s.side == "" {
		if s.side == "" {
			fmt.Println("In sync.")
			if sync {
				_, _ = s.sync()
			}
			return nil
		}
		if s.side == "both" {
			return errors.New("both boards changed since the last sync: choose which one to keep in the app (nothing was overwritten)")
		}
		src, dst := s.direction()
		fmt.Printf("Out of sync: %s has newer data. Run `espcrypt sync` to copy it to %s.\n", src.name, dst.name)
		return nil
	}
	msg, err := s.sync()
	if err != nil {
		return err
	}
	fmt.Println(msg)
	return nil
}

// keep copies one side over the other whatever changed: "main" or "backup".
// Used when both boards changed since the last sync.
func (s *mirrorState) keep(side string) (string, error) {
	switch side {
	case "main":
		s.side = "main"
	case "backup":
		s.side = "backup"
	default:
		return "", errors.New("choose main or backup")
	}
	return s.sync()
}

func loadRawSettings() map[string]json.RawMessage {
	raw := map[string]json.RawMessage{}
	if b, err := os.ReadFile(settingsPath()); err == nil {
		_ = json.Unmarshal(b, &raw)
	}
	return raw
}

func currentMirror() mirrorCfg {
	var c mirrorCfg
	_ = json.Unmarshal(loadRawSettings()["mirror"], &c)
	return c
}

func setMirror(c mirrorCfg) error {
	if err := os.MkdirAll(filepath.Dir(settingsPath()), 0o700); err != nil {
		return err
	}
	return saveMirror(loadRawSettings(), c)
}

// boardKey is how the app names a board in its settings.
func boardKey(st espcrypt.DeviceStatus) string {
	return strings.ToUpper(strings.TrimSpace(st.Chip)) + ":" + strings.ToUpper(strings.TrimSpace(st.DeviceID))
}

// startMirror makes backup a copy of main and saves the pair, like the app's
// Backup & mirror page.
func startMirror(main, backup *board) (string, error) {
	if main.st.DeviceID == backup.st.DeviceID {
		return "", errors.New("choose two different boards")
	}
	ms, err := main.dev.Status()
	if err != nil {
		return "", err
	}
	if !ms.Initialized {
		return "", errors.New("set a passphrase on the main board first")
	}
	bs, err := backup.dev.Status()
	if err != nil {
		return "", err
	}
	if !bs.StorageReady {
		if err := backup.dev.InitializeStorage(); err != nil {
			return "", fmt.Errorf("preparing %s: %w", backup.label(), err)
		}
	}
	if _, err := espbackup.SaveBeforeSync(backup.dev, espbackup.SafetyDir(vault.ConfigDir())); err != nil {
		return "", fmt.Errorf("could not keep a copy of %s first, so nothing was changed: %w", backup.label(), err)
	}
	data, rev, err := main.dev.ExportContainer()
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", main.label(), err)
	}
	if err := backup.dev.ImportContainer(data, rev); err != nil {
		return "", fmt.Errorf("writing %s: %w", backup.label(), err)
	}
	hash := ""
	if st, err := backup.dev.Status(); err == nil {
		hash = st.ContainerHash
	}
	c := mirrorCfg{Main: boardKey(ms), Backup: boardKey(bs), Rev: rev, Hash: hash, PasskeysPending: ms.Passkey && bs.Passkey,
		PasskeyFrom: "main", LastSync: time.Now().Format("2006-01-02 15:04:05")}
	if err := setMirror(c); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s now mirrors %s", backup.label(), main.label()), nil
}
