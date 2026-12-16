package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	espbackup "espcrypt/internal/backup"
	"espcrypt/internal/espcrypt"
	"espcrypt/internal/slots"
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
	// Slots: the codes and passwords, which are not in the container.
	Slots slots.SyncState `json:"slots"`
	// Conflict: set by the app or here when a sync would remove data only
	// one board holds; it waits for a choice in the app.
	Conflict string `json:"conflict,omitempty"`
}

type pairing struct {
	espcrypt.Pairing
	LastIP string `json:"lastIp"`
}

func settingsPath() string { return filepath.Join(vault.ConfigDir(), "settings.json") }

func mirrorSettings() (mirrorCfg, map[string]pairing, error) {
	c := currentMirror()
	if c.Main == "" || c.Backup == "" {
		return c, nil, errors.New("no mirror set up: `espcrypt mirror start <main> <backup>` makes one")
	}
	pairs := map[string]pairing{}
	for id, p := range knownPairings() {
		pairs[id] = p.pairing
	}
	return c, pairs, nil
}

func saveMirror(c mirrorCfg) error {
	if err := os.MkdirAll(filepath.Dir(settingsPath()), 0o700); err != nil {
		return err
	}
	raw := loadRawSettings()
	b, _ := json.Marshal(c)
	raw["mirror"] = b
	out, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(settingsPath(), out, 0o600)
}

// swapped is c with main and backup the other way round. Passkeys that still
// wait go from the same board as before.
func (c mirrorCfg) swapped() mirrorCfg {
	c.Main, c.Backup = c.Backup, c.Main
	if c.PasskeysPending {
		if c.PasskeyFrom == "backup" {
			c.PasskeyFrom = "main"
		} else {
			c.PasskeyFrom = "backup"
		}
	}
	c.Slots = c.Slots.Swapped()
	return c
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
	// dialed: reached only for this, so closed with it.
	dialed bool
}

func reach(name, id string, bs []*board, pairs map[string]pairing) (*mirrorSide, error) {
	serial := serialOf(id)
	for _, b := range bs {
		if strings.EqualFold(b.st.DeviceID, serial) {
			st, err := b.dev.CachedStatus(2 * time.Second)
			if err != nil {
				return nil, fmt.Errorf("the %s board (%s) does not answer: %w", name, serial, err)
			}
			side := &mirrorSide{name: name, dev: b.dev, via: "USB", st: st}
			if remote(b) {
				side.via = b.port
			}
			return side, nil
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
	return &mirrorSide{name: name, dev: wb.dev, via: wb.port, st: wb.st, dialed: true}, nil
}

// mirrorState is both boards of the mirror, reached over USB or Wi-Fi, and
// which side has newer data ("" in sync, "main", "backup" or "both").
type mirrorState struct {
	cfg          mirrorCfg
	main, backup *mirrorSide
	side         string
}

func (s *mirrorState) close() {
	for _, x := range []*mirrorSide{s.main, s.backup} {
		if x != nil && x.dialed {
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
	if s.conflict() {
		return s.conflictText()
	}
	if s.side != "" {
		src, dst := s.direction()
		return fmt.Sprintf("Out of sync: %s has newer data than %s.", src.name, dst.name)
	}
	switch s.passkeySide() {
	case "":
		switch s.slotSide() {
		case "":
			if m, b := s.main.st, s.backup.st; m.TOTP && b.TOTP && !slots.Counted(m, b) {
				return "In sync. Codes changed later sync with `espcrypt sync`; with firmware 0.1.50 on both boards they sync by themselves."
			}
			return "In sync."
		case "locked":
			return "Unlock both boards (same passphrase) to sync the codes."
		}
		return "Out of sync: the codes changed."
	case "locked":
		return "Unlock both boards (same passphrase) to sync the passkeys and codes."
	case "both":
		return "The passkeys changed on both boards since the last sync: choose which one to keep."
	}
	return "Out of sync: the passkeys changed."
}

// conflict: no side can be copied on its own without losing data.
func (s *mirrorState) conflict() bool { return s.side == "both" || s.cfg.Conflict != "" }

func (s *mirrorState) conflictText() string {
	if s.cfg.Conflict != "" {
		return s.cfg.Conflict + " Choose which one to keep."
	}
	return "Both boards changed since the last sync: choose which one to keep."
}

// passkeySide says which board has newer passkeys: "" in sync (or not both
// have them), "main", "backup", "both", or "locked" while one is locked.
func (s *mirrorState) passkeySide() string {
	m, b, c := s.main.st, s.backup.st, s.cfg
	if !m.Passkey || !b.Passkey || (!c.PasskeysPending && m.PasskeyRev == b.PasskeyRev) {
		return ""
	}
	switch {
	case !m.Unlocked || !b.Unlocked:
		return "locked"
	case c.PasskeysPending && c.PasskeyFrom == "backup":
		return "backup"
	case c.PasskeysPending:
		return "main"
	case m.PasskeyRev != c.PasskeyRev && b.PasskeyRev == c.PasskeyRev:
		return "main"
	case b.PasskeyRev != c.PasskeyRev && m.PasskeyRev == c.PasskeyRev:
		return "backup"
	}
	return "both"
}

// slotSide is passkeySide for the codes and passwords; "both" is compared and
// joined by the sync.
func (s *mirrorState) slotSide() string {
	side := s.cfg.Slots.Side(s.main.st, s.backup.st)
	if side != "" && (!s.main.st.Unlocked || !s.backup.st.Unlocked) {
		return "locked"
	}
	return side
}

func (s *mirrorState) direction() (src, dst *mirrorSide) {
	if s.side == "backup" {
		return s.backup, s.main
	}
	return s.main, s.backup
}

func mirrorCheck(bs []*board) (*mirrorState, error) {
	c, pairs, err := mirrorSettings()
	if err != nil {
		return nil, err
	}
	s := &mirrorState{cfg: c}
	if s.main, err = reach("main", c.Main, bs, pairs); err != nil {
		return nil, err
	}
	if s.backup, err = reach("backup", c.Backup, bs, pairs); err != nil {
		s.close()
		return nil, err
	}
	s.compare()
	return s, nil
}

// compare finds which side changed since the last sync.
func (s *mirrorState) compare() {
	m, b, last := s.main.st.ContainerHash, s.backup.st.ContainerHash, s.cfg.Hash
	switch {
	case m == b:
		s.side = ""
	case m != last && b == last:
		s.side = "main"
	case b != last && m == last:
		s.side = "backup"
	default:
		s.side = "both"
	}
}

var errKeep = errors.New("nothing was overwritten")

// sync copies the newer side to the other, then the passkeys, and returns
// what it did.
func (s *mirrorState) sync() (string, error) {
	if s.conflict() {
		return "", fmt.Errorf("%s (%w)", s.conflictText(), errKeep)
	}
	msg := "In sync."
	if s.side == "" {
		if s.cfg.Hash != s.main.st.ContainerHash {
			s.cfg.Hash, s.cfg.Rev = s.main.st.ContainerHash, s.main.st.Rev
			_ = saveMirror(s.cfg)
		}
	} else {
		src, dst := s.direction()
		// Never remove on its own what only the other board holds, and keep a
		// copy of what is replaced.
		if only := espbackup.OnlyOn(dst.dev, src.dev); len(only) > 0 {
			s.cfg.Conflict = fmt.Sprintf("%s holds %s that %s does not.", dst.name, strings.Join(only, ", "), src.name)
			_ = saveMirror(s.cfg)
			return "", fmt.Errorf("%s (%w)", s.conflictText(), errKeep)
		}
		var err error
		if msg, err = s.copy(src, dst); err != nil {
			return "", err
		}
	}
	return s.withPasskeys(msg)
}

// copy puts the data of src on dst.
func (s *mirrorState) copy(src, dst *mirrorSide) (string, error) {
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
		dst.st, s.cfg.Hash = st, st.ContainerHash
	}
	s.cfg.Rev, s.cfg.LastSync = rev, time.Now().Format("2006-01-02 15:04:05")
	if err := saveMirror(s.cfg); err != nil {
		return "", err
	}
	s.side = ""
	return fmt.Sprintf("Copied %s -> %s over %s in %.1f s.", src.name, dst.name, dst.via, time.Since(start).Seconds()), nil
}

// withPasskeys copies newer passkeys and codes and adds to msg what came of it.
func (s *mirrorState) withPasskeys(msg string) (string, error) {
	msg, err := s.copyPasskeys(msg)
	if err != nil {
		return "", err
	}
	side := s.slotSide()
	if side == "" && s.main.st.TOTP && s.backup.st.TOTP && s.main.st.Unlocked && s.backup.st.Unlocked && !slots.Counted(s.main.st, s.backup.st) {
		side = "both" // older firmware does not tell: compare them
	}
	if side == "" {
		return msg, nil
	}
	if side == "locked" {
		if strings.Contains(msg, "Unlock both") {
			return msg, nil
		}
		return strings.TrimPrefix(msg+" ", "In sync. ") + "Unlock both boards (same passphrase) to sync the codes.", nil
	}
	next, done, err := slots.Sync(slots.SyncBoard{Name: s.main.name, Dev: s.main.dev}, slots.SyncBoard{Name: s.backup.name, Dev: s.backup.dev},
		s.cfg.Slots, side, espbackup.SafetyDir(vault.ConfigDir()))
	var conflict slots.ConflictError
	if errors.As(err, &conflict) {
		s.cfg.Conflict = conflict.Text
		_ = saveMirror(s.cfg)
		return "", fmt.Errorf("%s (%w)", s.conflictText(), errKeep)
	}
	if err != nil {
		return "", err
	}
	if done != "" {
		s.cfg.LastSync = time.Now().Format("2006-01-02 15:04:05")
		msg = strings.TrimPrefix(msg+" ", "In sync. ") + done + "."
	}
	if next != s.cfg.Slots || done != "" {
		s.cfg.Slots = next
		if err := saveMirror(s.cfg); err != nil {
			return "", err
		}
	}
	for _, x := range []*mirrorSide{s.main, s.backup} {
		if st, err := x.dev.Status(); err == nil {
			x.st = st
		}
	}
	return msg, nil
}

func (s *mirrorState) copyPasskeys(msg string) (string, error) {
	src, dst := s.main, s.backup
	switch s.passkeySide() {
	case "":
		return msg, nil
	case "both":
		return "", fmt.Errorf("%s (%w)", s.summary(), errKeep)
	case "locked":
		return strings.TrimPrefix(msg+" ", "In sync. ") + s.summary(), nil
	case "backup":
		src, dst = dst, src
	}
	data, rev, err := src.dev.ExportPasskeys()
	if err != nil {
		return "", fmt.Errorf("reading passkeys from %s: %w", src.name, err)
	}
	if err := dst.dev.ImportPasskeys(data); err != nil {
		return "", fmt.Errorf("writing passkeys to %s: %w", dst.name, err)
	}
	s.cfg.PasskeyRev, s.cfg.PasskeysPending = rev, false
	s.cfg.LastSync = time.Now().Format("2006-01-02 15:04:05")
	if st, err := dst.dev.Status(); err == nil {
		dst.st = st
	}
	if err := saveMirror(s.cfg); err != nil {
		return "", err
	}
	return strings.TrimPrefix(msg+" ", "In sync. ") + fmt.Sprintf("Passkeys copied %s -> %s.", src.name, dst.name), nil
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
	if !sync {
		fmt.Println(s.summary())
		switch {
		case s.conflict() || s.passkeySide() == "both":
			fmt.Println("Run `espcrypt mirror keep main` or `espcrypt mirror keep backup`.")
		case s.side != "" || s.passkeySide() != "" || s.slotSide() != "":
			fmt.Println("Run `espcrypt sync` to copy it.")
		}
		return nil
	}
	if (s.passkeySide() == "locked" || s.slotSide() == "locked") && !s.conflict() {
		for _, x := range []*mirrorSide{s.main, s.backup} {
			b := &board{port: x.via, dev: x.dev, st: x.st}
			if err := ensureUnlocked(b); err != nil {
				return err
			}
			x.st = b.st
		}
	}
	msg, err := s.sync()
	if err != nil {
		if errors.Is(err, errKeep) {
			return fmt.Errorf("%w\nRun `espcrypt mirror keep main` or `espcrypt mirror keep backup`", err)
		}
		return err
	}
	fmt.Println(msg)
	return nil
}

// keep copies one side over the other whatever changed: "main" or "backup".
// Used when both boards changed since the last sync.
func (s *mirrorState) keep(ctx context.Context, vm *vault.Manager, side string) (string, error) {
	if side != "main" && side != "backup" {
		return "", errors.New("choose main or backup")
	}
	s.side = side
	src, dst := s.direction()
	if err := closeVaultsOf(ctx, vm, &board{dev: dst.dev, st: dst.st}); err != nil {
		return "", err
	}
	s.cfg.Conflict = ""
	if s.main.st.Passkey && s.backup.st.Passkey {
		s.cfg.PasskeysPending, s.cfg.PasskeyFrom = true, side
	}
	s.cfg.Slots = slots.SyncState{Pending: side}
	msg, err := s.copy(src, dst)
	if err != nil {
		return "", err
	}
	return s.withPasskeys(msg)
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

// boardKey is how the app names a board in its settings.
func boardKey(st espcrypt.DeviceStatus) string {
	return strings.ToUpper(strings.TrimSpace(st.Chip)) + ":" + strings.ToUpper(strings.TrimSpace(st.DeviceID))
}

// startMirror makes backup a copy of main and saves the pair, like the app does.
func startMirror(ctx context.Context, vm *vault.Manager, main, backup *board) (string, error) {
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
	if err := closeVaultsOf(ctx, vm, backup); err != nil {
		return "", err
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
		hash, bs = st.ContainerHash, st
	}
	c := mirrorCfg{Main: boardKey(ms), Backup: boardKey(bs), Rev: rev, Hash: hash, PasskeysPending: ms.Passkey && bs.Passkey,
		PasskeyFrom: "main", Slots: slots.SyncState{Pending: "main"}, LastSync: time.Now().Format("2006-01-02 15:04:05")}
	if err := saveMirror(c); err != nil {
		return "", err
	}
	s := &mirrorState{cfg: c, main: &mirrorSide{name: "main", dev: main.dev, st: ms}, backup: &mirrorSide{name: "backup", dev: backup.dev, st: bs}}
	return s.withPasskeys(fmt.Sprintf("%s now mirrors %s.", backup.label(), main.label()))
}
