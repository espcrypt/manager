package main

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"espcrypt/internal/backup"
	"espcrypt/internal/espcrypt"
	"espcrypt/internal/slots"
)

type MirrorConfig struct {
	Main   string `json:"main"`
	Backup string `json:"backup"`

	Rev        uint32 `json:"rev"`
	PasskeyRev uint32 `json:"passkeyRev"`

	Hash string `json:"hash"`

	PasskeysPending bool   `json:"passkeysPending"`
	PasskeyFrom     string `json:"passkeyFrom"`
	LastSync        string `json:"lastSync"`

	// Slots: the codes and passwords, which are not in the container.
	Slots slots.SyncState `json:"slots"`

	// Conflict: an automatic sync would have removed data that only one
	// board holds; it waits for the user to choose which board to keep.
	Conflict string `json:"conflict,omitempty"`
}

type MirrorBoard struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	Connected  bool   `json:"connected"`
	Unlocked   bool   `json:"unlocked"`
	Rev        uint32 `json:"rev"`
	PasskeyRev uint32 `json:"passkeyRev"`
	Passkey    bool   `json:"passkey"`
	Firmware   string `json:"firmware"`

	Transport string `json:"transport"`
	Hash      string `json:"hash"`
}

type MirrorStatus struct {
	Configured bool        `json:"configured"`
	Main       MirrorBoard `json:"main"`
	Backup     MirrorBoard `json:"backup"`

	State    string `json:"state"`
	Message  string `json:"message"`
	LastSync string `json:"lastSync"`

	Error string `json:"error"`
	Note  string `json:"note"`
}

var mirrorErr struct {
	sync.Mutex
	msg string
}

func (a *App) setMirrorError(err error) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	mirrorErr.Lock()
	changed := mirrorErr.msg != msg
	mirrorErr.msg = msg
	mirrorErr.Unlock()
	if changed && msg != "" {
		a.logf("error", "[Mirror] %s", msg)
	}
}

var mirrorMu sync.Mutex

// sealedLocked names the board that has to be unlocked before the data can
// be copied the way side says: a board that keeps its data sealed with its
// chip only lets it out unlocked, and the board written to is saved first.
func sealedLocked(side string, m, b espcrypt.DeviceStatus, mLabel, bLabel string) string {
	if side != "main" && side != "backup" {
		return ""
	}
	src, dst, srcLabel, dstLabel := m, b, mLabel, bLabel
	if side == "backup" {
		src, dst, srcLabel, dstLabel = b, m, bLabel, mLabel
	}
	if src.Sealed() && !src.Unlocked {
		return srcLabel
	}
	if dst.Sealed() && !dst.Unlocked && dst.Initialized {
		return dstLabel
	}
	return ""
}

func containerSide(c MirrorConfig, mRev, bRev uint32, mHash, bHash string) string {
	if mHash != "" && bHash != "" {
		if mHash == bHash {
			return ""
		}
		mc, bc := mHash != c.Hash, bHash != c.Hash
		switch {
		case c.Hash == "":
		case mc && !bc:
			return "main"
		case bc && !mc:
			return "backup"
		default:
			return "both"
		}
	}
	if mRev == bRev {
		if mHash != "" && bHash != "" && mHash != bHash {
			return "both"
		}
		return ""
	}
	switch {
	case mRev != c.Rev && bRev == c.Rev:
		return "main"
	case bRev != c.Rev && mRev == c.Rev:
		return "backup"
	}
	return "both"
}

func (a *App) mirrorConfig() MirrorConfig {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.settings.Mirror
}

func (a *App) setMirrorConfig(c MirrorConfig) {
	a.mu.Lock()
	a.settings.Mirror = c
	a.mu.Unlock()
	_ = a.persistSettings()
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "mirror:changed", nil)
	}
}

func (a *App) vaultEntry(id string) *vaultDeviceConnection {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.vaultdevs[id]
}

// sameBoard: two device IDs ("ESP32-S3:1C2904BD668C") that name one board,
// whatever the case or the way the chip is written.
func sameBoard(x, y string) bool {
	if x == "" || y == "" {
		return false
	}
	if strings.EqualFold(x, y) {
		return true
	}
	if strings.HasPrefix(strings.ToUpper(x), "PORT:") || strings.HasPrefix(strings.ToUpper(y), "PORT:") {
		return false
	}
	k := boardKey(x)
	return len(k) >= 6 && k == boardKey(y)
}

// mirrorEntry is the connected board of one side of the mirror, over USB or
// Wi-Fi.
func (a *App) mirrorEntry(id string) *vaultDeviceConnection {
	if e := a.vaultEntry(id); e != nil {
		return e
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for other, e := range a.vaultdevs {
		if sameBoard(other, id) {
			return e
		}
	}
	return nil
}

func mirrorLabel(id string) string { return strings.Replace(id, ":", " · ", 1) }

// mirrorMissing says what to do about a side that is not connected.
func (a *App) mirrorMissing(b MirrorBoard, e *vaultDeviceConnection) string {
	if e != nil {
		return b.Label + " is connected but does not answer."
	}
	serial := b.ID
	if i := strings.LastIndex(serial, ":"); i >= 0 {
		serial = serial[i+1:]
	}
	if _, paired := a.pairing(serial); !paired {
		return b.Label + " is not connected. Plug it in by USB; to sync over Wi-Fi, first pair it with this computer on its Wireless page."
	}
	if !a.GetSettings().AutoConnect {
		return b.Label + " is not connected, and connecting by itself is off in the settings."
	}
	return b.Label + " is not found on USB or Wi-Fi."
}

func boardStatus(id string, e *vaultDeviceConnection) (MirrorBoard, espcrypt.DeviceStatus, error) {
	b := MirrorBoard{ID: id, Label: mirrorLabel(id)}
	if e == nil {
		return b, espcrypt.DeviceStatus{}, errors.New("not connected")
	}
	b.Label = e.Info.Label
	b.Transport = transportOf(e.Info.Port)
	st, err := e.Device.CachedStatus(statusFreshness(e, 5*time.Second))
	if err != nil {
		return b, st, err
	}
	b.Connected, b.Unlocked, b.Rev, b.PasskeyRev, b.Passkey, b.Firmware = true, st.Unlocked, st.Rev, st.PasskeyRev, st.Passkey, st.Firmware
	if !st.Busy {
		b.Hash = st.ContainerHash
	}
	return b, st, nil
}

func (a *App) GetMirrorStatus() MirrorStatus {
	c := a.mirrorConfig()
	s := MirrorStatus{Configured: c.Main != "" && c.Backup != "", LastSync: c.LastSync}
	mirrorErr.Lock()
	s.Error = mirrorErr.msg
	mirrorErr.Unlock()
	if !s.Configured {
		return s
	}
	var mainErr, backupErr error
	me, be := a.mirrorEntry(c.Main), a.mirrorEntry(c.Backup)
	var mst, bst espcrypt.DeviceStatus
	s.Main, mst, mainErr = boardStatus(c.Main, me)
	s.Backup, bst, backupErr = boardStatus(c.Backup, be)
	switch {
	case mainErr != nil || backupErr != nil:
		s.State = "waiting"
		var missing []string
		if mainErr != nil {
			missing = append(missing, a.mirrorMissing(s.Main, me))
		}
		if backupErr != nil {
			missing = append(missing, a.mirrorMissing(s.Backup, be))
		}
		s.Message = strings.Join(missing, " ")
	case c.Conflict != "":
		s.State, s.Message = "conflict", c.Conflict+" Choose which one to keep; the other is saved as a backup on this computer first."
	case containerSide(c, s.Main.Rev, s.Backup.Rev, s.Main.Hash, s.Backup.Hash) == "both":
		s.State, s.Message = "conflict", "Both ESP32s changed since the last sync. Choose which one to keep."
	case sealedLocked(containerSide(c, s.Main.Rev, s.Backup.Rev, s.Main.Hash, s.Backup.Hash), mst, bst, s.Main.Label, s.Backup.Label) != "":
		s.State, s.Message = "unlock", "Unlock "+sealedLocked(containerSide(c, s.Main.Rev, s.Backup.Rev, s.Main.Hash, s.Backup.Hash), mst, bst, s.Main.Label, s.Backup.Label)+
			" to sync: it keeps its data sealed with its chip, so the data only leaves it unlocked."
	case containerSide(c, s.Main.Rev, s.Backup.Rev, s.Main.Hash, s.Backup.Hash) != "":
		s.State, s.Message = "sync", "Syncing…"
	case !(s.Main.Unlocked && s.Backup.Unlocked) && (c.Slots.Side(mst, bst) != "" ||
		s.Main.Passkey && s.Backup.Passkey && (c.PasskeysPending || s.Main.PasskeyRev != s.Backup.PasskeyRev)):
		s.State, s.Message = "unlock", "Unlock both espvaults to sync the passkeys and codes."
	case s.Main.Passkey && s.Backup.Passkey && s.Main.PasskeyRev != s.Backup.PasskeyRev &&
		s.Main.PasskeyRev != c.PasskeyRev && s.Backup.PasskeyRev != c.PasskeyRev && !c.PasskeysPending:
		s.State, s.Message = "conflict", "The passkeys changed on both ESP32s since the last sync. Choose which one to keep."
	case c.Slots.Side(mst, bst) != "":
		s.State, s.Message = "sync", "Syncing the codes…"
	default:
		s.State, s.Message = "sync", "In sync"
		if slots.Holds(mst) && slots.Holds(bst) && !slots.Counted(mst, bst) {
			s.Note = "Update the firmware of both espvaults to 0.1.50 or newer: then changed codes sync by themselves. Until then, use Sync now."
		}
	}
	if s.Error != "" && s.State != "waiting" {
		s.State, s.Message = "error", "Sync failed: "+s.Error
	}
	return s
}

func (a *App) copyContainer(src, dst *vaultDeviceConnection, closeVaults bool) (uint32, error) {
	saved, err := backup.SaveBeforeSync(dst.Device, backup.SafetyDir(configDir()))
	if err != nil {
		return 0, fmt.Errorf("could not keep a copy of %s before syncing, so nothing was changed: %w", dst.Info.Label, err)
	}
	if saved != "" {
		a.logf("info", "[Mirror] Saved %s's data before the sync: %s", dst.Info.Label, saved)
	}
	data, rev, err := src.Device.ExportContainer()
	if err != nil {
		return 0, fmt.Errorf("reading %s: %w", src.Info.Label, err)
	}
	if !closeVaults {
		if err := dst.Device.ImportContainer(data, rev); err != nil {
			return 0, fmt.Errorf("writing %s: %w", dst.Info.Label, err)
		}
		a.logf("info", "[Mirror] Vault data copied from %s to %s (revision %d)", src.Info.Label, dst.Info.Label, rev)
		return rev, nil
	}
	if _, err := a.vm.LockForDevice(a.ctxOrBg(), dst.Info.serialKey()); err != nil {
		return 0, fmt.Errorf("close the vaults that use %s first: %w", dst.Info.Label, err)
	}
	a.mu.Lock()
	dstActive := a.activeVaultID == dst.Info.ID
	a.mu.Unlock()
	if dstActive {
		if err := a.LockAllVaults(); err != nil {
			return 0, err
		}
	}
	if err := dst.Device.ImportContainer(data, rev); err != nil {
		return 0, fmt.Errorf("writing %s: %w", dst.Info.Label, err)
	}
	a.logf("info", "[Mirror] Vault data copied from %s to %s (revision %d)", src.Info.Label, dst.Info.Label, rev)
	return rev, nil
}

func (a *App) copyPasskeys(src, dst *vaultDeviceConnection) (uint32, error) {
	data, rev, err := src.Device.ExportPasskeys()
	if err != nil {
		return 0, fmt.Errorf("reading passkeys from %s: %w", src.Info.Label, err)
	}
	if err := dst.Device.ImportPasskeys(data); err != nil {
		return 0, fmt.Errorf("writing passkeys to %s: %w", dst.Info.Label, err)
	}
	a.logf("info", "[Mirror] Passkeys copied from %s to %s", src.Info.Label, dst.Info.Label)
	return rev, nil
}

// mirrorTick syncs the two boards when one changed. fresh asks both for their
// status now; otherwise the status the app already has is enough to see that
// nothing changed, which keeps the Wi-Fi link free for other commands.
func (a *App) mirrorTick(fresh bool) {
	if !mirrorMu.TryLock() {
		return
	}
	defer mirrorMu.Unlock()
	if a.romBusy.Load() != 0 {
		return
	}
	c := a.mirrorConfig()
	if c.Main == "" || c.Backup == "" {
		return
	}
	m, b := a.mirrorEntry(c.Main), a.mirrorEntry(c.Backup)
	if m == nil || b == nil {
		return
	}
	ask := func(e *vaultDeviceConnection) (espcrypt.DeviceStatus, error) {
		if fresh {
			return e.Device.Status()
		}
		return e.Device.CachedStatus(statusFreshness(e, time.Second))
	}
	ms, err1 := ask(m)
	bs, err2 := ask(b)
	if !fresh && err1 == nil && err2 == nil && (containerSide(c, ms.Rev, bs.Rev, ms.ContainerHash, bs.ContainerHash) != "" ||
		ms.Unlocked && bs.Unlocked && (c.Slots.Side(ms, bs) != "" ||
			ms.Passkey && bs.Passkey && (c.PasskeysPending || ms.PasskeyRev != bs.PasskeyRev))) {
		// Never copy on an old answer.
		ms, err1 = m.Device.Status()
		bs, err2 = b.Device.Status()
	}
	if err1 != nil {
		a.setMirrorError(fmt.Errorf("%s does not answer: %w", m.Info.Label, err1))
		return
	}
	if err2 != nil {
		a.setMirrorError(fmt.Errorf("%s does not answer: %w", b.Info.Label, err2))
		return
	}
	if ms.Busy || bs.Busy {
		return
	}
	// Both answer: an error from before is over, unless this round fails too.
	var failed error
	defer func() { a.setMirrorError(failed) }()
	changed := false

	side := containerSide(c, ms.Rev, bs.Rev, ms.ContainerHash, bs.ContainerHash)
	if c.Conflict != "" {
		side = ""
	}
	if side == "" && ms.ContainerHash != "" && c.Hash != ms.ContainerHash {
		c.Hash, c.Rev = ms.ContainerHash, ms.Rev
		changed = true
	}
	if side != "" {
		var src, dst *vaultDeviceConnection
		switch side {
		case "main":
			src, dst = m, b
		case "backup":
			src, dst = b, m
		}
		if src == nil {
			return
		}
		if sealedLocked(side, ms, bs, m.Info.Label, b.Info.Label) != "" {
			// The status asks to unlock it; trying now only fails.
			return
		}
		// Never remove on its own what only the other board holds: a keyfile
		// made there is the only copy, and a vault without it is lost.
		if only := backup.OnlyOn(dst.Device, src.Device); len(only) > 0 {
			c.Conflict = fmt.Sprintf("%s holds %s that %s does not.", dst.Info.Label, strings.Join(only, ", "), src.Info.Label)
			a.logf("warn", "[Mirror] Not syncing: %s", c.Conflict)
			a.setMirrorConfig(c)
			runtime.EventsEmit(a.ctx, "devices:changed", nil)
			return
		}
		rev, err := a.copyContainer(src, dst, false)
		if err != nil {
			failed = err
			return
		}
		c.Rev = rev
		c.LastSync = time.Now().Format("2006-01-02 15:04:05")
		changed = true
		ms, _ = m.Device.Status()
		bs, _ = b.Device.Status()
		c.Hash = ms.ContainerHash
		if bs.ContainerHash != ms.ContainerHash {
			c.Hash = ""
		}
	}

	if ms.Passkey && bs.Passkey && ms.Unlocked && bs.Unlocked && (c.PasskeysPending || ms.PasskeyRev != bs.PasskeyRev) {
		var src, dst *vaultDeviceConnection
		switch {
		case c.PasskeysPending && c.PasskeyFrom == "backup":
			src, dst = b, m
		case c.PasskeysPending:
			src, dst = m, b
		case ms.PasskeyRev != c.PasskeyRev && bs.PasskeyRev == c.PasskeyRev:
			src, dst = m, b
		case bs.PasskeyRev != c.PasskeyRev && ms.PasskeyRev == c.PasskeyRev:
			src, dst = b, m
		}
		if src != nil {
			rev, err := a.copyPasskeys(src, dst)
			if err != nil {
				failed = err
			} else {
				c.PasskeyRev, c.PasskeysPending = rev, false
				c.LastSync = time.Now().Format("2006-01-02 15:04:05")
				changed = true
			}
		}
	}
	slotSide := c.Slots.Side(ms, bs)
	if fresh && slotSide == "" && slots.Holds(ms) && slots.Holds(bs) && !slots.Counted(ms, bs) {
		slotSide = "both" // older firmware does not tell: compare them
	}
	if slotSide != "" && c.Conflict == "" && failed == nil && ms.Unlocked && bs.Unlocked && ms.ContainerHash == bs.ContainerHash {
		next, done, err := slots.Sync(slots.SyncBoard{Name: m.Info.Label, Dev: m.Device}, slots.SyncBoard{Name: b.Info.Label, Dev: b.Device},
			c.Slots, slotSide, backup.SafetyDir(configDir()))
		var conflict slots.ConflictError
		switch {
		case errors.As(err, &conflict):
			c.Conflict = conflict.Text
			a.logf("warn", "[Mirror] Not syncing: %s", c.Conflict)
			changed = true
		case err != nil:
			failed = err
		default:
			changed = changed || next != c.Slots
			c.Slots = next
			if done != "" {
				a.logf("info", "[Mirror] %s", done)
				c.LastSync = time.Now().Format("2006-01-02 15:04:05")
			}
		}
	}
	if changed {
		a.setMirrorConfig(c)
		runtime.EventsEmit(a.ctx, "devices:changed", nil)
	}
}

func (a *App) StartMirror(mainID, backupID string) error {
	mirrorMu.Lock()
	defer mirrorMu.Unlock()
	if mainID == "" || backupID == "" || mainID == backupID {
		return errors.New("choose two different espvaults")
	}
	m, b := a.vaultEntry(mainID), a.vaultEntry(backupID)
	if m == nil || b == nil {
		return errors.New("connect both espvaults first")
	}
	ms, err := m.Device.Status()
	if err != nil {
		return err
	}
	if !ms.Initialized {
		return errors.New("set up a Vault passphrase on the main ESP32 first")
	}
	bs, err := b.Device.Status()
	if err != nil {
		return err
	}
	if !bs.StorageReady {
		if err := b.Device.InitializeStorage(); err != nil {
			return fmt.Errorf("preparing %s: %w", b.Info.Label, err)
		}
	}
	rev, err := a.copyContainer(m, b, true)
	if err != nil {
		return err
	}
	hash := ""
	if st, err := b.Device.Status(); err == nil {
		hash = st.ContainerHash
	}
	c := MirrorConfig{Main: mainID, Backup: backupID, Rev: rev, Hash: hash, PasskeysPending: ms.Passkey && bs.Passkey,
		PasskeyFrom: "main", Slots: slots.SyncState{Pending: "main"}, LastSync: time.Now().Format("2006-01-02 15:04:05")}
	a.setMirrorConfig(c)
	a.logf("info", "[Mirror] %s now mirrors %s", b.Info.Label, m.Info.Label)
	runtime.EventsEmit(a.ctx, "devices:changed", nil)
	return nil
}

func (a *App) StopMirror() {
	a.setMirrorConfig(MirrorConfig{})
	a.logf("info", "[Mirror] Mirror mode stopped; both ESP32s keep their data")
}

func (a *App) SwapMirror() {
	c := a.mirrorConfig()
	c.Main, c.Backup = c.Backup, c.Main
	// Passkeys that still wait go from the same board as before the swap.
	switch {
	case !c.PasskeysPending:
	case c.PasskeyFrom == "backup":
		c.PasskeyFrom = "main"
	default:
		c.PasskeyFrom = "backup"
	}
	c.Slots = c.Slots.Swapped()
	a.setMirrorConfig(c)
}

func (a *App) SyncMirrorNow() MirrorStatus {
	a.mirrorTick(true)
	return a.GetMirrorStatus()
}

func (a *App) ResolveMirrorConflict(keep string) error {
	mirrorMu.Lock()
	defer mirrorMu.Unlock()
	c := a.mirrorConfig()
	m, b := a.mirrorEntry(c.Main), a.mirrorEntry(c.Backup)
	if m == nil || b == nil {
		return errors.New("connect both espvaults first")
	}
	if keep != "main" && keep != "backup" {
		return errors.New("choose main or backup")
	}
	src, dst := m, b
	if keep == "backup" {
		src, dst = b, m
	}
	ss, err := src.Device.Status()
	if err != nil {
		return err
	}
	ds, err := dst.Device.Status()
	if err != nil {
		return err
	}
	rev, err := a.copyContainer(src, dst, true)
	if err != nil {
		return err
	}
	c.Rev = rev
	if st, err := dst.Device.Status(); err == nil {
		c.Hash = st.ContainerHash
	}
	if ss.Passkey && ds.Passkey {

		c.PasskeysPending, c.PasskeyFrom = true, keep
	}
	c.Slots = slots.SyncState{Pending: keep}
	c.LastSync = time.Now().Format("2006-01-02 15:04:05")
	c.Conflict = ""
	a.setMirrorConfig(c)
	return nil
}

// The backup file lives in internal/backup, shared with the command line.
type backupFile = backup.File

func (a *App) BackupToFile(deviceID string) (string, error) {
	e := a.vaultEntry(deviceID)
	if e == nil {
		return "", errors.New("connect the espvault you want to back up")
	}
	b, name, note, err := backup.Make(e.Device)
	if err != nil {
		return "", err
	}
	path, err := a.saveFile("Save espvault backup", name, b, runtime.FileFilter{DisplayName: "espvault backup (*.espcrypt)", Pattern: "*.espcrypt"})
	if err != nil {
		return "", err
	}
	a.logf("info", "[Backup] %s saved to %s%s", e.Info.Label, path, note)
	a.mu.Lock()
	if a.settings.Backups == nil {
		a.settings.Backups = map[string]string{}
	}
	a.settings.Backups[strings.ToUpper(e.Info.Serial)] = time.Now().Format(time.RFC3339)
	a.mu.Unlock()
	_ = a.persistSettings()
	return path + note, nil
}

var pendingPasskeyRestore = map[string]string{}
var pendingSlotRestore = map[string]string{}

type pendingPasswords struct {
	data  string
	bytes int
}

var pendingPasswordRestore = map[string]pendingPasswords{}

func (a *App) RestoreFromFile(deviceID string) (string, error) {
	e := a.vaultEntry(deviceID)
	if e == nil {
		return "", errors.New("connect the espvault you want to restore to")
	}
	var err error
	_, raw, err := a.openFile("Restore espvault backup", runtime.FileFilter{DisplayName: "espvault backup (*.espcrypt, *.espvault)", Pattern: "*.espcrypt;*.espvault"})
	if err != nil {
		return "", err
	}
	f, data, err := backup.Parse(raw)
	if err != nil {
		return "", err
	}
	st, err := e.Device.Status()
	if err != nil {
		return "", err
	}
	if !st.StorageReady {
		if err := e.Device.InitializeStorage(); err != nil {
			return "", err
		}
	}
	if _, err := a.vm.LockForDevice(a.ctxOrBg(), e.Info.serialKey()); err != nil {
		return "", err
	}
	if err := a.LockAllVaults(); err != nil {
		return "", err
	}
	if err := e.Device.ImportContainer(data, f.Rev); err != nil {
		return "", err
	}
	// The board now holds the backup, which opens with the passphrase used when
	// it was made. A remembered passphrase is from before: "stay unlocked" must
	// not try it, every wrong try counts on the board.
	after, _ := e.Device.Status()
	msg := "Backup restored and still unlocked: it uses the same passphrase."
	if !after.Unlocked {
		a.forgetPIN(e.Info.Serial)
		msg = "Backup restored. Unlock the espvault with the passphrase that was in use when the backup was made."
	}
	if f.Passkeys != "" {
		if st.Passkey {
			mirrorMu.Lock()
			pendingPasskeyRestore[e.Info.ID] = f.Passkeys
			mirrorMu.Unlock()
			msg += " The passkeys are restored once it is unlocked."
		} else {
			msg += " The passkeys in the backup need espcrypt firmware (ESP32-S3) on this board."
		}
	}
	if f.Passwords != "" {
		if st.PasswordStore {
			mirrorMu.Lock()
			pendingPasswordRestore[e.Info.ID] = pendingPasswords{f.Passwords, f.PasswordBytes}
			mirrorMu.Unlock()
			msg += " The passwords are restored once it is unlocked."
		} else {
			msg += " The passwords in the backup need newer firmware on this board."
		}
	}
	if f.Slots != "" {
		if st.TOTP {
			mirrorMu.Lock()
			pendingSlotRestore[e.Info.ID] = f.Slots
			mirrorMu.Unlock()
			if after.Unlocked {
				msg += " The slots are being restored."
			} else {
				msg += " The slots are restored once it is unlocked."
			}
		} else {
			msg += fmt.Sprintf(" The %d slots in the backup are not restored: slots need espcrypt on an ESP32-S3, which can type the codes.", f.SlotCount)
		}
	}
	a.logf("info", "[Backup] Backup from %s (%s) restored to %s", f.Created, f.Chip, e.Info.Label)
	runtime.EventsEmit(a.ctx, "devices:changed", nil)
	runtime.EventsEmit(a.ctx, "device:changed", true)
	return msg, nil
}

func (a *App) restorePendingPasskeys() {
	mirrorMu.Lock()
	defer mirrorMu.Unlock()
	for id, data := range pendingPasskeyRestore {
		e := a.vaultEntry(id)
		if e == nil {
			continue
		}
		st, err := e.Device.Status()
		if err != nil || !st.Unlocked {
			continue
		}
		if err := e.Device.ImportPasskeys(data); err != nil {
			a.logf("error", "[Backup] Restoring the passkeys on %s failed: %v", e.Info.Label, err)
		} else {
			a.logf("info", "[Backup] Passkeys restored on %s", e.Info.Label)
		}
		delete(pendingPasskeyRestore, id)
	}
	for id, data := range pendingSlotRestore {
		e := a.vaultEntry(id)
		if e == nil {
			continue
		}
		st, err := e.Device.Status()
		if err != nil || !st.Unlocked {
			continue
		}
		if err := e.Device.ImportSlots(data); err != nil {
			a.logf("error", "[Backup] Restoring the slots on %s failed: %v", e.Info.Label, err)
		} else {
			a.logf("info", "[Backup] Slots restored on %s", e.Info.Label)
		}
		delete(pendingSlotRestore, id)
	}
	for id, p := range pendingPasswordRestore {
		e := a.vaultEntry(id)
		if e == nil {
			continue
		}
		st, err := e.Device.Status()
		if err != nil || !st.Unlocked {
			continue
		}
		if err := e.Device.ImportPasswords(p.data, p.bytes); err != nil {
			a.logf("error", "[Backup] Restoring the passwords on %s failed: %v", e.Info.Label, err)
		} else {
			a.logf("info", "[Backup] Passwords restored on %s", e.Info.Label)
		}
		delete(pendingPasswordRestore, id)
	}
}
