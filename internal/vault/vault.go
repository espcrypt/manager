package vault

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"espcrypt/internal/espcrypt"
	"espcrypt/internal/veracrypt"
)

const Ext = ".hc32"

const MachineExt = ".vm32"

const labelPrefix = "Vault: "

const ServerApp = "SERVER"

// FilesApp has the key for loose files, see the package sealfile.
const FilesApp = "FILE"

// SendApp has the secret to receive files with, which the board never gives out.
const SendApp = "SEND"

const (
	ErrDeviceMissing  = "VAULT_DEVICE_MISSING"
	ErrVaultLocked    = "VAULT_LOCKED"
	ErrPasswordReq    = "PASSWORD_REQUIRED"
	ErrDeviceMismatch = "VAULT_DEVICE_MISMATCH"

	ErrDeviceLocked = "VAULT_DEVICE_LOCKED"
)

type Vault struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Path         string `json:"path"`
	KeyfileID    int    `json:"keyfileId"`
	KeyfileFID   string `json:"keyfileFid"`
	HasPassword  bool   `json:"hasPassword"`
	Created      string `json:"created"`
	DeviceSerial string `json:"deviceSerial"`
	Hash         string `json:"hash,omitempty"`
	PIM          int    `json:"pim,omitempty"`
	// Encryption is empty for a vault that was not made here, or by an older espcrypt.
	Encryption string `json:"encryption,omitempty"`

	// The keyfile that a change that was cut off was giving this vault.
	NextKeyfileID  int    `json:"nextKeyfileId,omitempty"`
	NextKeyfileFID string `json:"nextKeyfileFid,omitempty"`

	Letter   string `json:"letter,omitempty"`
	MountDir string `json:"mountDir,omitempty"`
	KeyLabel string `json:"keyLabel,omitempty"`

	Server     string `json:"server,omitempty"`
	ServerItem string `json:"serverItem,omitempty"`
}

func (v Vault) keyLabel() string {
	if v.KeyLabel != "" {
		return v.KeyLabel
	}
	return labelPrefix + v.Name
}

func (v Vault) UsesDevice(serial string) bool {
	return serial != "" && v.DeviceSerial == serial
}

type View struct {
	Vault
	Exists          bool   `json:"exists"`
	Mounted         bool   `json:"mounted"`
	MountPoint      string `json:"mountPoint"`
	KeyfileOnDevice bool   `json:"keyfileOnDevice"`
	KeyfileChecked  bool   `json:"keyfileChecked"`
	KeyReady        bool   `json:"keyReady"`
	Own             bool   `json:"own"`
	Board           string `json:"board"`
	// OtherBoard: an espvault is connected, but not the one of this vault.
	OtherBoard bool  `json:"otherBoard"`
	Size       int64 `json:"size"`
}

type CreateRequest struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	SizeMB     int    `json:"sizeMb"`
	Password   string `json:"password"`
	Encryption string `json:"encryption"`
	Hash       string `json:"hash"`
	Filesystem string `json:"filesystem"`
	PIM        int    `json:"pim"`
	FullFormat bool   `json:"fullFormat"`
	KeyfileOf  string `json:"-"`
	// KeyfileSize is one of KeyfileSizes; 0 for the usual one.
	KeyfileSize int `json:"keyfileSize"`
	// Passing is for a file that only stays here until it is on a server: its
	// empty part takes no room on this disk, and it is not opened.
	Passing bool `json:"-"`
}

type KeyfileChoice struct {
	ID    int    `json:"id"`
	Label string `json:"label"`
}

type OpenResult struct {
	Vault   *View           `json:"vault"`
	Choices []KeyfileChoice `json:"choices"`
}

func legacyConfigDir() string {
	d, _ := os.UserConfigDir()
	return filepath.Join(d, "PicoHSM"+" Manager")
}

func DefaultDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Documents", "Vaults")
}

func SafeName(s string) string {
	s = strings.Map(func(r rune) rune {
		if strings.ContainsRune(`/\:*?"<>|`, r) {
			return '_'
		}
		return r
	}, strings.TrimSpace(s))
	if s == "" {
		s = "Vault"
	}
	return s
}

func DefaultPath(name string) string {
	return filepath.Join(DefaultDir(), SafeName(name)+Ext)
}

// SizeText writes a number of bytes in the unit that fits it best.
func SizeText(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	v, unit := float64(n), ""
	for _, unit = range []string{"KB", "MB", "GB", "TB", "PB", "EB"} {
		if v /= 1024; v < 1023.995 {
			break
		}
	}
	return fmt.Sprintf("%.2f %s", v, unit)
}

func idFor(path string) string {
	h := sha1.Sum([]byte(filepath.Clean(path)))
	return hex.EncodeToString(h[:6])
}

func clearKeyBytes(groups ...[]byte) {
	for _, group := range groups {
		for i := range group {
			group[i] = 0
		}
	}
}

type Manager struct {
	Device func() (KeyStore, error)

	Devices  func() []KeyStore
	Progress func(text string)
	// Step reports progress with a known total (done of total); nil falls back to Progress.
	Step func(done, total int, text string)
	Log  func(level, format string, args ...any)

	SameData   func(a, b string) bool
	OnChange   func()
	BeforeLock func(ctx context.Context, id string) error
	AfterLock  func(ctx context.Context, v Vault) error
	// AfterOpen is called when a vault was mounted.
	AfterOpen func(v Vault)
	// UsedElsewhere says why the keyfile of v must stay (a vault on a server
	// uses it too), or nothing.
	UsedElsewhere func(v Vault) string

	mu   sync.Mutex
	file string
}

type KeyStore interface {
	PinVerified() bool
	Serial() string
	NewKeyfileBytes(int) ([]byte, error)
	ListDataObjects() ([]*espcrypt.DataObject, error)
	CreateDataObject(string, string, bool, []byte) (int, error)
	ReadDataObject(int) ([]byte, error)
	DeleteDataObject(int) error
	RenameDataObject(int, string) error
}

// Peek reads a data object only to show it, so the board's usage log does
// not count it (when the store can say so).
func Peek(d KeyStore, id int) ([]byte, error) {
	if p, ok := d.(interface{ PeekDataObject(int) ([]byte, error) }); ok {
		return p.PeekDataObject(id)
	}
	return d.ReadDataObject(id)
}

func NewManager(device func() (KeyStore, error)) *Manager {
	m := &Manager{Device: device, file: filepath.Join(ConfigDir(), "vaults.json")}
	if _, err := os.Stat(m.file); os.IsNotExist(err) {
		if b, err := os.ReadFile(filepath.Join(legacyConfigDir(), "vaults.json")); err == nil {
			var oldVaults []Vault
			if json.Unmarshal(b, &oldVaults) == nil && len(oldVaults) > 0 {
				m.Migrate(oldVaults)
			}
		}
		var legacy struct {
			Vaults []Vault `json:"vaults"`
		}
		for _, path := range []string{
			filepath.Join(ConfigDir(), "settings.json"),
			filepath.Join(legacyConfigDir(), "settings.json"),
		} {
			if b, err := os.ReadFile(path); err == nil && json.Unmarshal(b, &legacy) == nil {
				m.Migrate(legacy.Vaults)
				if len(m.Registry()) > 0 {
					break
				}
			}
		}
	}
	return m
}

func (m *Manager) progress(s string) {
	if m.Progress != nil {
		m.Progress(s)
	}
}

// watchFileGrowth reports how far VeraCrypt has written the new container
// until the returned stop function is called. After the last write VeraCrypt
// still makes the file system, which nobody can count.
func (m *Manager) watchFileGrowth(path string, sizeMB int, text string) (stop func()) {
	if m.Step == nil || sizeMB <= 0 {
		return func() {}
	}
	done := make(chan struct{})
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		t := time.NewTicker(500 * time.Millisecond)
		defer t.Stop()
		last := -1
		for {
			select {
			case <-done:
				return
			case <-t.C:
				size, err := written(path)
				if err != nil {
					continue
				}
				mb := int(size >> 20)
				if mb == last {
					continue
				}
				last = mb
				if mb >= sizeMB-1 {
					m.progress("Making the file system of the vault…")
					return
				}
				m.Step(mb, sizeMB, text)
			}
		}
	}()
	return func() { close(done); <-finished }
}

func (m *Manager) log(level, format string, args ...any) {
	if m.Log != nil {
		m.Log(level, format, args...)
	}
}

func (m *Manager) Registry() []Vault {
	m.mu.Lock()
	defer m.mu.Unlock()
	var vs []Vault
	if b, err := os.ReadFile(m.file); err == nil {
		_ = json.Unmarshal(b, &vs)
	}
	return vs
}

func (m *Manager) save(vs []Vault) error {
	m.mu.Lock()
	_ = os.MkdirAll(filepath.Dir(m.file), 0o700)
	b, _ := json.MarshalIndent(vs, "", "  ")
	tmp := m.file + ".tmp"
	err := os.WriteFile(tmp, b, 0o600)
	if err == nil {
		err = os.Rename(tmp, m.file)
	}
	m.mu.Unlock()
	if m.OnChange != nil {
		m.OnChange()
	}
	return err
}

func (m *Manager) update(id string, fn func(*Vault)) error {
	vs := m.Registry()
	for i := range vs {
		if vs[i].ID == id {
			fn(&vs[i])
		}
	}
	return m.save(vs)
}

func (m *Manager) Migrate(old []Vault) {
	if len(old) == 0 || len(m.Registry()) > 0 {
		return
	}
	_ = m.save(old)
}

func (m *Manager) Find(id string) (Vault, error) {
	for _, v := range m.Registry() {
		if v.ID == id {
			return v, nil
		}
	}
	return Vault{}, errors.New("vault not found")
}

func (m *Manager) FindByPath(path string) (Vault, bool) {
	for _, v := range m.Registry() {
		if filepath.Clean(v.Path) == filepath.Clean(path) {
			return v, true
		}
	}
	return Vault{}, false
}

func (m *Manager) device() (KeyStore, error) {
	if m.Device == nil {
		return nil, errors.New(ErrDeviceMissing + ": connect your espvault to use vaults")
	}
	d, err := m.Device()
	if err != nil || d == nil {
		return nil, errors.New(ErrDeviceMissing + ": connect your espvault to use vaults")
	}
	return d, nil
}

func (m *Manager) unlockedDevice() (KeyStore, error) {
	d, err := m.device()
	if err != nil {
		return nil, err
	}
	if !d.PinVerified() {
		return nil, errors.New(ErrVaultLocked + ": unlock your espvault with its passphrase")
	}
	return d, nil
}

func deviceMatchesVault(v Vault, d KeyStore) bool {
	return v.DeviceSerial == "" || deviceHasSerial(d, v.DeviceSerial)
}

func (m *Manager) matches(d KeyStore, serial string) bool {
	return deviceHasSerial(d, serial) || (m.SameData != nil && serial != "" && m.SameData(serial, d.Serial()))
}

// A board that got the data of the vault's own board (a restored backup, a copy)
// holds the same keyfile under the same id. Opening still needs the right
// keyfile: VeraCrypt refuses a wrong one, so this only saves a false "wrong
// espvault".
func holdsKeyfile(d KeyStore, id int, fid string) bool {
	if fid == "" || !d.PinVerified() {
		return false
	}
	objs, err := d.ListDataObjects()
	if err != nil {
		return false
	}
	for _, o := range objs {
		if o != nil && o.ID == id && o.FID == fid {
			return true
		}
	}
	return false
}

func deviceHasSerial(d KeyStore, serial string) bool {
	if serial == d.Serial() {
		return true
	}
	if legacy, ok := d.(interface{ LegacySerial() string }); ok {
		return legacy.LegacySerial() != "" && serial == legacy.LegacySerial()
	}
	return false
}

func ChipLabel(serial string) string {
	chip, id, ok := strings.Cut(strings.TrimSpace(serial), " ")
	if !ok {
		return serial
	}
	if len(id) > 6 {
		id = id[len(id)-6:]
	}
	return chip + " · " + id
}

// ownDevice is the connected board with exactly this serial (not a partner).
func (m *Manager) ownDevice(serial string) KeyStore {
	if serial == "" {
		return nil
	}
	if m.Devices != nil {
		for _, d := range m.Devices() {
			if d != nil && deviceHasSerial(d, serial) {
				return d
			}
		}
	}
	if d, err := m.device(); err == nil && deviceHasSerial(d, serial) {
		return d
	}
	return nil
}

// keyDevice is the unlocked espvault that holds this vault's keyfile: the
// board it was made on when that one is connected and unlocked, otherwise
// the active one (a mirror holds the same keyfile).
func (m *Manager) keyDevice(v Vault) (KeyStore, error) {
	// The vault's own board, when it is connected: unlocked it is the one to
	// read; locked, ask for its passphrase rather than trusting that a mirror
	// partner holds the same keyfile under the same number (it need not).
	if own := m.ownDevice(v.DeviceSerial); own != nil {
		if own.PinVerified() {
			return own, nil
		}
		if d, err := m.device(); err == nil && deviceHasSerial(d, v.DeviceSerial) {
			return nil, errors.New(ErrVaultLocked + ": unlock your espvault with its passphrase")
		}
		return nil, fmt.Errorf("%s[%s]: %q uses the keyfile on %s; unlock that espvault", ErrDeviceLocked, v.DeviceSerial, v.Name, ChipLabel(v.DeviceSerial))
	}
	d, err := m.unlockedDevice()
	if err != nil {
		return nil, err
	}
	if v.DeviceSerial != "" && !m.matches(d, v.DeviceSerial) && !holdsKeyfile(d, v.KeyfileID, v.KeyfileFID) {
		return nil, fmt.Errorf("%s: this vault belongs to %s; select that espvault", ErrDeviceMismatch, v.DeviceSerial)
	}
	return d, nil
}

func (m *Manager) readKeyfiles(v Vault) ([][]byte, error) {
	d, err := m.keyDevice(v)
	if err != nil {
		return nil, err
	}
	id, err := m.keyfileIDOn(d, v)
	if err != nil {
		return nil, err
	}
	kf, err := d.ReadDataObject(id)
	if err != nil {
		return nil, fmt.Errorf("the keyfile for this vault is not on this espvault: %w", err)
	}
	m.log("info", "[Vault] %q: keyfile %d read from %s", v.Name, id, ChipLabel(d.Serial()))
	return [][]byte{kf}, nil
}

// keyfileIDOn finds the vault's keyfile on d. On the vault's own board that
// is its id. On another board (a mirror partner) the same id can hold another
// keyfile when the two were not in sync, and VeraCrypt then only says "wrong
// keyfile": check the label the keyfile was made with ("Vault: <name>") and
// look it up by that when the id holds another vault's keyfile.
func (m *Manager) keyfileIDOn(d KeyStore, v Vault) (int, error) {
	// On its own board too: a mirror sync can have put another keyfile under
	// this number.
	objs, err := d.ListDataObjects()
	if err != nil {
		return v.KeyfileID, nil
	}
	want := v.keyLabel()
	var atID *espcrypt.DataObject
	for _, o := range objs {
		if o != nil && o.ID == v.KeyfileID {
			atID = o
		}
	}
	// A keyfile that somebody named otherwise is still the one, but on another
	// espvault only when none there has the name.
	renamed := atID != nil && !strings.HasPrefix(atID.Label, labelPrefix)
	if atID != nil && atID.Label == want || renamed && (v.DeviceSerial == "" || deviceHasSerial(d, v.DeviceSerial)) {
		return v.KeyfileID, nil
	}
	for _, o := range objs {
		if o != nil && o.Label == want {
			m.log("info", "[Vault] %q: keyfile %d on %s (it is keyfile %d on %s)", v.Name, o.ID, ChipLabel(d.Serial()), v.KeyfileID, ChipLabel(v.DeviceSerial))
			return o.ID, nil
		}
	}
	if renamed {
		return v.KeyfileID, nil
	}
	held := "nothing"
	if atID != nil {
		held = fmt.Sprintf("%q", atID.Label)
	}
	if v.DeviceSerial == "" || deviceHasSerial(d, v.DeviceSerial) {
		return 0, fmt.Errorf("the keyfile of %q is no longer on %s: keyfile %d there is %s, and no keyfile is named %q (a mirror sync may have replaced it; check Backup & sync for a copy from before)",
			v.Name, ChipLabel(d.Serial()), v.KeyfileID, held, want)
	}
	return 0, fmt.Errorf("%s: the keyfile of %q is not on %s (keyfile %d there is %s; the two boards are not in sync); connect %s",
		ErrDeviceMismatch, v.Name, ChipLabel(d.Serial()), v.KeyfileID, held, ChipLabel(v.DeviceSerial))
}

func (m *Manager) LockForDevice(ctx context.Context, serial string) (int, error) {
	return m.lockWhere(ctx, func(v Vault) bool { return v.UsesDevice(serial) })
}

// LockForLost closes the vaults of a board that is gone: its own, and those of
// its sync partner that were opened with it because the partner is not here.
func (m *Manager) LockForLost(ctx context.Context, serial string) (int, error) {
	return m.lockWhere(ctx, func(v Vault) bool {
		if v.UsesDevice(serial) {
			return true
		}
		return v.DeviceSerial != "" && serial != "" && m.SameData != nil && m.SameData(v.DeviceSerial, serial) && m.ownDevice(v.DeviceSerial) == nil
	})
}

func (m *Manager) lockWhere(ctx context.Context, which func(Vault) bool) (int, error) {
	var errs []string
	locked := 0
	for _, vv := range m.List() {
		if vv.Mounted && which(vv.Vault) {
			locked++
			if err := m.Lock(ctx, vv.ID); err != nil {
				errs = append(errs, err.Error())
			}
		}
	}
	if len(errs) > 0 {
		return locked, errors.New(strings.Join(errs, "; "))
	}
	return locked, nil
}

func (m *Manager) List() []View {
	registered := m.Registry()
	if len(registered) == 0 {
		return []View{}
	}
	info := veracrypt.Detect()
	var mounted []veracrypt.MountedVolume
	if info.Installed && runtime.GOOS != "windows" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		mounted, _ = veracrypt.List(ctx, info)
		cancel()
	}
	onDevice := map[string]bool{}
	listed := false
	var activeDevice KeyStore
	activeSerial, legacySerial := "", ""
	if d, err := m.device(); err == nil {
		activeDevice = d
		activeSerial = d.Serial()
		if legacy, ok := d.(interface{ LegacySerial() string }); ok {
			legacySerial = legacy.LegacySerial()
		}
		if objs, err := d.ListDataObjects(); err == nil {
			listed = true
			for _, o := range objs {
				onDevice[o.FID] = true
			}
		}
	}

	out := make([]View, 0, len(registered))
	for _, v := range registered {
		matchesActive := v.DeviceSerial == "" || (activeDevice != nil && (v.DeviceSerial == activeSerial || v.DeviceSerial == legacySerial || m.matches(activeDevice, v.DeviceSerial) || (listed && onDevice[v.KeyfileFID])))
		vv := View{Vault: v, Own: activeDevice == nil || matchesActive, Board: ChipLabel(v.DeviceSerial), KeyfileOnDevice: matchesActive && onDevice[v.KeyfileFID], KeyfileChecked: matchesActive && listed}
		if d := m.ownBoard(v); d != nil {
			vv.KeyReady = d.PinVerified()
		} else {
			vv.OtherBoard = activeDevice != nil && v.DeviceSerial != ""
		}
		if st, err := os.Stat(v.Path); err == nil {
			vv.Exists, vv.Size = true, st.Size()
		} else if strings.HasPrefix(v.Path, `\Device\`) {
			vv.Exists = true // a server vault opened live
		}
		vv.MountPoint = mountPointOf(v, mounted)
		vv.Mounted = vv.MountPoint != ""
		out = append(out, vv)
	}
	return out
}

func (m *Manager) Get(id string) (View, error) {
	for _, vv := range m.List() {
		if vv.ID == id {
			return vv, nil
		}
	}
	return View{}, errors.New("vault not found")
}

func mountPointOf(v Vault, mounted []veracrypt.MountedVolume) string {
	if runtime.GOOS == "windows" {
		// Its own file, not just any drive: another vault can have this letter now.
		if letter := veracrypt.DriveOf(v.Path, v.Letter); letter != "" {
			return letter + ":"
		}
		return ""
	}
	real := v.Path
	if r, err := filepath.EvalSymlinks(v.Path); err == nil {
		real = r
	}
	for _, mv := range mounted {
		if (mv.Path == real || mv.Path == v.Path) && !veracrypt.IsGhost(mv) {
			return mv.Target
		}
	}
	if v.MountDir != "" {
		for _, mv := range mounted {
			if mv.Path == "" && mv.Target == v.MountDir {
				return mv.Target
			}
		}
	}
	return ""
}

func (m *Manager) Create(ctx context.Context, r CreateRequest) (View, error) {
	info := veracrypt.Detect()
	if !info.Installed {
		return View{}, errors.New("VeraCrypt is not installed yet")
	}
	var source *Vault
	var d KeyStore
	var err error
	if r.KeyfileOf != "" {
		v, ferr := m.Find(r.KeyfileOf)
		if ferr != nil {
			return View{}, ferr
		}
		source = &v
		d, err = m.keyDevice(v)
	} else {
		d, err = m.unlockedDevice()
	}
	if err != nil {
		return View{}, err
	}
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" {
		return View{}, errors.New("give your vault a name")
	}
	if r.SizeMB < 5 {
		return View{}, errors.New("a vault must be at least 5 MB")
	}
	if r.Path == "" {
		r.Path = DefaultPath(r.Name)
	}
	if !strings.EqualFold(filepath.Ext(r.Path), Ext) && filepath.Ext(r.Path) == "" {
		r.Path += Ext
	}
	if _, err := os.Stat(r.Path); err == nil {
		return View{}, fmt.Errorf("%s already exists; choose another name", filepath.Base(r.Path))
	}
	_ = os.MkdirAll(filepath.Dir(r.Path), 0o700)
	if r.Encryption == "" {
		r.Encryption = "AES"
	}
	if r.Hash == "" {
		r.Hash = "sha512"
	}
	if r.Filesystem == "" {
		r.Filesystem = "exFAT"
	}
	if err := veracrypt.CanFormat(r.Filesystem); err != nil {
		return View{}, err
	}
	key, err := m.keyfileFor(d, r.Name, source, r.KeyfileSize)
	if err != nil {
		return View{}, err
	}
	kfs := [][]byte{key.data}
	defer func() { clearKeyBytes(kfs...) }()
	removeKeyfiles := func() {
		if source == nil {
			_ = d.DeleteDataObject(key.id)
		}
	}
	paths, cleanup, err := veracrypt.TempKeyfiles(kfs)
	if err != nil {
		removeKeyfiles()
		return View{}, err
	}
	text := "Creating the vault of " + SizeText(int64(r.SizeMB)<<20) + "…"
	m.progress(text)
	stopWatch := m.watchFileGrowth(r.Path, r.SizeMB, text)
	_, err = veracrypt.Create(ctx, info, veracrypt.CreateOptions{
		Path: r.Path, Size: fmt.Sprintf("%dM", r.SizeMB), Password: r.Password, PIM: r.PIM,
		Encryption: r.Encryption, Hash: r.Hash, Filesystem: r.Filesystem, Quick: !r.FullFormat, Keyfiles: paths,
		Dynamic: r.Passing && !r.FullFormat && canSparse(filepath.Dir(r.Path)),
	})
	stopWatch()
	cleanup()
	if err != nil {
		removeKeyfiles()
		_ = os.Remove(r.Path)
		m.log("error", "[Vault] Create failed: %v", err)
		return View{}, err
	}
	v := Vault{ID: m.freshID(r.Path), Name: r.Name, Path: r.Path, KeyfileID: key.id, KeyfileFID: key.fid, KeyLabel: key.label, Hash: r.Hash, PIM: r.PIM, Encryption: r.Encryption,
		HasPassword: r.Password != "", Created: time.Now().Format("2006-01-02 15:04"), DeviceSerial: key.serial}
	if err := m.save(append(without(m.Registry(), v), v)); err != nil {
		return View{}, err
	}
	m.log("info", "[Vault] %q created at %s (keyfile %s on the espvault)", r.Name, r.Path, v.KeyfileFID)
	if r.Passing {
		return m.Get(v.ID)
	}
	return m.Unlock(ctx, v.ID, r.Password)
}

type keyfile struct {
	id     int
	fid    string
	label  string
	serial string
	data   []byte
}

func (m *Manager) keyfileFor(d KeyStore, name string, source *Vault, size int) (keyfile, error) {
	if source != nil {
		id, err := m.keyfileIDOn(d, *source)
		if err != nil {
			return keyfile{}, err
		}
		data, err := d.ReadDataObject(id)
		if err != nil {
			return keyfile{}, fmt.Errorf("reading the keyfile from your espvault failed: %w", err)
		}
		return keyfile{id: source.KeyfileID, fid: source.KeyfileFID, label: source.keyLabel(), serial: source.DeviceSerial, data: data}, nil
	}
	m.progress("Generating a keyfile on your espvault…")
	size, err := keyfileSize(size)
	if err != nil {
		return keyfile{}, err
	}
	data, err := d.NewKeyfileBytes(size)
	if err != nil {
		return keyfile{}, err
	}
	id, err := d.CreateDataObject(labelPrefix+name, "VeraCrypt", true, data)
	if err != nil {
		clearKeyBytes(data)
		return keyfile{}, fmt.Errorf("storing the keyfile on your espvault failed: %w", err)
	}
	k := keyfile{id: id, label: labelPrefix + name, serial: d.Serial(), data: data}
	if o := objectAt(d, id); o != nil {
		k.fid, k.label = o.FID, o.Label
	}
	return k, nil
}

func objectAt(d KeyStore, id int) *espcrypt.DataObject {
	objs, err := d.ListDataObjects()
	if err != nil {
		return nil
	}
	for _, o := range objs {
		if o != nil && o.ID == id {
			return o
		}
	}
	return nil
}

func samePath(a, b string) bool { return filepath.Clean(a) == filepath.Clean(b) }

func without(vs []Vault, gone Vault) []Vault {
	out := make([]Vault, 0, len(vs))
	for _, v := range vs {
		if v.ID != gone.ID && !samePath(v.Path, gone.Path) {
			out = append(out, v)
		}
	}
	return out
}

func (m *Manager) freshID(path string) string {
	id, vs := idFor(path), m.Registry()
	for n := 2; ; n++ {
		taken := false
		for _, v := range vs {
			taken = taken || (v.ID == id && !samePath(v.Path, path))
		}
		if !taken {
			return id
		}
		id = idFor(fmt.Sprintf("%s#%d", filepath.Clean(path), n))
	}
}

func (m *Manager) Unlock(ctx context.Context, id, password string) (View, error) {
	return m.unlock(ctx, id, password, false)
}

func (m *Manager) unlock(ctx context.Context, id, password string, readOnly bool) (View, error) {
	v, err := m.Find(id)
	if err != nil {
		return View{}, err
	}
	if _, err := m.keyDevice(v); err != nil {
		return View{}, err
	}
	if v.HasPassword && password == "" {
		return View{}, errors.New(ErrPasswordReq + ": this vault also has a password")
	}
	info := veracrypt.Detect()
	if !info.Installed {
		return View{}, errors.New("VeraCrypt is not installed yet")
	}
	if _, err := os.Stat(v.Path); err != nil && !strings.HasPrefix(v.Path, `\Device\`) {
		return View{}, fmt.Errorf("vault file not found: %s", v.Path)
	}
	if v.NextKeyfileID != 0 && v.Server == "" {
		// Finish a new keyfile that was cut off. When this does not work, the
		// vault may still open below.
		if home, done, err := m.homeOf(v); err == nil {
			if n, _, err := m.Rekey(v, home, password, 0); err == nil {
				v.KeyfileID, v.KeyfileFID, v.KeyLabel, v.DeviceSerial, v.NextKeyfileID, v.NextKeyfileFID = n.KeyfileID, n.KeyfileFID, n.KeyLabel, n.DeviceSerial, 0, ""
			} else {
				m.log("warn", "[Vault] The new keyfile of %q is not finished: %v", v.Name, err)
			}
			done()
		}
	}
	m.progress("Reading the keyfile of " + v.Name + "…")
	kfs, err := m.readKeyfiles(v)
	if err != nil {
		return View{}, err
	}
	defer clearKeyBytes(kfs...)
	paths, cleanup, err := veracrypt.TempKeyfiles(kfs)
	if err != nil {
		return View{}, err
	}
	defer cleanup()
	target := ""
	if runtime.GOOS == "windows" {
		if letter := veracrypt.DriveOf(v.Path, v.Letter); letter != "" {
			m.log("info", "[Vault] %q was already unlocked at %s:", v.Name, letter)
			_ = m.update(v.ID, func(x *Vault) { x.Letter = letter })
			return m.Get(v.ID)
		}
		if free := FreeDriveLetters(); len(free) > 0 {
			target = free[0]
		}
	} else {
		target = freeMountDir(v.Name)
	}
	m.progress("Unlocking " + v.Name + "…")
	if runtime.GOOS != "windows" {
		if point, ok := veracrypt.MountedAt(ctx, info, v.Path); ok {
			m.log("info", "[Vault] %q was already unlocked at %s", v.Name, point)
			_ = m.update(v.ID, func(x *Vault) { x.MountDir = point })
			return m.Get(v.ID)
		}
		if n, _ := veracrypt.ReapGhosts(ctx, info, v.Path); n > 0 {
			m.log("info", "[Vault] Cleaned up %d leftover mount(s) of %q", n, v.Name)
		}
	}
	options := veracrypt.MountOptions{Path: v.Path, Target: target, Password: password, Keyfiles: paths, Hash: v.Hash, PIM: v.PIM, ReadOnly: readOnly}
	_, err = veracrypt.Mount(ctx, info, options)
	for try := 0; err != nil && runtime.GOOS == "windows" && target != "" && try < 3 && !slices.Contains(FreeDriveLetters(), target); try++ {
		// Another program took this letter in the meantime.
		free := FreeDriveLetters()
		if len(free) == 0 {
			break
		}
		target = free[0]
		options.Target = target
		_, err = veracrypt.Mount(ctx, info, options)
	}
	if err != nil && runtime.GOOS != "windows" && strings.Contains(strings.ToLower(err.Error()), "already") {
		if n, _ := veracrypt.ReapGhosts(ctx, info, v.Path); n > 0 {
			m.log("info", "[Vault] Cleaned up %d leftover mount(s) of %q, trying again", n, v.Name)
			_, err = veracrypt.Mount(ctx, info, options)
		}
	}
	if err != nil && v.NextKeyfileID != 0 {
		n := v
		n.KeyfileID, n.KeyfileFID = v.NextKeyfileID, v.NextKeyfileFID
		if more, kerr := m.readKeyfiles(n); kerr == nil {
			defer clearKeyBytes(more...)
			if options.Keyfiles, cleanup, kerr = veracrypt.TempKeyfiles(more); kerr == nil {
				_, kerr = veracrypt.Mount(ctx, info, options)
				cleanup()
			}
			if kerr == nil {
				err = m.update(v.ID, func(x *Vault) {
					x.KeyfileID, x.KeyfileFID, x.NextKeyfileID, x.NextKeyfileFID = n.KeyfileID, n.KeyfileFID, 0, ""
				})
			}
		}
	}
	if err != nil {
		m.log("error", "[Vault] Unlock of %q failed: %v", v.Name, err)
		if veracrypt.IsNeedsPassword(err) {
			return View{}, err
		}
		if v.HasPassword && strings.Contains(err.Error(), "Incorrect password") {
			return View{}, errors.New("could not unlock: wrong password?")
		}
		if m.notItsBoard(v) != nil {
			return View{}, fmt.Errorf("%s: %q belongs to %s; connect that espvault", ErrDeviceMismatch, v.Name, ChipLabel(v.DeviceSerial))
		}
		return View{}, fmt.Errorf("could not unlock: %v", err)
	}
	m.moveTo(m.notItsBoard(v), v)
	if runtime.GOOS == "windows" {
		_ = m.update(v.ID, func(x *Vault) { x.Letter = target })
	} else {
		_ = m.update(v.ID, func(x *Vault) { x.MountDir = target })
	}
	vv, _ := m.opened(v.ID, target)
	m.log("info", "[Vault] %q unlocked at %s", v.Name, vv.MountPoint)
	return vv, nil
}

// opened describes a vault that was just mounted on target. Asking VeraCrypt
// and the espvault for everything again would only keep the user waiting.
func (m *Manager) opened(id, target string) (View, error) {
	if v, err := m.Find(id); err == nil && m.AfterOpen != nil {
		m.AfterOpen(v)
	}
	if runtime.GOOS == "windows" || !veracrypt.IsMountPoint(target) {
		return m.Get(id)
	}
	v, err := m.Find(id)
	if err != nil {
		return View{}, err
	}
	if real, err := filepath.EvalSymlinks(target); err == nil {
		target = real
	}
	vv := View{Vault: v, Exists: true, Mounted: true, MountPoint: target, KeyfileOnDevice: true, KeyfileChecked: true, KeyReady: true}
	if st, err := os.Stat(v.Path); err == nil {
		vv.Size = st.Size()
	}
	return vv, nil
}

// ErrInUse: something still has files of the vault open.
var ErrInUse = errors.New("something still uses it")

func (m *Manager) Lock(ctx context.Context, id string) error { return m.lock(ctx, id, false) }

// ForceLock closes a vault although something still has it open. What a
// program has not saved yet is lost, so only on the user's word.
func (m *Manager) ForceLock(ctx context.Context, id string) error { return m.lock(ctx, id, true) }

func (m *Manager) lock(ctx context.Context, id string, force bool) error {
	vv, err := m.Get(id)
	if err != nil {
		return err
	}
	if !vv.Mounted {
		return nil
	}
	if m.BeforeLock != nil {
		if err := m.BeforeLock(ctx, id); err != nil {
			return err
		}
	}
	target := vv.MountPoint

	info := veracrypt.Detect()
	_, err = veracrypt.Dismount(ctx, info, target, force)
	for attempt := 0; err != nil && attempt < 3; attempt++ {
		time.Sleep(time.Second)
		_, err = veracrypt.Dismount(ctx, info, target, force)
	}
	if err != nil {
		if info.Installed && !force {
			return fmt.Errorf("could not lock %s: %w (close open files and try again)", vv.Name, ErrInUse)
		}
		return fmt.Errorf("could not lock %s: %w", vv.Name, err)
	}
	if runtime.GOOS != "windows" && strings.HasPrefix(target, mountRoot()) {
		_ = os.Remove(target)
	}
	if vv.Letter != "" || vv.MountDir != "" {
		_ = m.update(id, func(x *Vault) { x.Letter, x.MountDir = "", "" })
	}
	m.log("info", "[Vault] %q locked", vv.Name)
	if m.AfterLock != nil {
		return m.AfterLock(ctx, vv.Vault)
	}
	return nil
}

func (m *Manager) Adopt(v Vault) (Vault, error) {
	v.ID, v.Letter, v.MountDir = m.freshID(v.Path), "", ""
	return v, m.save(append(without(m.Registry(), v), v))
}

func (v Vault) Portable() Vault {
	v.KeyLabel = v.keyLabel()
	v.ID, v.Path, v.Letter, v.MountDir, v.Server, v.ServerItem = "", "", "", "", "", ""
	return v
}

func (v Vault) SameKeyfile(o Vault) bool {
	return o.DeviceSerial == v.DeviceSerial && o.keyLabel() == v.keyLabel() &&
		(o.KeyfileID == v.KeyfileID || o.KeyfileFID != "" && o.KeyfileFID == v.KeyfileFID)
}

func (m *Manager) Ready(v Vault) error {
	_, err := m.keyDevice(v)
	return err
}

func (m *Manager) DropKeyfile(v Vault) string { return m.dropKeyfile(v) }

func (m *Manager) LockAll(ctx context.Context) (int, error) {
	var errs []string
	open := 0
	for _, vv := range m.List() {
		if vv.Mounted {
			open++
			if err := m.Lock(ctx, vv.ID); err != nil {
				errs = append(errs, err.Error())
			}
		}
	}
	if len(errs) > 0 {
		return open, errors.New(strings.Join(errs, "; "))
	}
	return open, nil
}

func (m *Manager) addOn(d KeyStore, path string, keyfileID int, hasPassword bool) (View, error) {
	o := objectAt(d, keyfileID)
	if o == nil {
		return View{}, errors.New("that keyfile is not on the espvault")
	}
	name := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	v := Vault{ID: m.freshID(path), Name: name, Path: path, KeyfileID: keyfileID, KeyfileFID: o.FID, KeyLabel: o.Label, HasPassword: hasPassword,
		Created: time.Now().Format("2006-01-02 15:04"), DeviceSerial: d.Serial()}
	if err := m.save(append(without(m.Registry(), v), v)); err != nil {
		return View{}, err
	}
	return m.Get(v.ID)
}

func (m *Manager) Rename(id, name string) error {
	return m.update(id, func(v *Vault) { v.KeyLabel, v.Name = v.keyLabel(), strings.TrimSpace(name) })
}

func (m *Manager) MoveFile(id, path string) error {
	v, err := m.Get(id)
	if err != nil {
		return err
	}
	if v.Mounted {
		return fmt.Errorf("lock %s first", v.Name)
	}
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s already exists", filepath.Base(path))
	}
	if err := os.Rename(v.Path, path); err != nil {
		return err
	}
	if err := m.update(id, func(x *Vault) { x.Path = path }); err != nil {
		_ = os.Rename(path, v.Path)
		return err
	}
	return nil
}

func (m *Manager) Forget(id string) error {
	vs := []Vault{}
	for _, v := range m.Registry() {
		if v.ID != id {
			vs = append(vs, v)
		}
	}
	return m.save(vs)
}

// ChangeOn changes the password of a vault that is not mounted.
func (m *Manager) ChangeOn(ctx context.Context, v Vault, oldPassword, newPassword string) error {
	if home, done, err := m.homeOf(v); err == nil {
		err = m.ChangeHeader(v, home, oldPassword, newPassword)
		done()
		if !errors.Is(err, veracrypt.ErrHeader) {
			return err
		}
	} else if runtime.GOOS == "windows" {
		return err
	}
	if runtime.GOOS == "windows" {
		return fmt.Errorf("wrong current password? Otherwise: %w", errOtherCipher)
	}
	kfs, err := m.readKeyfiles(v)
	if err != nil {
		return err
	}
	defer clearKeyBytes(kfs...)
	paths, cleanup, err := veracrypt.TempKeyfiles(kfs)
	if err != nil {
		return err
	}
	defer cleanup()
	m.progress("Changing the vault password…")
	if _, err := veracrypt.Change(ctx, veracrypt.Detect(), veracrypt.ChangeOptions{Path: v.Path,
		OldPassword: oldPassword, NewPassword: newPassword, OldPIM: v.PIM, NewPIM: v.PIM, OldKeyfiles: paths, NewKeyfiles: paths}); err != nil {
		return fmt.Errorf("could not change the password (wrong current password?): %w", err)
	}
	m.log("info", "[Vault] Password of %q changed", v.Name)
	return nil
}

// StillMounted is a quick look whether the drive of an open vault is there,
// without asking VeraCrypt. When it cannot tell, it says yes.
func StillMounted(v Vault) bool {
	if runtime.GOOS == "windows" {
		return veracrypt.DriveOf(v.Path, v.Letter) != ""
	}
	if v.MountDir == "" {
		return true
	}
	answer := make(chan bool, 1)
	go func() { answer <- veracrypt.IsMountPoint(v.MountDir) }()
	select {
	case yes := <-answer:
		return yes
	case <-time.After(5 * time.Second):
		return true
	}
}

// Release makes VeraCrypt let go of a container file, mounted or not.
func (m *Manager) Release(ctx context.Context, path string) error {
	info := veracrypt.Detect()
	if !info.Installed || runtime.GOOS == "windows" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	mounted, err := veracrypt.List(ctx, info)
	if err != nil {
		return err
	}
	for _, mv := range mounted {
		if !samePath(strings.TrimPrefix(mv.Path, "/private"), strings.TrimPrefix(path, "/private")) {
			continue
		}
		target := mv.Path
		if t := strings.TrimSpace(mv.Target); t != "" && t != "-" {
			target = t
		}
		if _, derr := veracrypt.Dismount(ctx, info, target, true); derr != nil {
			err = derr
		}
	}
	return err
}

// ReleaseDrive makes VeraCrypt let go of the drive a vault was mounted on.
func (m *Manager) ReleaseDrive(ctx context.Context, v Vault) error {
	target := v.MountDir
	if runtime.GOOS == "windows" {
		target = v.Letter
	}
	if target == "" {
		return nil
	}
	info := veracrypt.Detect()
	mounted, err := veracrypt.List(ctx, info)
	if err != nil {
		return err
	}
	for _, mv := range mounted {
		if strings.TrimSuffix(mv.Target, ":") == target {
			_, err = veracrypt.Dismount(ctx, info, target, true)
		}
	}
	return err
}

func (m *Manager) ChangePassword(ctx context.Context, id, oldPassword, newPassword string) error {
	v, err := m.Find(id)
	if err != nil {
		return err
	}
	if _, err := m.keyDevice(v); err != nil {
		return err
	}
	vv, _ := m.Get(id)
	wasOpen := vv.Mounted
	if wasOpen {
		if err := m.Lock(ctx, id); err != nil {
			return err
		}
	}
	if err := m.ChangeOn(ctx, v, oldPassword, newPassword); err != nil {
		if wasOpen {
			_, _ = m.Unlock(ctx, id, oldPassword)
		}
		return err
	}
	if err := m.update(id, func(x *Vault) { x.HasPassword = newPassword != "" }); err != nil {
		return err
	}
	if wasOpen {
		_, err := m.Unlock(ctx, id, newPassword)
		return err
	}
	return nil
}

func (m *Manager) OpenFile(ctx context.Context, path, password string, keyfileID int, hasPassword bool) (OpenResult, error) {
	if _, err := os.Stat(path); err != nil {
		return OpenResult{}, fmt.Errorf("file not found: %s", path)
	}
	if v, ok := m.FindByPath(path); ok {
		vv, err := m.Unlock(ctx, v.ID, password)
		if err != nil {
			return OpenResult{}, err
		}
		return OpenResult{Vault: &vv}, nil
	}
	boards, err := m.unlockedBoards()
	if err != nil {
		return OpenResult{}, err
	}
	if keyfileID >= 0 {
		return m.openWith(ctx, boards[0], path, password, keyfileID, hasPassword)
	}
	matches, choices := keyfilesFor(boards[:1], path)
	if len(matches) == 0 && len(boards) > 1 {
		matches, _ = keyfilesFor(boards[1:], path)
	}
	for _, k := range matches {
		var r OpenResult
		if r, err = m.openWith(ctx, k.board, path, password, k.id, hasPassword); err == nil || ctx.Err() != nil || veracrypt.IsNeedsPassword(err) {
			return r, err
		}
	}
	if len(matches) > 0 {
		return OpenResult{}, err
	}
	switch len(choices) {
	case 0:
		return OpenResult{}, errors.New("there is no keyfile on this espvault that could open this file")
	case 1:
		return m.openWith(ctx, boards[0], path, password, choices[0].ID, hasPassword)
	}
	return OpenResult{Choices: choices}, nil
}

func (m *Manager) openWith(ctx context.Context, d KeyStore, path, password string, keyfileID int, hasPassword bool) (OpenResult, error) {
	vv, err := m.addOn(d, path, keyfileID, hasPassword || password != "")
	if err != nil {
		return OpenResult{}, err
	}
	out, err := m.Unlock(ctx, vv.ID, password)
	if err != nil {
		_ = m.Forget(vv.ID)
		return OpenResult{}, err
	}
	return OpenResult{Vault: &out}, nil
}

func (m *Manager) unlockedBoards() ([]KeyStore, error) {
	var out []KeyStore
	active, err := m.unlockedDevice()
	if err == nil {
		out = append(out, active)
	}
	if m.Devices != nil {
		for _, d := range m.Devices() {
			if d != nil && d.PinVerified() && (active == nil || d.Serial() != active.Serial()) {
				out = append(out, d)
			}
		}
	}
	if len(out) == 0 {
		return nil, err
	}
	return out, nil
}

type boardKeyfile struct {
	board KeyStore
	id    int
}

var copySuffix = regexp.MustCompile(`(?i)([ _-]*\(\d+\)|[ _-]+(copy|kopie)([ _-]*\(?\d+\)?)?|[ _-]+\d+)$`)

func keyfilesFor(boards []KeyStore, path string) ([]boardKeyfile, []KeyfileChoice) {
	base := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	names := []string{base, copySuffix.ReplaceAllString(base, "")}
	machine := strings.EqualFold(filepath.Ext(path), MachineExt)
	var matches []boardKeyfile
	var choices, machines []KeyfileChoice
	for i, d := range boards {
		objs, err := d.ListDataObjects()
		if err != nil {
			continue
		}
		for _, o := range objs {
			if !maybeKeyfile(o) {
				continue
			}
			if i == 0 {
				c := KeyfileChoice{ID: o.ID, Label: o.Label}
				choices = append(choices, c)
				if strings.HasPrefix(o.Label, labelPrefix+"VM ") {
					machines = append(machines, c)
				}
			}
		}
	}
	for n, name := range names {
		if n > 0 && name == names[0] {
			break
		}
		for _, d := range boards {
			objs, _ := d.ListDataObjects()
			for _, o := range objs {
				if maybeKeyfile(o) && labelFits(o.Label, name, filepath.Base(path), machine) {
					matches = append(matches, boardKeyfile{board: d, id: o.ID})
				}
			}
		}
	}
	if machine && len(machines) > 0 {
		choices = machines
	}
	return matches, choices
}

func maybeKeyfile(o *espcrypt.DataObject) bool {
	return o != nil && o.Private && o.App != "TOTP" && o.App != "APIKEY" && o.App != ServerApp && o.App != FilesApp && o.App != SendApp
}

func labelFits(label, name, file string, machine bool) bool {
	title := strings.TrimPrefix(label, labelPrefix)
	for _, l := range []string{label, title, SafeName(title)} {
		if strings.EqualFold(l, name) || strings.EqualFold(l, file) {
			return true
		}
	}
	return machine && strings.EqualFold(SafeName(title), "VM "+name)
}

func FreeDriveLetters() []string {
	if runtime.GOOS != "windows" {
		return nil
	}
	// A letter is only free when Windows has nothing on it. Checking the path
	// alone is not enough: a mapped network drive that is offline fails os.Stat
	// but still owns its letter, and VeraCrypt then refuses to mount there with
	// its generic "wrong password/keyfile/PIM" error.
	used := usedDriveLetters()
	var out []string
	for c := 'Z'; c >= 'D'; c-- {
		if used[byte(c)] {
			continue
		}
		if _, err := os.Stat(string(c) + `:\`); err != nil {
			out = append(out, string(c))
		}
	}
	return out
}

func mountRoot() string {
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		return "/mnt/espcrypt"
	}
	home, _ := os.UserHomeDir()
	if r, err := filepath.EvalSymlinks(home); err == nil {
		home = r
	}
	return filepath.Join(home, "Vaults")
}

func freeMountDir(name string) string {
	base := SafeName(name)
	root := mountRoot()
	_ = os.MkdirAll(root, 0o700)
	for i := 1; i < 100; i++ {
		p := filepath.Join(root, base)
		if i > 1 {
			p = fmt.Sprintf("%s %d", p, i)
		}
		entries, err := os.ReadDir(p)
		if os.IsNotExist(err) || (err == nil && len(entries) == 0) {
			return p
		}
	}
	return ""
}

func (m *Manager) Destroy(ctx context.Context, id string) (string, error) {
	v, err := m.Find(id)
	if err != nil {
		return "", err
	}
	if err := m.lock(ctx, id, false); err != nil {
		return "", err
	}
	if err := os.Remove(v.Path); err != nil && !os.IsNotExist(err) {
		return "", err
	}
	left := m.dropKeyfile(v)
	if left == "" {
		m.log("info", "[Vault] %q and its keyfile were deleted", v.Name)
	} else {
		m.log("info", "[Vault] %q was deleted; %s", v.Name, left)
	}
	return left, m.Forget(id)
}

// notItsBoard is the active espvault when the one of the vault is not connected.
// It can still have the keyfile, from a restored backup, but its keyfile with
// the same number can also be of something else.
func (m *Manager) notItsBoard(v Vault) KeyStore {
	if v.DeviceSerial == "" || m.ownBoard(v) != nil {
		return nil
	}
	d, err := m.device()
	if err != nil {
		return nil
	}
	return d
}

// moveTo notes that the keyfile of the vault is on d now, after it opened with
// that one: a backup was restored on another espvault.
func (m *Manager) moveTo(d KeyStore, v Vault) {
	if d == nil || v.Server != "" {
		return
	}
	id, err := m.keyfileIDOn(d, v)
	if err != nil {
		return
	}
	o := objectAt(d, id)
	if o == nil {
		return
	}
	if m.update(v.ID, func(x *Vault) { x.DeviceSerial, x.KeyfileID, x.KeyfileFID = d.Serial(), id, o.FID }) == nil {
		m.log("info", "[Vault] %q now belongs to %s", v.Name, ChipLabel(d.Serial()))
	}
}

func (m *Manager) ownBoard(v Vault) KeyStore {
	if d := m.ownDevice(v.DeviceSerial); d != nil {
		return d
	}
	if d, err := m.device(); err == nil && v.DeviceSerial != "" && m.matches(d, v.DeviceSerial) {
		return d
	}
	return nil
}

func (m *Manager) dropKeyfile(v Vault) string {
	if why := m.usedBy(v); why != "" {
		return "its keyfile stays, " + why
	}
	board := "its espvault"
	if v.DeviceSerial != "" {
		board = ChipLabel(v.DeviceSerial)
	}
	d := m.ownBoard(v)
	if d == nil {
		return "its keyfile stays on " + board + ", which is not connected"
	}
	if !d.PinVerified() {
		return "its keyfile stays on " + board + ", which is locked"
	}
	objs, err := d.ListDataObjects()
	if err != nil {
		return "its keyfile stays on " + board + ", which did not answer"
	}
	if v.NextKeyfileID != 0 {
		for _, o := range objs {
			if o != nil && o.ID == v.NextKeyfileID && o.Label == v.keyLabel() && o.ID != v.KeyfileID {
				_ = d.DeleteDataObject(o.ID)
			}
		}
	}
	target := -1
	for _, o := range objs {
		if o != nil && o.Label == v.keyLabel() && (target < 0 || o.ID == v.KeyfileID) {
			target = o.ID
		}
	}
	if target < 0 {
		return "its keyfile was not found on " + board
	}
	if err := d.DeleteDataObject(target); err != nil {
		return "its keyfile could not be removed from " + board
	}
	return ""
}
