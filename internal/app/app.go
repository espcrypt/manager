package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"espcrypt/internal/espcrypt"
	"espcrypt/internal/front"
	"espcrypt/internal/i18n"
	"espcrypt/internal/quickunlock"
	"espcrypt/internal/server"
	"espcrypt/internal/sshagent"
	"espcrypt/internal/vault"
	"espcrypt/internal/veracrypt"
	"espcrypt/internal/vmachine"
)

type Settings struct {
	StayUnlocked       bool   `json:"stayUnlocked"`
	NoBrowserExtension bool   `json:"noBrowserExtension"`
	ConfirmSign        bool   `json:"confirmSign"`
	AgentAutostart     bool   `json:"agentAutostart"`
	AutoConnect        bool   `json:"autoConnect"`
	LastReader         string `json:"lastReader"`
	ActiveVaultID      string `json:"activeVaultDevice"`

	MountBase       string        `json:"mountBase"`
	Vaults          []vault.Vault `json:"vaults,omitempty"`
	LockOnRemove    bool          `json:"lockOnRemove"`
	OpenAfterUnlock bool          `json:"openAfterUnlock"`
	NotifyOnConnect bool          `json:"notifyOnConnect"`
	RunInBackground bool          `json:"runInBackground"`
	// NoStartAtLogin turns off starting espcrypt hidden at sign-in (on by
	// default, so espvault gets its clock and slots type without opening the app).
	NoStartAtLogin bool `json:"noStartAtLogin"`
	NoQuickUnlock  bool `json:"noQuickUnlock"`
	NoAutoUpdate   bool `json:"noAutoUpdate"`
	NoFileMenu     bool `json:"noFileMenu"`
	// Language: "nl" and so on, or "" for that of the computer.
	Language string `json:"language"`

	// Locking when nobody is there; 0 minutes is never.
	LockOnScreenLock bool `json:"lockOnScreenLock"`
	LockOnSleep      bool `json:"lockOnSleep"`
	LockAfterMinutes int  `json:"lockAfterMinutes"`

	Mirror MirrorConfig `json:"mirror"`

	SSHKeys map[string][]cachedSSHKey `json:"sshKeys,omitempty"`

	Wireless map[string]WirelessPairing `json:"wireless,omitempty"`

	// Backups: when each espvault (by serial) was last saved to a backup file.
	Backups map[string]string `json:"backups,omitempty"`

	AutoBackup   bool   `json:"autoBackup"`
	BackupFolder string `json:"backupFolder"`
	BackupKeep   int    `json:"backupKeep"`
	// BackupServer is the server that gets the daily backups too, with its name
	// for while the espvault is locked.
	BackupServer     string                  `json:"backupServer,omitempty"`
	BackupServerName string                  `json:"backupServerName,omitempty"`
	ServerBackups    map[string]ServerBackup `json:"serverBackups,omitempty"`
}

type LogEntry struct {
	Time  string `json:"time"`
	Level string `json:"level"`
	Msg   string `json:"msg"`
}

type Status struct {
	Connected         bool               `json:"connected"`
	DeviceType        string             `json:"deviceType"`
	Firmware          string             `json:"firmware"`
	SecureBoot        bool               `json:"secureBoot"`
	FlashEncrypted    bool               `json:"flashEncrypted"`
	SecureDownload    bool               `json:"secureDownload"`
	JTAGDisabled      bool               `json:"jtagDisabled"`
	ChipKey           string             `json:"chipKey"`
	ChipKeyNote       string             `json:"chipKeyNote"`
	VaultStorageReady bool               `json:"vaultStorageReady"`
	Port              string             `json:"port"`
	Serial            string             `json:"serial"`
	PIN               espcrypt.PinStatus `json:"pin"`
	PINCached         bool               `json:"pinCached"`
	Agent             AgentStatus        `json:"agent"`

	Revision      uint32 `json:"revision"`
	ContainerHash string `json:"containerHash"`

	Passkey       bool             `json:"passkey"`
	SSH           bool             `json:"ssh"`
	RSAKeys       bool             `json:"rsaKeys"`
	Accounts      bool             `json:"accounts"`
	Slots         bool             `json:"slots"`
	RSAExport     bool             `json:"rsaExport"`
	KeyTypes      []string         `json:"keyTypes"`
	Certificates  bool             `json:"certificates"`
	DangerConfirm bool             `json:"dangerConfirm"`
	Usage         bool             `json:"usage"`
	PasskeyRename bool             `json:"passkeyRename"`
	BoardOptions  bool             `json:"boardOptions"`
	FactoryReset  bool             `json:"factoryReset"`
	Send          bool             `json:"send"`
	PSS           bool             `json:"pss"`
	NoPassphrase  bool             `json:"noPassphrase"`
	SkipConfirm   bool             `json:"skipConfirm"`
	SSHKeyTypes   []string         `json:"sshKeyTypes"`
	Storage       espcrypt.Storage `json:"storage"`

	FirmwareVersion string `json:"firmwareVersion"`
	FirmwareBuilt   string `json:"firmwareBuilt"`

	Transport string `json:"transport"`

	Trigger *espcrypt.TriggerStatus `json:"trigger,omitempty"`
}

type VaultDeviceInfo struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	Port     string `json:"port"`
	Chip     string `json:"chip"`
	Firmware string `json:"firmware"`
	Serial   string `json:"serial"`
	Active   bool   `json:"active"`

	Unlocked bool `json:"unlocked"`

	Key string `json:"key"`

	Transport string `json:"transport"`
	// MirrorRole: "main" or "backup" when this espvault is part of the mirror.
	MirrorRole string `json:"mirrorRole,omitempty"`
}

func (i VaultDeviceInfo) serialKey() string {
	if i.Serial == "" {
		return ""
	}
	return i.Chip + " " + i.Serial
}

type vaultDeviceConnection struct {
	Info   VaultDeviceInfo
	Device *espcrypt.Device

	checking atomic.Bool
	shown    atomic.Int32
}

type App struct {
	ctx context.Context

	mu             sync.Mutex
	deviceSwitchMu sync.Mutex
	vaultdevs      map[string]*vaultDeviceConnection
	activeVaultID  string

	sealedOnce sync.Once
	sealed     sealedFiles

	userDisconnected map[string]bool
	settings         Settings

	searchMu sync.Mutex
	search   WirelessSearch
	joins    map[string]*wifiJoin

	logMu sync.Mutex

	toldMu sync.Mutex
	told   map[string]time.Time // when the page last heard of a job
	logs   []LogEntry

	vm          *vault.Manager
	vmm         *vmachine.Manager
	serverOnce  sync.Once
	srv         *server.Manager
	remote      *vmachine.Remote
	drives      *server.Drives
	setup       *server.Setup
	recovered   map[string]bool
	pendingOpen string
	agent       *sshagent.Server
	sshSetup    context.CancelFunc

	notifyReady atomic.Bool
	romBusy     atomic.Int32
}

func NewApp() *App {
	a := &App{
		vaultdevs:        make(map[string]*vaultDeviceConnection),
		userDisconnected: make(map[string]bool),
		settings: Settings{ConfirmSign: false, AutoConnect: true, LockOnRemove: true, OpenAfterUnlock: true,
			NotifyOnConnect: true, RunInBackground: true}}
	a.vm = a.newVaultManager()
	return a
}

func configDir() string { return vault.ConfigDir() }

func (a *App) loadSettings() {
	paths := []string{
		filepath.Join(configDir(), "settings.json"),
		filepath.Join(filepath.Dir(configDir()), "PicoHSM"+" Manager", "settings.json"),
	}
	for _, path := range paths {
		if b, err := os.ReadFile(path); err == nil {
			_ = json.Unmarshal(b, &a.settings)
			return
		}
	}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	if len(a.settings.Vaults) > 0 {
		a.vm.Migrate(a.settings.Vaults)
		a.mu.Lock()
		a.settings.Vaults = nil
		a.mu.Unlock()
		_ = a.persistSettings()
	}
	a.logf("info", "espcrypt started")
	if !files.Web {
		a.applyStartAtLogin()
		a.applyFileMenu()
		a.startBridge()
		go a.updateLoop()
		go a.reportUpdateResult()
	}
	go func() {
		if n := veracrypt.CleanupStaleMounts(); n > 0 {
			a.logf("info", "[Vault] Cleaned up %d stale VeraCrypt helper mount(s)", n)
		}
		if n := veracrypt.CleanupLeftovers(a.ctxOrBg()); n > 0 {
			a.logf("info", "[Vault] Stopped %d leftover FUSE-T server(s) of closed vaults", n)
		}
	}()
	go func() {
		// Vaults that are open already need the same care.
		for _, v := range a.vm.List() {
			if v.Mounted {
				a.vm.AfterOpen(v.Vault)
			}
		}
	}()
	go a.sweepFiles()
	go a.initNotifications()
	go a.autoConnectLoop()
	go a.remoteLoop()
	go a.autoBackupLoop()
	a.machines()
	go a.machineNotesLoop()
	go a.linkLoop()
	go a.statusLoop()
	go a.awayLoop()
	go func() { _, _, _ = firmwareDir() }()
	if a.GetSettings().AgentAutostart {
		if err := a.StartAgent(); err != nil {
			a.logf("error", "SSH agent could not start: %v", err)
		}
	}
}

func (a *App) shutdown() {
	if !files.Web {
		a.stopBridge()
	}
	a.CloseServerSetup()
	// Vaults of a server first, by force if needed: their disk is espcrypt itself.
	a.closeServers("", false)
	if _, err := a.vm.LockAll(a.ctxOrBg()); err != nil {
		a.logf("error", "Could not lock open vaults during shutdown: %v", err)
	}
	a.StopAgent()
	a.mu.Lock()
	entries := make([]*vaultDeviceConnection, 0, len(a.vaultdevs))
	for _, entry := range a.vaultdevs {
		entries = append(entries, entry)
	}
	a.vaultdevs = make(map[string]*vaultDeviceConnection)
	a.activeVaultID = ""
	a.mu.Unlock()
	left := make(chan struct{})
	go func() {
		defer close(left)
		var each sync.WaitGroup
		for _, entry := range entries {
			each.Go(func() {
				_ = entry.Device.LeaveOrLock(a.pairedAs(entry.Info.Serial))
				entry.Device.Close()
			})
		}
		each.Wait()
	}()
	wait(left, 10*time.Second)
}

func (a *App) logf(level, format string, args ...any) {
	e := LogEntry{Time: time.Now().Format("15:04:05"), Level: level, Msg: fmt.Sprintf(format, args...)}
	a.logMu.Lock()
	a.logs = append(a.logs, e)
	if len(a.logs) > 1000 {
		a.logs = a.logs[len(a.logs)-1000:]
	}
	a.logMu.Unlock()
	if a.ctx != nil {
		front.Emit("log", e)
	}
}

// progress tells the page how far a job is, five times a second at most. A copy
// reports every block; the page cannot keep up with that, so it would show how
// far the copy was a while ago, and hold it up.
func (a *App) progress(task string, done, total int, text string) {
	if total > 0 {
		key := task + "|" + text
		a.toldMu.Lock()
		soon := done < total && time.Since(a.told[key]) < 200*time.Millisecond
		if done >= total {
			delete(a.told, key)
		} else if !soon {
			if a.told == nil {
				a.told = map[string]time.Time{}
			}
			a.told[key] = time.Now()
		}
		a.toldMu.Unlock()
		if soon {
			return
		}
	}
	front.Emit("progress", map[string]any{"task": task, "done": done, "total": total, "text": text})
}

func (a *App) GetLogs() []LogEntry {
	a.logMu.Lock()
	defer a.logMu.Unlock()
	return append([]LogEntry(nil), a.logs...)
}

func (a *App) ClearLogs() {
	a.logMu.Lock()
	a.logs = nil
	a.logMu.Unlock()
}

func (a *App) GetSettings() Settings {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.settings
}

func (a *App) SaveSettings(s Settings) error {
	// Only what the pages can change: the rest (pairings, backups, the known
	// boards) may have changed since the page read it.
	a.mu.Lock()
	t := &a.settings
	t.StayUnlocked, t.NoQuickUnlock, t.AutoConnect = s.StayUnlocked, s.NoQuickUnlock, s.AutoConnect
	t.NoBrowserExtension, t.ConfirmSign, t.AgentAutostart = s.NoBrowserExtension, s.ConfirmSign, s.AgentAutostart
	t.LockOnRemove, t.OpenAfterUnlock, t.NotifyOnConnect = s.LockOnRemove, s.OpenAfterUnlock, s.NotifyOnConnect
	t.RunInBackground, t.NoStartAtLogin, t.NoAutoUpdate = s.RunInBackground, s.NoStartAtLogin, s.NoAutoUpdate
	t.NoFileMenu, t.Language = s.NoFileMenu, s.Language
	t.LockOnScreenLock, t.LockOnSleep, t.LockAfterMinutes = s.LockOnScreenLock, s.LockOnSleep, max(0, s.LockAfterMinutes)
	a.mu.Unlock()
	a.useLanguage()
	if s.NoQuickUnlock {
		_ = quickunlock.ForgetAll()
	}
	if !files.Web {
		a.applyStartAtLogin()
		a.applyFileMenu()
	}
	return a.persistSettings()
}

func (a *App) useLanguage() {
	if !files.Web {
		i18n.Use(a.GetSettings().Language)
	}
}

// Language is the one the pages are in. In a browser "" is that of the browser,
// and there the page translates everything.
func (a *App) Language() string {
	if files.Web {
		return a.GetSettings().Language
	}
	return i18n.Language()
}

func (a *App) applyStartAtLogin() {
	s := a.GetSettings()
	if err := setStartAtLogin(s.RunInBackground && !s.NoStartAtLogin); err != nil {
		a.logf("warn", "Could not update starting espcrypt at sign-in: %v", err)
	}
}

var settingsFileMu sync.Mutex

func (a *App) persistSettings() error {
	settingsFileMu.Lock()
	defer settingsFileMu.Unlock()
	a.mu.Lock()
	b, _ := json.MarshalIndent(a.settings, "", "  ")
	a.mu.Unlock()
	_ = os.MkdirAll(configDir(), 0o700)
	// Through a second file, so a crash or a full disk never leaves half a file.
	path := filepath.Join(configDir(), "settings.json")
	if err := os.WriteFile(path+".new", b, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".new", path)
}

func (a *App) CopyText(s string) error {
	return front.SetClipboard(s)
}

func (a *App) keyStore() (vault.KeyStore, error) {
	a.mu.Lock()
	entry := a.vaultdevs[a.activeVaultID]
	a.mu.Unlock()
	if entry == nil {
		return nil, errors.New("select a connected espvault")
	}
	// A recent status is enough: asking afresh (3 s at most) often failed over
	// Wi-Fi while the board was busy, and the vault then said "connect
	// your espvault" although it was connected.
	status, err := entry.Device.CachedStatus(statusFreshness(entry, 5*time.Second))
	if err != nil {
		return nil, fmt.Errorf("%s does not answer: %w", entry.Info.Label, err)
	}
	if !status.StorageReady {
		return nil, errors.New("Vault storage is not initialized")
	}
	return entry.Device, nil
}

func (a *App) Disconnect() {
	a.mu.Lock()
	id := a.activeVaultID
	a.mu.Unlock()
	if id != "" {
		if err := a.DisconnectVaultDevice(id); err != nil {
			a.logf("error", "Could not disconnect espvault: %v", err)
		}
	}
}

func (a *App) anotherDevice() string {
	best := ""
	for id, entry := range a.vaultdevs {
		if best == "" || (isRemotePort(a.vaultdevs[best].Info.Port) && !isRemotePort(entry.Info.Port)) || id < best && isRemotePort(a.vaultdevs[best].Info.Port) == isRemotePort(entry.Info.Port) {
			best = id
		}
	}
	return best
}

func (a *App) GetStatus() Status {
	st := Status{Agent: a.AgentStatus()}
	a.mu.Lock()
	if a.vaultdevs[a.activeVaultID] == nil {
		a.activeVaultID = a.anotherDevice()
	}
	id := a.activeVaultID
	entry := a.vaultdevs[id]
	port := ""
	if entry != nil {
		port = entry.Info.Port
	}
	a.mu.Unlock()
	if entry != nil && a.romBusy.Load() != 0 {

		st.Connected, st.Port = true, port
		return st
	}
	if entry != nil {

		cs, err := entry.Device.CachedStatus(5 * time.Second)
		if err != nil {
			// One missed status (the board busy with a long command) is no
			// reason to show it as locked for a moment: keep what it last said.
			if last, ok := entry.Device.LastStatus(10 * time.Minute); ok {
				cs, err = last, nil
			}
		}
		if err != nil {
			st.Connected, st.Port, st.Transport = true, port, transportOf(port)
			st.PIN = espcrypt.PinStatusFrom(espcrypt.DeviceStatus{}, err)
			return st
		}
		st.Connected = true
		st.Firmware = cs.Firmware
		if st.Firmware == "vaultkey" || st.Firmware == "passkey" {
			st.Firmware = FirmwareVaultKey
		} else if st.Firmware == "vault" || st.Firmware == "" {
			st.Firmware = FirmwareVault
		} else if st.Firmware != FirmwareVaultKey && st.Firmware != FirmwareVault {
			if cs.Passkey {
				st.Firmware = FirmwareVaultKey
			} else {
				st.Firmware = FirmwareVault
			}
		}
		st.DeviceType = st.Firmware
		st.Port = port
		st.Transport = transportOf(port)
		serial := cs.DeviceID
		if serial == "" {
			serial = cs.Serial
		}
		st.Serial = cs.Chip
		if serial != "" {
			st.Serial += " " + serial
		}
		st.SecureBoot = cs.SecureBoot
		st.FlashEncrypted = cs.FlashEncrypted
		st.SecureDownload, st.JTAGDisabled = cs.SecureDownload, cs.JTAGDisabled
		if cs.ChipKey != nil {
			st.ChipKey, st.ChipKeyNote = cs.ChipKey.State, cs.ChipKey.Note
		}
		st.VaultStorageReady = cs.StorageReady
		st.Passkey = cs.Passkey
		st.SSH = cs.SSH || st.Firmware == FirmwareVaultKey
		st.RSAKeys = cs.RSAKeys
		st.Accounts, st.Slots = cs.PasswordStore, cs.TOTP
		st.RSAExport = cs.RSAExport
		st.KeyTypes, st.Certificates, st.DangerConfirm = cs.KeyTypes, cs.Certificates, cs.DangerConfirm
		st.Usage, st.PasskeyRename, st.SSHKeyTypes = cs.Usage, cs.PasskeyRename, cs.SSHKeyTypes
		st.BoardOptions, st.NoPassphrase, st.SkipConfirm = cs.BoardOptions, cs.NoPassphrase, cs.SkipConfirm
		st.FactoryReset = cs.FactoryReset
		st.Send, st.PSS = cs.Send, cs.PSS
		st.Storage = cs.Storage
		st.Revision, st.ContainerHash = cs.Rev, cs.ContainerHash
		st.FirmwareVersion, st.FirmwareBuilt = cs.Version, cs.Built
		st.Trigger = cs.Trigger
		st.PIN = espcrypt.PinStatusFrom(cs, nil)
		st.PINCached = false
		a.mu.Lock()
		if a.vaultdevs[id] == entry {
			entry.Info.Chip = cs.Chip
			entry.Info.Firmware = st.Firmware
			entry.Info.Serial = serial
			entry.Info.Label = cs.Chip + " · " + serial
		}
		a.mu.Unlock()
		return st
	}
	return st
}

// Login unlocks the chosen board. Only with keep is the passphrase saved on this
// computer, behind Touch ID or Windows Hello.
func (a *App) Login(pin string, keep bool) error {
	a.mu.Lock()
	entry := a.vaultdevs[a.activeVaultID]
	a.mu.Unlock()
	if entry != nil {
		// What the board last said is enough here; a fresh status would wait
		// behind a command that is still running.
		status, err := entry.Device.CachedStatus(10 * time.Second)
		if err != nil {
			return err
		}
		if !status.StorageReady {
			return errors.New("initialize Vault storage before setting or checking the passphrase")
		}
		if ps := espcrypt.PinStatusFrom(status, nil); ps.NotInitialized {
			return errors.New("set a passphrase for the espvault first")
		}
		if err := a.unlockDevice(entry, pin); err != nil {
			a.logf("error", "Custom Vault unlock failed: %v", err)
			return err
		}
		a.rememberPIN(entry.Info.Serial, pin)
		if keep {
			a.keepForQuickUnlock(entry, pin)
		}
		a.logf("info", "Custom Vault unlocked")
		front.Emit("devices:changed", nil)
		front.Emit("device:changed", true)
		return nil
	}
	return errors.New("connect an espvault first")
}

func (a *App) Logout() error {
	a.mu.Lock()
	entry := a.vaultdevs[a.activeVaultID]
	a.mu.Unlock()
	if entry != nil {

		if err := a.lockOwnVaults(entry); err != nil {
			return fmt.Errorf("close the open vaults first (files may be in use): %w", err)
		}
		holdLocked(entry.Info.Serial)
		forgetPasswords()
		revokeBridge()
		a.forgetPIN(entry.Info.Serial)
		if err := entry.Device.Lock(); err != nil {
			return err
		}
		a.logf("info", "Custom Vault locked")
		front.Emit("devices:changed", nil)
		front.Emit("device:changed", true)
		return nil
	}
	return errors.New("no espvault connected")
}

func (a *App) ChangePIN(oldPIN, newPIN string) error {
	a.mu.Lock()
	entry := a.vaultdevs[a.activeVaultID]
	a.mu.Unlock()
	if entry != nil {
		if len(newPIN) < 4 || len(newPIN) > 64 {
			return errors.New("Vault PIN or passphrase must be 4 to 64 bytes")
		}
		if err := entry.Device.ChangePIN(oldPIN, newPIN); err != nil {
			return err
		}
		a.forgetQuickUnlock(entry.Info.Serial)
		a.logf("info", "Custom Vault passphrase changed")
		return nil
	}
	return errors.New("no espvault connected")
}
