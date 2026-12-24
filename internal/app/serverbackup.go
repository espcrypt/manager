package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"espcrypt/internal/backup"
	"espcrypt/internal/front"
	"espcrypt/internal/server"
)

// ServerBackup is the last backup of an espvault that a server got.
type ServerBackup struct {
	Server string `json:"server"`
	File   string `json:"file"`
	Made   int64  `json:"made"`
	At     string `json:"at"`
}

const (
	// After a failure the server is left alone for a while.
	serverBackupAgain = 15 * time.Minute
	// Without a new backup on the server for this long, the user hears of it.
	serverBackupLate = 3 * 24 * time.Hour
)

type serverBackupState struct {
	sync.Mutex
	text  string
	tried time.Time
	told  time.Time
}

var serverBackup serverBackupState

func (s *serverBackupState) problem() string {
	s.Lock()
	defer s.Unlock()
	return s.text
}

func (s *serverBackupState) set(text string) {
	s.Lock()
	defer s.Unlock()
	s.text, s.tried = text, time.Now()
}

func (s *serverBackupState) waits() bool {
	s.Lock()
	defer s.Unlock()
	return s.text != "" && time.Since(s.tried) < serverBackupAgain
}

// SetBackupServer chooses the server that gets the daily backups too; "" is none.
func (a *App) SetBackupServer(id string) error {
	name := ""
	if id != "" {
		list, err := a.servers().List()
		if err != nil {
			return err
		}
		for _, s := range list {
			if s.ID == id {
				name = s.Name
			}
		}
		if name == "" {
			return errors.New("this server is not on your espvault")
		}
	}
	a.mu.Lock()
	a.settings.BackupServer, a.settings.BackupServerName = id, name
	a.mu.Unlock()
	serverBackup.set("")
	if err := a.persistSettings(); err != nil {
		return err
	}
	if id != "" {
		go a.runAutoBackup(false)
	}
	return nil
}

// sendBackups puts the last daily backup of every unlocked espvault on the
// server, when it does not have that one yet.
func (a *App) sendBackups(entries []*vaultDeviceConnection, folder string, keep int, force bool) bool {
	a.mu.Lock()
	id, name := a.settings.BackupServer, a.settings.BackupServerName
	a.mu.Unlock()
	if id == "" || !force && serverBackup.waits() {
		return false
	}
	sent := false
	var problem error
	for _, e := range entries {
		serial := strings.ToUpper(e.Info.Serial)
		if serial == "" || !e.Device.PinVerified() {
			continue
		}
		path, made := backup.Newest(folder, serial)
		if path == "" {
			continue
		}
		a.mu.Lock()
		last := a.settings.ServerBackups[serial]
		a.mu.Unlock()
		if last.Server == id && last.File == filepath.Base(path) && last.Made == made.Unix() {
			continue
		}
		err := a.sendBackup(id, e, path, made, keep)
		if errors.Is(err, server.ErrNoServer) {
			// The server is on another espvault than the ones here now.
			continue
		}
		if err != nil {
			problem = err
			a.logf("warn", "[Backup] The backup of %s is not on %s: %v", e.Info.Label, name, err)
			a.lateServerBackup(name, last)
			continue
		}
		if r, err := a.servers().Records.Get(id); err == nil {
			name = r.Name
		}
		a.mu.Lock()
		a.settings.BackupServerName = name
		if a.settings.ServerBackups == nil {
			a.settings.ServerBackups = map[string]ServerBackup{}
		}
		a.settings.ServerBackups[serial] = ServerBackup{Server: id, File: filepath.Base(path), Made: made.Unix(), At: time.Now().Format(time.RFC3339)}
		a.mu.Unlock()
		_ = a.persistSettings()
		a.logf("info", "[Backup] The backup of %s is on %s too", e.Info.Label, name)
		sent = true
	}
	switch {
	case problem != nil:
		serverBackup.set(plain(problem))
		front.Emit("backup:done", 0)
	default:
		serverBackup.set("")
	}
	return sent
}

// plain is an error without the code in front that the pages look at.
func plain(err error) string {
	text := err.Error()
	if code, rest, ok := strings.Cut(text, ": "); ok && code == strings.ToUpper(code) && strings.Contains(code, "_") {
		return rest
	}
	return text
}

func (a *App) sendBackup(id string, e *vaultDeviceConnection, path string, made time.Time, keep int) error {
	st, err := e.Device.Status()
	if err != nil {
		return err
	}
	if st.NoPassphrase {
		return errors.New("this espvault has no passphrase, so anybody on the server could open its backup; set a passphrase first")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := a.servers().Meet(id); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(a.ctxOrBg(), 2*time.Minute)
	defer cancel()
	return a.servers().SaveBackup(ctx, id, filepath.Base(path), data, made, keep)
}

// lateServerBackup tells about a server that got no backup for days, once a day.
func (a *App) lateServerBackup(name string, last ServerBackup) {
	at, err := time.Parse(time.RFC3339, last.At)
	if err != nil || time.Since(at) < serverBackupLate {
		return
	}
	serverBackup.Lock()
	quiet := time.Since(serverBackup.told) < 24*time.Hour
	if !quiet {
		serverBackup.told = time.Now()
	}
	serverBackup.Unlock()
	if !quiet {
		a.notifyForce("Backup", fmt.Sprintf("%s got no backup of your espvault since %s", name, at.Format("2006-01-02")), "mirror")
	}
}

// ServerBackups lists the backups on a server, the newest first.
func (a *App) ServerBackups(id string) ([]server.BackupFile, error) {
	if err := a.ownServer(id); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(a.ctxOrBg(), 40*time.Second)
	defer cancel()
	return a.servers().Backups(ctx, id)
}

// OpenServerBackup is OpenBackup for a backup on a server.
func (a *App) OpenServerBackup(id, path string) (BackupOutline, error) {
	if err := a.ownServer(id); err != nil {
		return BackupOutline{}, err
	}
	ctx, cancel := context.WithTimeout(a.ctxOrBg(), time.Minute)
	defer cancel()
	raw, err := a.servers().ReadBackup(ctx, id, path)
	if err != nil {
		return BackupOutline{}, err
	}
	return holdBackup(path, raw)
}
