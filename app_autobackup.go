package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"espcrypt/internal/backup"
)

const autoBackupEvery = 24 * time.Hour

var autoBackupMu sync.Mutex

type AutoBackupInfo struct {
	Enabled bool   `json:"enabled"`
	Folder  string `json:"folder"`
	Keep    int    `json:"keep"`
	Last    string `json:"last"`
	Next    string `json:"next"`
	Files   int    `json:"files"`
}

func defaultBackupFolder() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, "Documents", "espcrypt backups")
}

func (a *App) backupSettings() (bool, string, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	folder := a.settings.BackupFolder
	if folder == "" {
		folder = defaultBackupFolder()
	}
	keep := a.settings.BackupKeep
	if keep < 1 {
		keep = 14
	}
	return a.settings.AutoBackup, folder, keep
}

func (a *App) GetAutoBackup() AutoBackupInfo {
	enabled, folder, keep := a.backupSettings()
	info := AutoBackupInfo{Enabled: enabled, Folder: folder, Keep: keep}
	a.mu.Lock()
	var last time.Time
	for _, v := range a.settings.Backups {
		if t, err := time.Parse(time.RFC3339, v); err == nil && t.After(last) {
			last = t
		}
	}
	a.mu.Unlock()
	if !last.IsZero() {
		info.Last = last.Format("2006-01-02 15:04")
		if enabled {
			info.Next = last.Add(autoBackupEvery).Format("2006-01-02 15:04")
		}
	}
	if files, err := filepath.Glob(filepath.Join(folder, "*.espcrypt")); err == nil {
		info.Files = len(files)
	}
	return info
}

func (a *App) SetAutoBackup(enabled bool, folder string, keep int) error {
	folder = strings.TrimSpace(folder)
	if folder == "" {
		folder = defaultBackupFolder()
	}
	if enabled {
		if err := os.MkdirAll(folder, 0o700); err != nil {
			return fmt.Errorf("this folder cannot be used: %w", err)
		}
	}
	if keep < 1 || keep > 365 {
		keep = 14
	}
	a.mu.Lock()
	a.settings.AutoBackup, a.settings.BackupFolder, a.settings.BackupKeep = enabled, folder, keep
	a.mu.Unlock()
	if err := a.persistSettings(); err != nil {
		return err
	}
	if enabled {
		go a.runAutoBackup(false)
	}
	return nil
}

func (a *App) ChooseBackupFolder() (string, error) {
	_, current, _ := a.backupSettings()
	path, err := runtime.OpenDirectoryDialog(a.ctx, runtime.OpenDialogOptions{Title: "Choose where daily backups go", DefaultDirectory: current, CanCreateDirectories: true})
	if err != nil || path == "" {
		return "", errors.New("cancelled")
	}
	return path, nil
}

func (a *App) ShowBackupFolder() error {
	_, folder, _ := a.backupSettings()
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return err
	}
	a.OpenPath(folder)
	return nil
}

func (a *App) BackupNow() (string, error) {
	_, folder, _ := a.backupSettings()
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return "", err
	}
	made := a.runAutoBackup(true)
	if made == 0 {
		return "", errors.New("unlock an espvault first: a backup is only made while one is connected and unlocked")
	}
	return fmt.Sprintf("%d backup%s saved", made, map[bool]string{true: "", false: "s"}[made == 1]), nil
}

func (a *App) autoBackupLoop() {
	time.Sleep(20 * time.Second)
	for {
		if enabled, _, _ := a.backupSettings(); enabled {
			a.runAutoBackup(false)
		}
		time.Sleep(3 * time.Minute)
	}
}

func (a *App) runAutoBackup(force bool) int {
	autoBackupMu.Lock()
	defer autoBackupMu.Unlock()
	_, folder, keep := a.backupSettings()
	if err := os.MkdirAll(folder, 0o700); err != nil {
		a.logf("warn", "[Backup] The backup folder cannot be used: %v", err)
		return 0
	}
	a.mu.Lock()
	entries := make([]*vaultDeviceConnection, 0, len(a.vaultdevs))
	for _, e := range a.vaultdevs {
		entries = append(entries, e)
	}
	a.mu.Unlock()
	made := 0
	for _, e := range entries {
		serial := strings.ToUpper(e.Info.Serial)
		if serial == "" || !e.Device.PinVerified() {
			continue
		}
		a.mu.Lock()
		lastText := a.settings.Backups[serial]
		a.mu.Unlock()
		if last, err := time.Parse(time.RFC3339, lastText); err == nil && !force && time.Since(last) < autoBackupEvery {
			continue
		}
		data, name, note, err := backup.Make(e.Device)
		if err != nil {
			a.logf("warn", "[Backup] Daily backup of %s failed: %v", e.Info.Label, err)
			continue
		}
		suffix := "-" + strings.ToLower(serial[max(0, len(serial)-6):])
		name = strings.TrimSuffix(name, ".espcrypt") + suffix + ".espcrypt"
		path := filepath.Join(folder, name)
		tmp := path + ".part"
		if err := os.WriteFile(tmp, data, 0o600); err != nil {
			a.logf("warn", "[Backup] Daily backup of %s could not be saved: %v", e.Info.Label, err)
			continue
		}
		if err := os.Rename(tmp, path); err != nil {
			_ = os.Remove(tmp)
			a.logf("warn", "[Backup] Daily backup of %s could not be saved: %v", e.Info.Label, err)
			continue
		}
		pruneBackups(folder, suffix, keep)
		a.mu.Lock()
		if a.settings.Backups == nil {
			a.settings.Backups = map[string]string{}
		}
		a.settings.Backups[serial] = time.Now().Format(time.RFC3339)
		a.mu.Unlock()
		_ = a.persistSettings()
		a.logf("info", "[Backup] Daily backup of %s saved to %s%s", e.Info.Label, path, note)
		made++
	}
	if made > 0 {
		runtime.EventsEmit(a.ctx, "backup:done", made)
	}
	return made
}

func pruneBackups(folder, suffix string, keep int) {
	files, err := filepath.Glob(filepath.Join(folder, "espcrypt-backup-*"+suffix+".espcrypt"))
	if err != nil || len(files) <= keep {
		return
	}
	type item struct {
		path string
		at   time.Time
	}
	list := make([]item, 0, len(files))
	for _, f := range files {
		if info, err := os.Stat(f); err == nil {
			list = append(list, item{f, info.ModTime()})
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].at.After(list[j].at) })
	for _, old := range list[min(keep, len(list)):] {
		_ = os.Remove(old.path)
	}
}
