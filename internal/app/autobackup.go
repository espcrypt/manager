package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"espcrypt/internal/backup"
	"espcrypt/internal/front"
)

var autoBackupMu sync.Mutex

type AutoBackupInfo struct {
	Enabled bool   `json:"enabled"`
	Folder  string `json:"folder"`
	Keep    int    `json:"keep"`
	Last    string `json:"last"`
	Next    string `json:"next"`
	Files   int    `json:"files"`
	// The server that gets them too, when it last did, and what went wrong since.
	Server      string `json:"server"`
	ServerName  string `json:"serverName"`
	ServerLast  string `json:"serverLast"`
	ServerError string `json:"serverError"`
}

func (a *App) backupSettings() (bool, string, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	folder := a.settings.BackupFolder
	if folder == "" {
		folder = backup.DailyFolder()
	}
	keep := a.settings.BackupKeep
	if keep < 1 {
		keep = backup.DailyKeep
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
	info.Server, info.ServerName = a.settings.BackupServer, a.settings.BackupServerName
	if info.Server != "" {
		var there time.Time
		for _, b := range a.settings.ServerBackups {
			if t, err := time.Parse(time.RFC3339, b.At); err == nil && b.Server == info.Server && t.After(there) {
				there = t
			}
		}
		if !there.IsZero() {
			info.ServerLast = there.Format("2006-01-02 15:04")
		}
	}
	a.mu.Unlock()
	info.ServerError = serverBackup.problem()
	if !last.IsZero() {
		info.Last = last.Format("2006-01-02 15:04")
		if enabled {
			info.Next = last.Add(backup.DailyEvery).Format("2006-01-02 15:04")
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
		folder = backup.DailyFolder()
	}
	if enabled {
		if err := os.MkdirAll(folder, 0o700); err != nil {
			return fmt.Errorf("this folder cannot be used: %w", err)
		}
	}
	if keep < 1 || keep > 365 {
		keep = backup.DailyKeep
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
	path, err := front.OpenFolder(front.Files{Title: "Choose where daily backups go", Folder: current})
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
	if problem := serverBackup.problem(); problem != "" {
		return "", fmt.Errorf("the backup is saved on this computer, but not on your server: %s", problem)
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
		if last, err := time.Parse(time.RFC3339, lastText); err == nil && !force && time.Since(last) < backup.DailyEvery {
			continue
		}
		path, note, err := backup.Daily(e.Device, serial, folder, keep)
		if err != nil {
			a.logf("warn", "[Backup] Daily backup of %s failed: %v", e.Info.Label, err)
			continue
		}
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
	if a.sendBackups(entries, folder, keep, force) {
		made = max(made, 1)
	}
	if made > 0 {
		front.Emit("backup:done", made)
	}
	return made
}
