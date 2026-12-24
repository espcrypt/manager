package backup

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"espcrypt/internal/espcrypt"
)

const (
	// DailyEvery is how old the last backup gets before the next one.
	DailyEvery = 24 * time.Hour
	// DailyKeep is how many backups of a board stay, unless the user says so.
	DailyKeep = 14
)

// DailyFolder is where daily backups go, unless the user says so.
func DailyFolder() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, "Documents", "espcrypt backups")
}

// Daily saves a board (serial is its chip and ID) into folder and removes the
// oldest ones of that board, down to keep.
func Daily(d *espcrypt.Device, serial, folder string, keep int) (path, note string, err error) {
	if err := os.MkdirAll(folder, 0o700); err != nil {
		return "", "", err
	}
	data, name, note, err := Make(d)
	if err != nil {
		return "", "", err
	}
	suffix := "-" + strings.ToLower(serial[max(0, len(serial)-6):])
	path = filepath.Join(folder, strings.TrimSuffix(name, ".espcrypt")+suffix+".espcrypt")
	tmp := path + ".part"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return "", "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return "", "", err
	}
	prune(folder, suffix, keep)
	return path, note, nil
}

// Newest is the last backup of a board in folder.
func Newest(folder, serial string) (path string, at time.Time) {
	files, _ := filepath.Glob(filepath.Join(folder, "espcrypt-backup-*-"+strings.ToLower(serial[max(0, len(serial)-6):])+".espcrypt"))
	for _, f := range files {
		if info, err := os.Stat(f); err == nil && info.ModTime().After(at) {
			path, at = f, info.ModTime()
		}
	}
	return path, at
}

func prune(folder, suffix string, keep int) {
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
