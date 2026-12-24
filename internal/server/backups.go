package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Backups of espvaults, in a folder next to the vaults. The espvault sealed
// such a file with its passphrase, so the server cannot open it. They stay
// when everything else of a server is deleted.
const backupDir = "backups"

const maxBackup = 16 << 20

var backupName = regexp.MustCompile(`^espcrypt-backup-[a-z0-9]+-(\d{4}-\d{2}-\d{2})(-[0-9a-z]{1,12})?\.espcrypt$`)

type BackupFile struct {
	Path     string `json:"path"`
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	Modified int64  `json:"modified"`
}

// SaveBackup puts a backup file on a server, reads it back, and removes the
// oldest ones of the same espvault down to keep.
func (m *Manager) SaveBackup(ctx context.Context, id, name string, data []byte, modified time.Time, keep int) error {
	own := backupName.FindStringSubmatch(name)
	if own == nil || own[2] == "" {
		return errors.New("this is not the name of a daily backup")
	}
	r, conn, err := m.Open(id)
	if err != nil {
		return err
	}
	files, err := conn.SFTP(ctx)
	if err != nil {
		return err
	}
	dir := r.Path(backupDir)
	if _, err := files.Stat(dir); err != nil {
		if err := files.MkdirAll(dir); err != nil {
			return fmt.Errorf("the folder %s could not be made: %w", dir, err)
		}
		_ = files.Chmod(dir, 0o700)
	}
	place := remote{conn: conn, folder: r.Folder}
	target := path.Join(dir, name)
	if err := place.put(ctx, target+".part", target, bytes.NewReader(data), modified, 0o600, ExpectAny); err != nil {
		return err
	}
	back, err := readFile(files, target, maxBackup)
	if err != nil {
		return err
	}
	if !bytes.Equal(back, data) {
		return errors.New("the server did not store the backup correctly")
	}
	list, err := files.ReadDir(dir)
	if err != nil {
		return nil
	}
	var same []string
	for _, f := range list {
		if n := backupName.FindStringSubmatch(f.Name()); f.Mode().IsRegular() && n != nil && n[2] == own[2] {
			same = append(same, f.Name())
		}
	}
	// The date is in the name, so the clock of the server does not matter.
	slices.SortFunc(same, func(a, b string) int { return strings.Compare(dateIn(b), dateIn(a)) })
	for _, old := range same[min(max(keep, 1), len(same)):] {
		_ = files.Remove(path.Join(dir, old))
	}
	return nil
}

func dateIn(name string) string {
	if n := backupName.FindStringSubmatch(name); n != nil {
		return n[1]
	}
	return ""
}

// Backups lists the backups on a server, the newest first: the ones in its own
// folder, and those of another espvault in a folder beside it, for when that
// espvault is gone.
func (m *Manager) Backups(ctx context.Context, id string) ([]BackupFile, error) {
	r, conn, err := m.Open(id)
	if err != nil {
		return nil, err
	}
	files, err := conn.SFTP(ctx)
	if err != nil {
		return nil, err
	}
	dirs := []string{r.Path(backupDir)}
	if beside, err := files.Glob(path.Join(path.Dir(r.Folder), DefaultFolder+"*", backupDir)); err == nil {
		for _, d := range beside {
			if !slices.Contains(dirs, d) {
				dirs = append(dirs, d)
			}
		}
	}
	out := []BackupFile{}
	for _, dir := range dirs {
		list, err := files.ReadDir(dir)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, f := range list {
			if f.Mode().IsRegular() && backupName.MatchString(f.Name()) {
				out = append(out, BackupFile{Path: path.Join(dir, f.Name()), Name: f.Name(), Size: f.Size(), Modified: f.ModTime().Unix()})
			}
		}
	}
	slices.SortStableFunc(out, func(a, b BackupFile) int {
		return strings.Compare(dateIn(b.Name)+b.Name, dateIn(a.Name)+a.Name)
	})
	return out, nil
}

// ReadBackup gets one of Backups.
func (m *Manager) ReadBackup(ctx context.Context, id, name string) ([]byte, error) {
	name = cleanRemote(name)
	if !backupName.MatchString(path.Base(name)) || path.Base(path.Dir(name)) != backupDir {
		return nil, errors.New("this is not a backup")
	}
	_, conn, err := m.Open(id)
	if err != nil {
		return nil, err
	}
	files, err := conn.SFTP(ctx)
	if err != nil {
		return nil, err
	}
	data, err := readFile(files, name, maxBackup+1)
	if err == nil && len(data) > maxBackup {
		err = errors.New("this file is too large for a backup")
	}
	return data, err
}
