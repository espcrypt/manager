package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"espcrypt/internal/front"
	"espcrypt/internal/sealfile"
	"espcrypt/internal/server"
	"espcrypt/internal/vault"
)

// Loose files that are encrypted without a vault, see the package sealfile.

type sealedFiles struct {
	desk sealfile.Desk

	mu      sync.Mutex // the list on disk
	pending PendingFiles
	boards  map[string]string // which espvault a key was read from, this time
	left    int               // copies of last time with changes that are not saved
	stop    context.CancelFunc
}

// PendingFiles is what the file manager asked for and the page did not take yet.
type PendingFiles struct {
	Encrypt []string `json:"encrypt"`
	Decrypt []string `json:"decrypt"`
	Open    []string `json:"open"`
}

type sealedItem struct {
	Path   string `json:"path"`
	Name   string `json:"name"`
	Folder bool   `json:"folder,omitempty"`
	Size   int64  `json:"size"`
	Key    string `json:"key"`
	Added  int64  `json:"added"`
}

type sealedList struct {
	Files  []sealedItem      `json:"files"`
	Boards map[string]string `json:"boards"` // the espvault of a key
}

type SealedFile struct {
	sealedItem
	Missing bool             `json:"missing"`
	Board   string           `json:"board"`
	Open    *sealfile.Opened `json:"open"`
}

type FileToSeal struct {
	Path   string `json:"path"`
	Name   string `json:"name"`
	Folder bool   `json:"folder"`
	Size   int64  `json:"size"`
	Error  string `json:"error"`
}

type FileDone struct {
	Path  string `json:"path"`
	Out   string `json:"out"`
	Error string `json:"error"`
	// Kept is why the file that should go is still there.
	Kept string `json:"kept"`
}

type OpenedFile struct {
	// Received: somebody sent it, so nothing is opened yet.
	Received *Received `json:"received"`
	Folder bool            `json:"folder"`
	File   sealfile.Opened `json:"file"`
}

func sealedPath() string { return filepath.Join(configDir(), "files.json") }

func (a *App) desk() *sealfile.Desk {
	a.sealedOnce.Do(func() {
		a.sealed.desk = sealfile.Desk{Dir: filepath.Join(configDir(), "open-files"), Log: a.logf, OnChange: func(o sealfile.Opened) {
			if o.Message != "" && o.State != sealfile.InUse {
				a.notifyForce(o.Name, o.Message, "files")
			}
			if o.State == sealfile.Saved {
				a.changeSealed(func(l *sealedList) {
					for _, f := range l.Files {
						if samePath(f.Path, o.Path) {
							return
						}
					}
					l.Files = append(l.Files, sealedItem{Path: o.Path, Name: filepath.Base(o.Path), Key: o.Key, Added: time.Now().Unix()})
				})
			}
			a.emit("files:changed", nil)
		}}
	})
	return &a.sealed.desk
}

func (a *App) readSealed() sealedList {
	var l sealedList
	if data, err := os.ReadFile(sealedPath()); err == nil {
		_ = json.Unmarshal(data, &l)
	}
	if l.Boards == nil {
		l.Boards = map[string]string{}
	}
	return l
}

func (a *App) changeSealed(change func(*sealedList)) {
	a.sealed.mu.Lock()
	defer a.sealed.mu.Unlock()
	l := a.readSealed()
	before, _ := json.Marshal(l)
	change(&l)
	if len(l.Files) > 500 {
		l.Files = l.Files[len(l.Files)-500:]
	}
	data, err := json.Marshal(l)
	if err != nil || string(data) == string(before) {
		return
	}
	tmp := sealedPath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err == nil {
		err = os.Rename(tmp, sealedPath())
	}
	if err != nil {
		a.logf("warn", "[Files] The list of files could not be saved: %v", err)
	}
	a.emit("files:changed", nil)
}

func samePath(a, b string) bool { return strings.EqualFold(filepath.Clean(a), filepath.Clean(b)) }

func (l *sealedList) drop(path string) {
	kept := l.Files[:0]
	for _, f := range l.Files {
		if !samePath(f.Path, path) {
			kept = append(kept, f)
		}
	}
	l.Files = kept
}

func (a *App) rememberSealed(k sealfile.Key, path string) {
	about, err := k.Read(path)
	if err != nil {
		return
	}
	a.changeSealed(func(l *sealedList) {
		l.drop(path)
		l.Files = append(l.Files, sealedItem{Path: path, Name: filepath.Base(path), Folder: about.Folder, Size: about.Size, Key: k.ID, Added: time.Now().Unix()})
	})
}

// knowKeys notes which espvault has which keys, so that a file can tell later
// which one it needs.
func (a *App) knowKeys(keys []sealfile.Key, serial string) {
	a.sealed.mu.Lock()
	if a.sealed.boards == nil {
		a.sealed.boards = map[string]string{}
	}
	known := true
	for _, k := range keys {
		known = known && a.sealed.boards[k.ID] == serial
		a.sealed.boards[k.ID] = serial
	}
	a.sealed.mu.Unlock()
	if known {
		return
	}
	a.changeSealed(func(l *sealedList) {
		for _, k := range keys {
			l.Boards[k.ID] = serial
		}
	})
}

func (a *App) boardsByUse() []*vaultDeviceConnection {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]*vaultDeviceConnection, 0, len(a.vaultdevs))
	for _, e := range a.vaultdevs {
		out = append(out, e)
	}
	active := a.activeVaultID
	sort.Slice(out, func(i, j int) bool {
		if (out[i].Info.ID == active) != (out[j].Info.ID == active) {
			return out[i].Info.ID == active
		}
		return out[i].Info.ID < out[j].Info.ID
	})
	return out
}

func (a *App) needUnlocked(e *vaultDeviceConnection, why string) error {
	a.mu.Lock()
	active := a.activeVaultID == e.Info.ID
	a.mu.Unlock()
	if active {
		return fmt.Errorf("%s: %s", vault.ErrVaultLocked, why)
	}
	return fmt.Errorf("%s[%s]: unlock %s, %s", vault.ErrDeviceLocked, e.Info.serialKey(), vault.ChipLabel(e.Info.serialKey()), why)
}

// keyOfFile finds the key of an encrypted file on the espvaults that are here.
func (a *App) keyOfFile(path string) (sealfile.Key, error) {
	sent, err := sealfile.SentTo(path)
	if err != nil {
		return sealfile.Key{}, err
	}
	if sent != "" {
		return a.receivedKey(sent, func(r sealfile.Receiver) (sealfile.Key, error) { return sealfile.ReceivedKey(r, path) })
	}
	id, err := sealfile.KeyID(path)
	if err != nil {
		return sealfile.Key{}, err
	}
	a.sealed.mu.Lock()
	owner := a.readSealed().Boards[id]
	a.sealed.mu.Unlock()
	boards := a.boardsByUse()
	if len(boards) == 0 {
		return sealfile.Key{}, errors.New("connect your espvault first")
	}
	sort.SliceStable(boards, func(i, j int) bool {
		return owner != "" && boards[i].Info.serialKey() == owner && boards[j].Info.serialKey() != owner
	})
	var locked *vaultDeviceConnection
	var failed error
	for _, e := range boards {
		st, err := e.Device.CachedStatus(statusFreshness(e, 5*time.Second))
		if err != nil {
			failed = fmt.Errorf("%s does not answer: %w", e.Info.Label, err)
			continue
		}
		if !st.StorageReady {
			continue
		}
		if !st.Unlocked {
			if locked == nil || e.Info.serialKey() == owner {
				locked = e
			}
			continue
		}
		keys, err := sealfile.Keys(e.Device)
		if err != nil {
			failed = err
			continue
		}
		a.knowKeys(keys, e.Info.serialKey())
		for _, k := range keys {
			if k.ID == id {
				return k, nil
			}
		}
	}
	switch {
	case locked != nil && (owner == "" || locked.Info.serialKey() == owner):
		return sealfile.Key{}, a.needUnlocked(locked, "to open this file")
	case failed != nil:
		return sealfile.Key{}, failed
	case owner != "":
		return sealfile.Key{}, fmt.Errorf("this file was encrypted with %s; connect that espvault, or put its backup on this one", vault.ChipLabel(owner))
	}
	return sealfile.Key{}, sealfile.ErrOther
}

func (a *App) keyToEncrypt() (sealfile.Key, error) {
	e, err := a.activeVault()
	if err != nil {
		return sealfile.Key{}, errors.New("connect your espvault first")
	}
	store, err := a.keyStore()
	if err != nil {
		return sealfile.Key{}, err
	}
	if !store.PinVerified() {
		return sealfile.Key{}, a.needUnlocked(e, "to encrypt files")
	}
	k, err := sealfile.KeyToEncrypt(store)
	if err == nil {
		a.knowKeys([]sealfile.Key{k}, e.Info.serialKey())
	}
	return k, err
}

// ListSealedFiles has the encrypted files that were made or opened here.
func (a *App) ListSealedFiles() []SealedFile {
	a.sealed.mu.Lock()
	l := a.readSealed()
	a.sealed.mu.Unlock()
	open := a.desk().List()
	out := make([]SealedFile, 0, len(l.Files))
	for i := len(l.Files) - 1; i >= 0; i-- {
		f := SealedFile{sealedItem: l.Files[i]}
		_, err := os.Stat(f.Path)
		f.Missing = errors.Is(err, fs.ErrNotExist)
		if serial := l.Boards[f.Key]; serial != "" {
			f.Board = vault.ChipLabel(serial)
		}
		for j := range open {
			if samePath(open[j].Path, f.Path) {
				f.Open = &open[j]
				open = append(open[:j:j], open[j+1:]...)
				break
			}
		}
		out = append(out, f)
	}
	for i := range open { // saved somewhere else than it came from
		out = append([]SealedFile{{sealedItem: sealedItem{Path: open[i].Path, Name: filepath.Base(open[i].Path)}, Open: &open[i]}}, out...)
	}
	return out
}

// PickFilesToSeal lets the user choose files, or one folder.
func (a *App) PickFilesToSeal(folder bool) ([]string, error) {
	if folder {
		p, err := front.OpenFolder(front.Files{Title: "Encrypt a folder", InPlace: true})
		if err != nil || p == "" {
			return nil, orCancelled(err)
		}
		return []string{p}, nil
	}
	list, err := front.OpenFiles(front.Files{Title: "Encrypt files", InPlace: true})
	if err != nil || len(list) == 0 {
		return nil, orCancelled(err)
	}
	return list, nil
}

func (a *App) PickSealedFile() (string, error) {
	p, err := front.OpenFile(front.Files{Title: "Open an encrypted file", InPlace: true,
		Filters: []front.Filter{{Name: "Encrypted files (*" + sealfile.Ext + ")", Pattern: "*" + sealfile.Ext}}})
	if err != nil || p == "" {
		return "", orCancelled(err)
	}
	return p, nil
}

func orCancelled(err error) error {
	if err != nil {
		return fmt.Errorf("could not open the file dialog: %w", err)
	}
	return errors.New("cancelled")
}

// LookAtFiles tells what is about to be encrypted.
func (a *App) LookAtFiles(paths []string) []FileToSeal {
	out := make([]FileToSeal, 0, len(paths))
	for _, p := range paths {
		f := FileToSeal{Path: p, Name: filepath.Base(p)}
		info, size, err := sealfile.Look(p, 3*time.Second)
		if err != nil {
			f.Error = err.Error()
		} else {
			f.Folder, f.Size = info.IsDir(), size
		}
		out = append(out, f)
	}
	return out
}

func (a *App) filesContext() (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(a.ctxOrBg())
	a.sealed.mu.Lock()
	a.sealed.stop = cancel
	a.sealed.mu.Unlock()
	return ctx, cancel
}

// StopFiles stops encrypting or decrypting; what is not whole is removed.
func (a *App) StopFiles() {
	a.sealed.mu.Lock()
	stop := a.sealed.stop
	a.sealed.mu.Unlock()
	if stop != nil {
		stop()
	}
}

func (a *App) filesProgress(text string) sealfile.Progress {
	a.progress("files", 0, 0, text)
	return func(done, total int64) { a.progress("files", int(done>>10), int(total>>10), text) }
}

func many(text, name string, i, n int) string {
	if n > 1 {
		return fmt.Sprintf("%s %s (%d of %d)…", text, name, i+1, n)
	}
	return fmt.Sprintf("%s %s…", text, name)
}

// EncryptFiles makes an encrypted file next to every file or folder. With
// remove the original goes, after the encrypted one was read back.
func (a *App) EncryptFiles(paths []string, remove bool) ([]FileDone, error) {
	k, err := a.keyToEncrypt()
	if err != nil {
		return nil, err
	}
	ctx, cancel := a.filesContext()
	defer cancel()
	out := make([]FileDone, 0, len(paths))
	for i, p := range paths {
		d := FileDone{Path: p}
		done, err := sealfile.Encrypt(ctx, k, p, a.filesProgress(many("Encrypting", filepath.Base(p), i, len(paths))))
		switch {
		case ctx.Err() != nil:
			d.Error = "Stopped"
		case err != nil:
			d.Error = err.Error()
			a.logf("error", "[Files] Encrypting %s failed: %v", p, err)
		default:
			d.Out = done.Path
			a.rememberSealed(k, done.Path)
			a.logf("info", "[Files] Encrypted %s", p)
			if remove {
				if err := done.RemoveSource(); err != nil {
					d.Kept = err.Error()
					a.logf("warn", "[Files] The original of %s is still there: %v", p, err)
				}
			}
		}
		out = append(out, d)
	}
	return out, nil
}

// DecryptFiles puts what is in encrypted files next to them.
func (a *App) DecryptFiles(paths []string, remove bool) ([]FileDone, error) {
	out := make([]FileDone, 0, len(paths))
	keys := make([]sealfile.Key, len(paths))
	bad := make([]error, len(paths))
	for i, p := range paths {
		k, err := a.keyOfFile(p)
		if err != nil && (len(paths) == 1 || strings.HasPrefix(err.Error(), vault.ErrVaultLocked) || strings.HasPrefix(err.Error(), vault.ErrDeviceLocked)) {
			return nil, err
		}
		keys[i], bad[i] = k, err
	}
	ctx, cancel := a.filesContext()
	defer cancel()
	for i, p := range paths {
		d := FileDone{Path: p}
		err := bad[i]
		if err == nil {
			err = a.closeSealed(p)
		}
		if err == nil {
			d.Out, err = sealfile.Decrypt(ctx, keys[i], p, filepath.Dir(p), a.filesProgress(many("Decrypting", filepath.Base(p), i, len(paths))))
			if sent, _ := sealfile.SentTo(p); err == nil && sent != "" {
				fromElsewhere(d.Out)
			}
		}
		switch {
		case ctx.Err() != nil && err != nil:
			d.Error = "Stopped"
		case err != nil:
			d.Error = err.Error()
			a.logf("error", "[Files] Decrypting %s failed: %v", p, err)
		default:
			a.logf("info", "[Files] Decrypted %s", p)
			if remove {
				if err := os.Remove(p); err != nil {
					d.Kept = err.Error()
				} else {
					a.changeSealed(func(l *sealedList) { l.drop(p) })
				}
			}
		}
		out = append(out, d)
	}
	return out, nil
}

// OpenSealedFile opens an encrypted file in its own program. Changes are
// saved encrypted by themselves, until it is closed or the espvault locks.
func (a *App) OpenSealedFile(path string) (OpenedFile, error) {
	if sent, err := sealfile.SentTo(path); err != nil {
		return OpenedFile{}, err
	} else if sent != "" {
		r, err := a.LookAtReceived(path)
		return OpenedFile{Received: &r}, err
	}
	k, err := a.keyOfFile(path)
	if err != nil {
		return OpenedFile{}, err
	}
	about, err := k.Read(path)
	if err != nil {
		return OpenedFile{}, err
	}
	a.rememberSealed(k, path)
	if about.Folder || files.Web {
		return OpenedFile{Folder: true}, nil
	}
	ctx, cancel := a.filesContext()
	defer cancel()
	o, err := a.desk().Open(ctx, k, path, a.filesProgress("Opening "+about.Name+"…"))
	if err != nil {
		return OpenedFile{}, err
	}
	a.OpenPath(o.Local)
	return OpenedFile{File: o}, nil
}

func (a *App) closeSealed(path string) error {
	for _, o := range a.desk().List() {
		if samePath(o.Path, path) {
			return a.desk().Close(o.ID)
		}
	}
	return nil
}

// CloseSealedFile saves the last changes and removes the readable copy.
func (a *App) CloseSealedFile(id string) error { return a.desk().Close(id) }

func (a *App) CloseAllSealedFiles() error {
	if left, _ := a.desk().CloseKeys(); len(left) > 0 {
		return fmt.Errorf("%s is still open in a program; close it there first", strings.Join(left, ", "))
	}
	return nil
}

func (a *App) ForgetSealedFile(path string) {
	a.changeSealed(func(l *sealedList) { l.drop(path) })
}

func (a *App) DeleteSealedFile(path string) error {
	if _, err := sealfile.KeyID(path); err != nil {
		return err
	}
	if err := a.closeSealed(path); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	a.logf("info", "[Files] Deleted %s", path)
	a.ForgetSealedFile(path)
	return nil
}

// TakePendingFiles gives the page what the file manager asked for.
func (a *App) TakePendingFiles() PendingFiles {
	a.sealed.mu.Lock()
	defer a.sealed.mu.Unlock()
	p := a.sealed.pending
	a.sealed.pending = PendingFiles{}
	return p
}

func (a *App) askForFiles(p PendingFiles) {
	a.sealed.mu.Lock()
	now := &a.sealed.pending
	now.Encrypt, now.Decrypt, now.Open = append(now.Encrypt, p.Encrypt...), append(now.Decrypt, p.Decrypt...), append(now.Open, p.Open...)
	a.sealed.mu.Unlock()
	if a.ctx != nil {
		front.Show()
		front.Emit("files:pending", nil)
	}
}

// openSealedFromOS opens a file that was double-clicked. With the espvault
// unlocked only the file itself comes up, not the window of espcrypt.
func (a *App) openSealedFromOS(paths []string) {
	for i, p := range paths {
		if abs, err := filepath.Abs(p); err == nil {
			paths[i] = abs
		}
	}
	if a.ctx == nil || len(paths) != 1 {
		a.askForFiles(PendingFiles{Open: paths})
		return
	}
	go func() {
		info, err := os.Stat(paths[0])
		if err == nil && info.Size() < 64<<20 {
			if o, err := a.OpenSealedFile(paths[0]); err == nil && !o.Folder && o.Received == nil {
				return
			}
		}
		a.askForFiles(PendingFiles{Open: paths})
	}()
}

// closeFiles closes the open files of an espvault that locks, or all of them.
func (a *App) closeFiles(serial string, ending bool) {
	d := a.desk()
	if len(d.List()) == 0 {
		return
	}
	if ending {
		d.CloseAll()
		return
	}
	var ids []string
	if serial != "" {
		a.sealed.mu.Lock()
		for id, s := range a.sealed.boards {
			if s == serial {
				ids = append(ids, id)
			}
		}
		a.sealed.mu.Unlock()
		if len(ids) == 0 {
			return
		}
	}
	if left, fresh := d.CloseKeys(ids...); fresh {
		a.notifyForce(strings.Join(left, ", ")+" is still open", "Close it in its program. After that the readable copy goes away by itself.", "files")
	}
}

func (a *App) sweepFiles() {
	n := a.desk().Sweep(server.ProcessAlive)
	a.sealed.mu.Lock()
	a.sealed.left = n
	a.sealed.mu.Unlock()
	if n > 0 {
		a.logf("warn", "[Files] %d file(s) from last time have changes that are not saved yet; that happens when you unlock your espvault", n)
		for _, e := range a.boardsByUse() {
			a.recoverFiles(e)
		}
	}
}

// recoverFiles saves the changes that a crash left, now that a board is unlocked.
func (a *App) recoverFiles(e *vaultDeviceConnection) {
	a.sealed.mu.Lock()
	left := a.sealed.left
	a.sealed.mu.Unlock()
	if left == 0 || !e.Device.PinVerified() {
		return
	}
	keys, err := sealfile.Keys(e.Device)
	if err != nil || len(keys) == 0 {
		return
	}
	a.desk().Recover(keys, server.ProcessAlive)
	n := a.desk().Sweep(server.ProcessAlive)
	a.sealed.mu.Lock()
	a.sealed.left = n
	a.sealed.mu.Unlock()
}
