package sealfile

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// A program can only work with a readable file. So an encrypted file that is
// opened gets a readable copy in a folder of espcrypt. Every change goes back
// encrypted at once, and the copy is gone when the espvault locks.

const (
	Open   = "open"
	Saving = "saving"
	Saved  = "saved"
	InUse  = "inuse" // it should close, but a program still has it
	Failed = "failed"
	Closed = "closed"
)

const poll = time.Second

type Opened struct {
	ID      string `json:"id"`
	Path    string `json:"path"` // the encrypted file
	Name    string `json:"name"`
	Local   string `json:"local"`
	State   string `json:"state"`
	Message string `json:"message"`
	Saved   int64  `json:"saved"`
	Key     string `json:"-"`
}

type Desk struct {
	Dir      string
	OnChange func(Opened)
	Log      func(level, format string, args ...any)

	mu   sync.Mutex
	list map[string]*sheet
}

type sheet struct {
	desk   *Desk
	key    Key
	about  About
	dir    string
	cancel context.CancelFunc
	done   chan struct{}

	work  sync.Mutex // one save at a time
	mu    sync.Mutex
	state Opened
	note  note
	seen  map[string]stamp
	salt  string // of the encrypted file as it was last read or written
	later bool   // it closes as soon as a program lets go
}

// note is what is left of a copy after a crash.
type note struct {
	Path  string            `json:"path"`
	Name  string            `json:"name"`
	Key   string            `json:"key"`
	PID   int               `json:"pid"`
	Files map[string]string `json:"files"` // what is saved, by hash
}

func (d *Desk) logf(level, format string, args ...any) {
	if d.Log != nil {
		d.Log(level, format, args...)
	}
}

func (d *Desk) List() []Opened {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]Opened, 0, len(d.list))
	for _, s := range d.list {
		out = append(out, s.snapshot())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *sheet) snapshot() Opened {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state
}

func (s *sheet) tell(state, message string) {
	s.mu.Lock()
	changed := s.state.State != state || s.state.Message != message || state == Saved
	s.state.State, s.state.Message = state, message
	if state == Saved {
		s.state.Saved = time.Now().Unix()
	}
	s.mu.Unlock()
	if changed && s.desk.OnChange != nil {
		s.desk.OnChange(s.snapshot())
	}
}

func hashOf(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	_, err = io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), err
}

func saltOf(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h, err := readHeader(f)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(h.salt)
}

func (s *sheet) saveNote() error {
	data, err := json.Marshal(s.note)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(s.dir, "note.json"), data, 0o600)
}

func (s *sheet) files() string { return filepath.Join(s.dir, "files") }

// Open makes the readable copy of an encrypted file. A file that is open
// already is just given again.
func (d *Desk) Open(ctx context.Context, k Key, path string, progress Progress) (Opened, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return Opened{}, err
	}
	for _, o := range d.List() {
		if strings.EqualFold(o.Path, path) {
			return o, nil
		}
	}
	about, err := k.Read(path)
	if err != nil {
		return Opened{}, err
	}
	if about.Folder {
		return Opened{}, errors.New("this is a folder; decrypt it to use what is in it")
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return Opened{}, err
	}
	s := &sheet{desk: d, key: k, about: about, dir: filepath.Join(d.Dir, hex.EncodeToString(id)), seen: map[string]stamp{}, salt: saltOf(path)}
	if err := os.MkdirAll(s.files(), 0o700); err != nil {
		return Opened{}, err
	}
	// First, so that a crash in the middle is cleaned up too.
	s.note = note{Path: path, Key: k.ID, PID: os.Getpid(), Files: map[string]string{}}
	if err := s.saveNote(); err != nil {
		return Opened{}, err
	}
	local, err := Decrypt(ctx, k, path, s.files(), progress)
	if err != nil {
		_ = os.RemoveAll(s.dir)
		return Opened{}, err
	}
	name := filepath.Base(local)
	hash, err := hashOf(local)
	if err == nil {
		s.note.Name = name
		s.note.Files[name] = hash
		err = s.saveNote()
	}
	info, serr := os.Stat(local)
	if err == nil {
		err = serr
	}
	if err != nil {
		_ = os.RemoveAll(s.dir)
		return Opened{}, err
	}
	s.seen[name] = stamp{size: info.Size(), modified: info.ModTime()}
	s.state = Opened{ID: hex.EncodeToString(id), Path: path, Name: name, Local: local, State: Open, Key: k.ID}
	d.mu.Lock()
	if d.list == nil {
		d.list = map[string]*sheet{}
	}
	d.list[s.state.ID] = s
	d.mu.Unlock()
	s.watch()
	s.tell(Open, "")
	return s.snapshot(), nil
}

func (s *sheet) watch() {
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel, s.done = cancel, make(chan struct{})
	done := s.done
	go func() {
		defer close(done)
		wait := poll
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			wait = poll
			if err := s.save(ctx, false); err != nil && ctx.Err() == nil {
				wait = 5 * poll
			}
		}
	}()
}

// helper tells which files are only of the program that has the copy open.
func helper(name string) bool {
	l := strings.ToLower(name)
	return strings.HasPrefix(l, ".") || strings.HasPrefix(l, "~") || strings.HasSuffix(l, "~") ||
		strings.HasSuffix(l, ".tmp") || strings.HasSuffix(l, ".lock") || strings.HasSuffix(l, ".lck") || strings.HasSuffix(l, ".swp")
}

// save encrypts what changed. A file that a program saved next to the copy
// under another name becomes an encrypted file of its own.
func (s *sheet) save(ctx context.Context, final bool) error {
	s.work.Lock()
	defer s.work.Unlock()
	list, err := os.ReadDir(s.files())
	if err != nil {
		return err
	}
	var first error
	for _, e := range list {
		name := e.Name()
		info, err := os.Stat(filepath.Join(s.files(), name))
		if err != nil || !info.Mode().IsRegular() || name != s.note.Name && helper(name) {
			continue
		}
		was, known := s.seen[name]
		if known && was.size == info.Size() && was.modified.Equal(info.ModTime()) {
			continue
		}
		if !final && time.Since(info.ModTime()) < poll {
			continue // still being written
		}
		if err := s.saveOne(ctx, name, info.Size(), final); err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		s.seen[name] = stamp{size: info.Size(), modified: info.ModTime()}
	}
	return first
}

func (s *sheet) saveOne(ctx context.Context, name string, size int64, final bool) error {
	local := filepath.Join(s.files(), name)
	hash, err := hashOf(local)
	if err != nil {
		return err // a program has it to itself for a moment
	}
	if s.note.Files[name] == hash {
		return nil
	}
	if size == 0 && !final && s.note.Files[name] != "" {
		return errors.New("empty for now") // programs empty a file before they write it
	}
	s.tell(Saving, "")
	fail := func(err error) error {
		s.tell(Failed, "The last changes are not saved yet: "+err.Error())
		s.desk.logf("error", "[Files] Saving %s failed: %v", name, err)
		return err
	}
	main := name == s.note.Name
	about := About{Name: name, Modified: time.Now().Unix()}
	target := filepath.Join(filepath.Dir(s.note.Path), name+Ext)
	if main {
		about.Name, target = s.about.Name, s.note.Path
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return fail(err)
	}
	tmp, _, err := s.key.sealTo(ctx, local, filepath.Dir(target), about, nil)
	if err != nil {
		return fail(err)
	}
	other := main && saltOf(target) != s.salt && saltOf(target) != ""
	salt := saltOf(tmp)
	if main && !other {
		err = os.Rename(tmp, target)
	} else {
		if other {
			target = conflict(target)
		}
		target, err = place(tmp, target)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return fail(err)
	}
	s.note.Files[name] = hash
	if main {
		s.salt, s.note.Path = salt, target
		s.mu.Lock()
		s.state.Path = target
		s.mu.Unlock()
	}
	_ = s.saveNote()
	message := ""
	if other {
		message = "This file was changed somewhere else too. Your version is saved as " + filepath.Base(target)
		s.desk.logf("warn", "[Files] %s was changed somewhere else too; your version is %s", name, target)
	} else if !main {
		message = name + " is saved, encrypted, as " + filepath.Base(target)
	}
	s.tell(Saved, message)
	return nil
}

func conflict(path string) string {
	stem := strings.TrimSuffix(path, filepath.Ext(path))
	inner := filepath.Ext(stem)
	return strings.TrimSuffix(stem, inner) + time.Now().Format(" (2006-01-02 15.04)") + inner + Ext
}

// Close saves the last changes and removes the readable copy.
func (d *Desk) Close(id string) error {
	d.mu.Lock()
	s := d.list[id]
	d.mu.Unlock()
	if s == nil {
		return nil
	}
	s.cancel()
	<-s.done
	if err := s.finish(); err != nil {
		s.watch()
		return err
	}
	d.drop(s)
	return nil
}

func (d *Desk) drop(s *sheet) {
	d.mu.Lock()
	delete(d.list, s.state.ID)
	d.mu.Unlock()
	s.tell(Closed, "")
}

func (s *sheet) finish() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if err := s.save(ctx, true); err != nil {
		return fmt.Errorf("the last changes of %s could not be saved: %w", s.snapshot().Name, err)
	}
	if err := s.clean(); err != nil {
		s.tell(InUse, "A program still has it open. Close it there; then the readable copy goes away.")
		return fmt.Errorf("%s is still open in a program; close it there first", s.snapshot().Name)
	}
	return nil
}

// clean removes the copy. The note goes last, so that a copy that stays is
// found again.
func (s *sheet) clean() error {
	if err := os.RemoveAll(s.files()); err != nil {
		return err
	}
	return os.RemoveAll(s.dir)
}

// CloseKeys closes everything of these keys, or of all keys without any: the
// espvault locks. What a program still holds closes as soon as it lets go, and
// what cannot be saved in its place is kept encrypted here. It returns the
// names of what is still open, and whether that is new.
func (d *Desk) CloseKeys(ids ...string) (left []string, fresh bool) {
	d.mu.Lock()
	var list []*sheet
	for _, s := range d.list {
		if len(ids) == 0 || has(ids, s.key.ID) {
			list = append(list, s)
		}
	}
	d.mu.Unlock()
	for _, s := range list {
		if err := d.Close(s.snapshot().ID); err == nil {
			continue
		}
		if s.snapshot().State == Failed && s.shelve() == nil {
			_ = d.Close(s.snapshot().ID)
			continue
		}
		left = append(left, s.snapshot().Name)
		s.mu.Lock()
		waiting := s.later
		s.later = true
		s.mu.Unlock()
		if !waiting {
			fresh = true
			go d.closeLater(s)
		}
	}
	return left, fresh
}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func (d *Desk) closeLater(s *sheet) {
	id := s.snapshot().ID
	for {
		time.Sleep(2 * time.Second)
		d.mu.Lock()
		_, open := d.list[id]
		d.mu.Unlock()
		if !open || d.Close(id) == nil {
			return
		}
	}
}

// shelve keeps the changes when their own place is gone or full: encrypted, in
// the folder of espcrypt.
func (s *sheet) shelve() error {
	s.cancel()
	<-s.done
	defer s.watch()
	safe := filepath.Join(filepath.Dir(s.desk.Dir), "files-kept")
	if err := os.MkdirAll(safe, 0o700); err != nil {
		return err
	}
	s.work.Lock()
	s.note.Path = filepath.Join(safe, filepath.Base(s.note.Path))
	s.salt = ""
	s.work.Unlock()
	if err := s.save(context.Background(), true); err != nil {
		return err
	}
	s.tell(Saved, "Its own place cannot be written now, so your version is kept, encrypted, as "+s.snapshot().Path)
	s.desk.logf("warn", "[Files] The last changes of %s are kept, encrypted, in %s", s.note.Name, safe)
	return nil
}

// CloseAll is for the end of the program: it waits a little for programs that
// still have something open. The rest is removed at the next start.
func (d *Desk) CloseAll() {
	for range 3 {
		if left, _ := d.CloseKeys(); len(left) == 0 {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// Sweep removes the copies that a crash left. One with changes that were not
// saved stays for Recover; it returns how many of those there are.
func (d *Desk) Sweep(running func(pid int) bool) int {
	left := 0
	for _, s := range d.old(running) {
		if s.unsaved() {
			left++
			continue
		}
		if err := s.clean(); err != nil {
			d.logf("warn", "[Files] A readable copy in %s could not be removed yet: %v", s.dir, err)
		}
	}
	return left
}

// Recover saves what Sweep left, now that the espvault is unlocked.
func (d *Desk) Recover(keys []Key, running func(pid int) bool) {
	for _, s := range d.old(running) {
		for _, k := range keys {
			if k.ID != s.note.Key {
				continue
			}
			s.key = k
			s.about = About{Name: s.note.Name}
			if about, err := k.Read(s.note.Path); err == nil {
				s.about = about
			}
			s.salt = saltOf(s.note.Path)
			if err := s.save(context.Background(), true); err != nil {
				continue
			}
			d.logf("info", "[Files] The last changes of %s from last time are saved", s.note.Name)
			_ = s.clean()
		}
	}
}

func (d *Desk) old(running func(int) bool) []*sheet {
	dirs, _ := os.ReadDir(d.Dir)
	var out []*sheet
	for _, e := range dirs {
		s := &sheet{desk: &Desk{Dir: d.Dir, Log: d.Log}, dir: filepath.Join(d.Dir, e.Name()), seen: map[string]stamp{}}
		data, err := os.ReadFile(filepath.Join(s.dir, "note.json"))
		if err != nil || json.Unmarshal(data, &s.note) != nil {
			if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > time.Minute {
				_ = os.RemoveAll(s.dir)
			}
			continue
		}
		d.mu.Lock()
		_, mine := d.list[e.Name()]
		d.mu.Unlock()
		if mine || s.note.PID != os.Getpid() && running(s.note.PID) {
			continue
		}
		s.state = Opened{ID: e.Name(), Path: s.note.Path, Name: s.note.Name}
		out = append(out, s)
	}
	return out
}

func (s *sheet) unsaved() bool {
	if s.note.Name == "" {
		return false // it never opened
	}
	list, _ := os.ReadDir(s.files())
	for _, e := range list {
		if e.IsDir() || e.Name() != s.note.Name && helper(e.Name()) {
			continue
		}
		if hash, err := hashOf(filepath.Join(s.files(), e.Name())); err == nil && hash != s.note.Files[e.Name()] {
			return true
		}
	}
	return false
}
