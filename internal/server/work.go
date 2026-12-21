package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"espcrypt/internal/gocrypt"
)

const (
	WorkOpen     = "open"
	WorkSaving   = "saving"
	WorkSaved    = "saved"
	WorkConflict = "conflict"
	WorkWaiting  = "waiting"
	WorkFailed   = "failed"
)

var workPoll = time.Second

const goos = runtime.GOOS

type OpenFile struct {
	ID      string `json:"id"`
	Place   string `json:"place"`
	Path    string `json:"path"`
	Name    string `json:"name"`
	Local   string `json:"local"`
	State   string `json:"state"`
	Message string `json:"message"`
	Saved   int64  `json:"saved"`
}

type tracked struct {
	Path    string `json:"path"`
	Version string `json:"version"`
	Hash    string `json:"hash"`
	size    int64
	changed time.Time
}

type manifest struct {
	Place string              `json:"place"`
	Path  string              `json:"path"`
	Name  string              `json:"name"`
	Files map[string]*tracked `json:"files"`
}

type work struct {
	m      *Manager
	id     string
	dir    string
	key    []byte
	cancel context.CancelFunc
	done   chan struct{}

	sync  sync.Mutex
	mu    sync.Mutex
	state OpenFile
	man   manifest
}

func hashFile(name string) (string, int64, error) {
	f, err := os.Open(name)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

func (w *work) snapshot() OpenFile {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.state
}

func (w *work) tell(state, message string) {
	w.mu.Lock()
	changed := w.state.State != state || w.state.Message != message
	w.state.State, w.state.Message = state, message
	if state == WorkSaved || state == WorkConflict {
		w.state.Saved = time.Now().Unix()
		changed = true
	}
	w.mu.Unlock()
	if changed && w.m.OnWork != nil {
		w.m.OnWork(w.snapshot())
	}
}

func workLabel(id string) string { return "work|" + id }

func (w *work) saveManifest() error {
	w.mu.Lock()
	data, err := json.Marshal(w.man)
	w.mu.Unlock()
	if err != nil {
		return err
	}
	sealed, err := Seal(w.key, workLabel(w.id), data)
	if err != nil {
		return err
	}
	tmp := filepath.Join(w.dir, "manifest.new")
	if err := os.WriteFile(tmp, sealed, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(w.dir, "manifest"))
}

var runToken = []byte(newID())

func (w *work) mark() {
	_ = os.WriteFile(filepath.Join(w.dir, "busy"), runToken, 0o600)
}

func (w *work) used() bool {
	name := filepath.Join(w.dir, "busy")
	data, err := os.ReadFile(name)
	if err != nil || bytes.Equal(data, runToken) {
		return false
	}
	info, err := os.Stat(name)
	return err == nil && time.Since(info.ModTime()) < 30*time.Second
}

func (w *work) files() string { return filepath.Join(w.dir, "files") }

func (m *Manager) OpenFiles() []OpenFile {
	m.mu.Lock()
	list := make([]*work, 0, len(m.work))
	for _, w := range m.work {
		list = append(list, w)
	}
	m.mu.Unlock()
	out := make([]OpenFile, 0, len(list))
	for _, w := range list {
		out = append(out, w.snapshot())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (m *Manager) OpenForEdit(ctx context.Context, place, name string, progress func(done, total int64)) (OpenFile, error) {
	name = cleanRemote(name)
	for _, f := range m.OpenFiles() {
		if f.Place == place && f.Path == name {
			return f, nil
		}
	}
	if m.WorkDir == "" {
		return OpenFile{}, errors.New("no folder for working copies")
	}
	fs, err := m.Place(place)
	if err != nil {
		return OpenFile{}, err
	}
	r, err := m.record(placeServer(place))
	if err != nil {
		return OpenFile{}, err
	}
	id := r.ID + "-" + newID()
	w := &work{m: m, id: id, dir: filepath.Join(m.WorkDir, id), key: r.Derive("work", id), done: make(chan struct{})}
	if err := os.MkdirAll(w.files(), 0o700); err != nil {
		return OpenFile{}, err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(w.dir)
		}
	}()
	version, err := fs.Version(ctx, name)
	if err != nil {
		return OpenFile{}, err
	}
	body, e, err := fs.Open(ctx, name)
	if err != nil {
		return OpenFile{}, err
	}
	defer body.Close()
	local := SafeLocalName(e.Name, goos)
	target := filepath.Join(w.files(), local)
	f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return OpenFile{}, err
	}
	var got int64
	count := &counter{r: body, add: func(n int64) {
		got += n
		if progress != nil {
			progress(got, e.Size)
		}
	}}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), stopReader{ctx, count})
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return OpenFile{}, err
	}
	_ = os.Chtimes(target, time.Now(), time.Unix(e.Modified, 0))
	info, err := os.Stat(target)
	if err != nil {
		return OpenFile{}, err
	}
	w.man = manifest{Place: place, Path: name, Name: local, Files: map[string]*tracked{
		local: {Path: name, Version: version, Hash: hex.EncodeToString(h.Sum(nil)), size: n, changed: info.ModTime()}}}
	w.state = OpenFile{ID: id, Place: place, Path: name, Name: e.Name, Local: target, State: WorkOpen}
	if err := w.saveManifest(); err != nil {
		return OpenFile{}, err
	}
	ok = true
	m.watchWork(w)
	return w.snapshot(), nil
}

func (m *Manager) watchWork(w *work) {
	ctx, cancel := context.WithCancel(context.Background())
	w.cancel = cancel
	m.mu.Lock()
	m.work[w.id] = w
	m.mu.Unlock()
	w.mark()
	go func() {
		defer close(w.done)
		wait := workPoll
		marked := time.Now()
		for {
			if time.Since(marked) > 10*time.Second {
				w.mark()
				marked = time.Now()
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
			wait = workPoll
			if err := w.save(ctx, false); err != nil && ctx.Err() == nil {
				wait = 5 * workPoll
			}
		}
	}()
}

func ignored(name string) bool {
	l := strings.ToLower(name)
	return strings.HasPrefix(l, ".") || strings.HasPrefix(l, "~") || strings.HasSuffix(l, "~") || strings.HasSuffix(l, ".tmp") || strings.HasSuffix(l, ".lock") || strings.HasSuffix(l, ".lck") || strings.HasSuffix(l, ".swp") || strings.HasPrefix(l, "lu") && strings.HasSuffix(l, ".tmp")
}

func (w *work) save(ctx context.Context, final bool) error {
	w.sync.Lock()
	defer w.sync.Unlock()
	list, err := os.ReadDir(w.files())
	if err != nil {
		return err
	}
	var first error
	for _, d := range list {
		name := d.Name()
		info, err := os.Stat(filepath.Join(w.files(), name))
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		w.mu.Lock()
		t := w.man.Files[name]
		w.mu.Unlock()
		if t == nil && ignored(name) {
			continue
		}
		if t != nil && info.Size() == t.size && info.ModTime().Equal(t.changed) {
			continue
		}
		if !final && time.Since(info.ModTime()) < workPoll {
			continue
		}
		if err := w.saveOne(ctx, name, t, info); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (w *work) saveOne(ctx context.Context, name string, t *tracked, info os.FileInfo) error {
	local := filepath.Join(w.files(), name)
	hash, size, err := hashFile(local)
	if err != nil {
		return nil
	}
	if t != nil && hash == t.Hash {
		t.size, t.changed = info.Size(), info.ModTime()
		return nil
	}
	if size == 0 && t != nil && t.size > 0 && time.Since(info.ModTime()) < 5*time.Second {
		return nil
	}
	w.tell(WorkSaving, "")
	fs, err := w.m.Place(w.man.Place)
	if err != nil {
		w.tell(WorkFailed, plainError(err))
		return err
	}
	dir, base := fs.Split(w.man.Path)
	expect := ExpectNone
	target := fs.Join(dir, name)
	if t != nil {
		_, base = fs.Split(t.Path)
		expect, target = t.Version, t.Path
	}
	put := func(to, expect string) error {
		f, err := os.Open(local)
		if err != nil {
			return err
		}
		defer f.Close()
		return fs.Write(ctx, to, f, info.ModTime(), expect)
	}
	conflict := ""
	err = put(target, expect)
	if errors.Is(err, ErrChanged) && w.sameThere(ctx, fs, target, hash) {
		err = nil
	}
	for n := 0; (errors.Is(err, ErrChanged) || errors.Is(err, ErrExists)) && n < 20; n++ {
		conflict = conflictName(base, w.m.pc(), time.Now(), n)
		if t == nil {
			if conflict, err = unique(ctx, fs, dir, name); err != nil {
				break
			}
		}
		target = fs.Join(dir, conflict)
		err = put(target, ExpectNone)
	}
	if err != nil {
		if offline(err) {
			w.tell(WorkWaiting, "The server does not answer. Your changes are kept here and saved as soon as it does.")
		} else {
			w.tell(WorkFailed, plainError(err))
			w.m.logf("error", "[Server] Saving %s failed: %v", name, err)
		}
		return err
	}
	version, err := fs.Version(ctx, target)
	if err != nil {
		w.tell(WorkWaiting, plainError(err))
		return err
	}
	w.mu.Lock()
	w.man.Files[name] = &tracked{Path: target, Version: version, Hash: hash, size: info.Size(), changed: info.ModTime()}
	if name == w.man.Name {
		w.state.Path = target
	}
	w.mu.Unlock()
	_ = w.saveManifest()
	if conflict != "" && t != nil {
		w.m.logf("warn", "[Server] %s was changed on another computer too; your version is saved as %s", base, conflict)
		w.tell(WorkConflict, "This file was changed on another computer too. Your version is saved as "+conflict)
	} else {
		w.tell(WorkSaved, "")
	}
	return nil
}

func (w *work) sameThere(ctx context.Context, fs FS, target, hash string) bool {
	r, _, err := fs.Open(ctx, target)
	if err != nil {
		return false
	}
	defer r.Close()
	h := sha256.New()
	_, err = io.Copy(h, r)
	return err == nil && hex.EncodeToString(h.Sum(nil)) == hash
}

func conflictName(base, pc string, at time.Time, n int) string {
	ext := extension(base)
	tail := fmt.Sprintf(" (conflict from %s %s)", SafeLocalName(pc, "windows"), at.Format("2006-01-02 15.04.05"))
	if n > 0 {
		tail = fmt.Sprintf(" (conflict from %s %s %d)", SafeLocalName(pc, "windows"), at.Format("2006-01-02 15.04.05"), n+1)
	}
	return shorten(strings.TrimSuffix(base, ext), tail+ext)
}

func (m *Manager) findWork(id string) *work {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.work[id]
}

func (m *Manager) SaveOpenFile(ctx context.Context, id string) error {
	if w := m.findWork(id); w != nil {
		return w.save(ctx, true)
	}
	return nil
}

func (m *Manager) CloseFile(ctx context.Context, id string, discard bool) error {
	w := m.findWork(id)
	if w == nil {
		return nil
	}
	if !discard {
		if err := w.save(ctx, true); err != nil {
			return fmt.Errorf("the last changes of %s are not on the server yet: %s", w.snapshot().Name, plainError(err))
		}
	}
	w.cancel()
	<-w.done
	if err := os.RemoveAll(w.dir); err != nil {
		m.watchAgain(w)
		return fmt.Errorf("the working copy of %s is still open in another program; close it there first", w.snapshot().Name)
	}
	m.mu.Lock()
	delete(m.work, id)
	m.mu.Unlock()
	if m.OnWork != nil {
		s := w.snapshot()
		s.State = "closed"
		m.OnWork(s)
	}
	return nil
}

func (m *Manager) watchAgain(w *work) {
	w.done = make(chan struct{})
	m.watchWork(w)
}

func (m *Manager) closeWork(ctx context.Context, place string) error {
	for _, f := range m.OpenFiles() {
		if f.Place == place {
			if err := m.CloseFile(ctx, f.ID, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *Manager) shelveWork(servers map[string]bool) {
	var list []*work
	m.mu.Lock()
	for id, w := range m.work {
		if servers[placeServer(w.man.Place)] {
			list = append(list, w)
			delete(m.work, id)
		}
	}
	m.mu.Unlock()
	each(list, 8, func(w *work) {
		w.cancel()
		<-w.done
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := w.save(ctx, true); err == nil {
			_ = os.RemoveAll(w.dir)
			return
		}
		if err := w.shelve(); err != nil {
			m.logf("error", "[Server] The unsaved changes of %s stay on this computer in %s: %v", w.snapshot().Name, w.files(), err)
			return
		}
		m.logf("warn", "[Server] The last changes of %s are kept encrypted on this computer until the server answers", w.snapshot().Name)
	})
}

func (w *work) shelve() error {
	crypt, err := gocrypt.New(w.key)
	if err != nil {
		return err
	}
	shelf := filepath.Join(w.dir, "shelf")
	if err := os.MkdirAll(shelf, 0o700); err != nil {
		return err
	}
	list, err := os.ReadDir(w.files())
	if err != nil {
		return err
	}
	for i, d := range list {
		name := d.Name()
		local := filepath.Join(w.files(), name)
		hash, _, err := hashFile(local)
		if err != nil {
			continue
		}
		t := w.man.Files[name]
		if t == nil && ignored(name) || t != nil && t.Hash == hash {
			continue
		}
		f, err := os.Open(local)
		if err != nil {
			return err
		}
		sealed, err := Seal(w.key, workLabel(w.id), []byte(name))
		if err == nil {
			err = LocalFS{}.Write(context.Background(), filepath.Join(shelf, fmt.Sprintf("%d.enc", i)), crypt.Encrypter(f), time.Time{}, ExpectAny)
		}
		if err == nil {
			err = os.WriteFile(filepath.Join(shelf, fmt.Sprintf("%d.name", i)), sealed, 0o600)
		}
		_ = f.Close()
		if err != nil {
			return err
		}
	}
	return os.RemoveAll(w.files())
}

func (w *work) unshelve() error {
	shelf := filepath.Join(w.dir, "shelf")
	list, err := filepath.Glob(filepath.Join(shelf, "*.enc"))
	if err != nil || len(list) == 0 {
		return err
	}
	crypt, err := gocrypt.New(w.key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(w.files(), 0o700); err != nil {
		return err
	}
	for _, enc := range list {
		sealed, err := os.ReadFile(strings.TrimSuffix(enc, ".enc") + ".name")
		if err != nil {
			return err
		}
		name, err := Open(w.key, workLabel(w.id), sealed)
		if err != nil {
			return err
		}
		f, err := os.Open(enc)
		if err != nil {
			return err
		}
		err = LocalFS{}.Write(context.Background(), filepath.Join(w.files(), filepath.Base(string(name))), crypt.Reader(f), time.Time{}, ExpectAny)
		_ = f.Close()
		if err != nil {
			return err
		}
	}
	return os.RemoveAll(shelf)
}

func (m *Manager) Recover(ctx context.Context, server string) (int, error) {
	if m.WorkDir == "" {
		return 0, nil
	}
	r, err := m.Records.Get(server)
	if err != nil {
		return 0, err
	}
	dirs, _ := filepath.Glob(filepath.Join(m.WorkDir, r.ID+"-*"))
	saved := 0
	var first error
	for _, dir := range dirs {
		id := filepath.Base(dir)
		m.mu.Lock()
		_, open := m.work[id]
		m.mu.Unlock()
		if open {
			continue
		}
		n, err := m.recoverOne(ctx, r, id, dir)
		saved += n
		if err != nil && first == nil {
			first = err
		}
	}
	return saved, first
}

func (m *Manager) recoverOne(ctx context.Context, r Record, id, dir string) (int, error) {
	w := &work{m: m, id: id, dir: dir, key: r.Derive("work", id)}
	if w.used() {
		return 0, nil
	}
	sealed, err := os.ReadFile(filepath.Join(dir, "manifest"))
	if errors.Is(err, os.ErrNotExist) {
		return 0, os.RemoveAll(dir)
	}
	if err != nil {
		return 0, err
	}
	data, err := Open(w.key, workLabel(id), sealed)
	if err != nil {
		return 0, err
	}
	if err := json.Unmarshal(data, &w.man); err != nil {
		return 0, err
	}
	w.state = OpenFile{ID: id, Place: w.man.Place, Path: w.man.Path, Name: w.man.Name}
	if parts := strings.Split(w.man.Place, ":"); len(parts) == 3 {
		m.mu.Lock()
		_, open := m.vaults[w.man.Place]
		m.mu.Unlock()
		if _, err := m.OpenVault(ctx, parts[1], parts[2]); err != nil {
			return 0, err
		}
		if !open {
			defer func() {
				m.mu.Lock()
				delete(m.vaults, w.man.Place)
				m.mu.Unlock()
			}()
		}
	}
	if err := w.unshelve(); err != nil {
		return 0, err
	}
	before := map[string]string{}
	for n, t := range w.man.Files {
		before[n] = t.Hash
		t.size = -1
	}
	if err := w.save(ctx, true); err != nil {
		return 0, errors.Join(err, w.shelve())
	}
	n := 0
	for name, t := range w.man.Files {
		if before[name] != t.Hash {
			n++
		}
	}
	return n, os.RemoveAll(dir)
}
