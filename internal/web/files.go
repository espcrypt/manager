package web

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"espcrypt/internal/vault"
)

// files keeps what goes between the computer with the browser and the app: a
// copy of a file that was chosen there, and a new one until it is downloaded.
// They can be keys, so they go as soon as nothing needs them.
type files struct {
	dir string

	mu      sync.Mutex
	next    int
	running map[int]bool
	waiting []*waiting
	ready   map[string]string // download token to path
}

// waiting is a file to hand over (save) or remove, once the calls that were
// busy when it was chosen have ended: one of them uses it.
type waiting struct {
	path string
	save bool
	for_ map[int]bool
}

type Download struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

const filesPrefix = "web-files-"

func newFiles() (*files, error) {
	base := vault.ConfigDir()
	if err := os.MkdirAll(base, 0o700); err != nil {
		return nil, err
	}
	// Left behind when the computer went down.
	old, _ := filepath.Glob(filepath.Join(base, filesPrefix+"*"))
	for _, p := range old {
		_ = os.RemoveAll(p)
	}
	dir, err := os.MkdirTemp(base, filesPrefix)
	if err != nil {
		return nil, err
	}
	return &files{dir: dir, running: map[int]bool{}, ready: map[string]string{}}, nil
}

func (f *files) close() { _ = os.RemoveAll(f.dir) }

func (f *files) own(p string) bool { return strings.HasPrefix(p, f.dir+string(filepath.Separator)) }

// remove also takes the folder that was made for the file.
func (f *files) remove(p string) {
	if f.own(p) {
		_ = os.RemoveAll(filepath.Dir(p))
	}
}

func (f *files) place(name string) (string, error) {
	name = filepath.Base(filepath.Clean("/" + strings.ReplaceAll(name, `\`, "/")))
	name = strings.Map(func(r rune) rune {
		if r < 32 || strings.ContainsRune(`<>:"/\|?*`, r) {
			return '_'
		}
		return r
	}, name)
	if name == "" || strings.Trim(name, "._ ") == "" {
		name = "file"
	}
	dir, err := os.MkdirTemp(f.dir, "")
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, name), nil
}

func (f *files) wait(p string, save bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w := &waiting{path: p, save: save, for_: map[int]bool{}}
	for id := range f.running {
		w.for_[id] = true
	}
	f.waiting = append(f.waiting, w)
}

// save is the place for a new file that the browser downloads.
func (f *files) save(name string) (string, error) {
	p, err := f.place(name)
	if err == nil {
		f.wait(p, true)
	}
	return p, err
}

// chosen: a dialog was answered with p. A copy goes after the call that asked
// for it, or stays until the end when it is needed later.
func (f *files) chosen(p string, later bool) {
	if f.own(p) && !later {
		f.wait(p, false)
	}
}

// begin notes a call; what it returns gives the files that are ready then.
func (f *files) begin() func() []Download {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next++
	id := f.next
	f.running[id] = true
	return func() []Download { return f.end(id) }
}

func (f *files) end(id int) []Download {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.running, id)
	var out []Download
	var left []*waiting
	for _, w := range f.waiting {
		delete(w.for_, id)
		if len(w.for_) > 0 {
			left = append(left, w)
			continue
		}
		if st, err := os.Stat(w.path); w.save && err == nil && st.Mode().IsRegular() {
			token := random()
			f.ready[token] = w.path
			out = append(out, Download{ID: token, Name: filepath.Base(w.path)})
		} else {
			f.remove(w.path)
		}
	}
	f.waiting = left
	return out
}

// tidy leaves the place of a copy out of what the pages show.
func (f *files) tidy(result any) any {
	s, ok := result.(string)
	if !ok {
		return result
	}
	// Each file has its own numbered folder; a note can follow the name.
	at := f.dir + string(filepath.Separator)
	for {
		before, after, found := strings.Cut(s, at)
		if !found {
			return s
		}
		s = before + strings.TrimLeft(strings.TrimLeft(after, "0123456789"), `/\`)
	}
}

func (f *files) download(w http.ResponseWriter, q *http.Request) {
	id := q.URL.Query().Get("id")
	f.mu.Lock()
	p := f.ready[id]
	delete(f.ready, id)
	f.mu.Unlock()
	if p == "" {
		deny(w, http.StatusNotFound, "not found")
		return
	}
	defer f.remove(p)
	in, err := os.Open(p)
	if err != nil {
		deny(w, http.StatusNotFound, "not found")
		return
	}
	defer in.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = io.Copy(w, in)
}

func (f *files) upload(w http.ResponseWriter, q *http.Request) {
	p, err := f.place(q.URL.Query().Get("name"))
	if err != nil {
		deny(w, http.StatusInternalServerError, err.Error())
		return
	}
	out, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		_, err = io.Copy(out, q.Body)
		if cerr := out.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		f.remove(p)
		deny(w, http.StatusInternalServerError, fmt.Sprintf("the file did not arrive: %v", err))
		return
	}
	reply(w, map[string]string{"path": p})
}

func readAll(w http.ResponseWriter, q *http.Request, limit int64) ([]byte, error) {
	return io.ReadAll(http.MaxBytesReader(w, q.Body, limit))
}
