package web

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"espcrypt/internal/front"
)

// browser is the front that shows the pages: events go to every page that is
// open, a dialog to the page where the user did something last.
type browser struct {
	s *Server

	mu      sync.Mutex
	clients map[string]*client
	last    string
	dialogs map[string]*dialog
	clip    string
	ended   bool
}

type client struct {
	send chan []byte
	gone chan struct{}
}

type answer struct {
	Paths    []string `json:"paths"`
	Button   string   `json:"button"`
	Download bool     `json:"download"`
}

type dialog struct {
	ID      string   `json:"id"`
	Kind    string   `json:"kind"` // file, files, folder, save or ask
	Title   string   `json:"title"`
	Message string   `json:"message,omitempty"`
	Buttons []string `json:"buttons,omitempty"`
	Folder  string   `json:"folder,omitempty"`
	Name    string   `json:"name,omitempty"`
	// Copy: a file of the computer with the browser will do.
	Copy bool `json:"copy"`

	hidden bool
	later  bool
	client string
	done   chan answer
}

const (
	dialogFor = 15 * time.Minute
	askFor    = 2 * time.Minute
)

func message(event string, data any) []byte {
	b, err := json.Marshal(map[string]any{"event": event, "data": data})
	if err != nil {
		return nil
	}
	return append(b, '\n')
}

func (b *browser) push(id, event string, data any) {
	m := message(event, data)
	b.mu.Lock()
	defer b.mu.Unlock()
	for name, c := range b.clients {
		if id != "" && name != id {
			continue
		}
		select {
		case c.send <- m:
		default:
			// Too far behind: it connects again and reads everything afresh.
			b.drop(name, c)
		}
	}
}

func (b *browser) drop(name string, c *client) {
	if b.clients[name] == c {
		delete(b.clients, name)
		close(c.gone)
	}
}

func (b *browser) Emit(event string, data any) { b.push("", event, data) }

func (b *browser) busy(client string) {
	b.mu.Lock()
	b.last = client
	b.mu.Unlock()
}

// target is the page the user is at, or "" for all of them.
func (b *browser) target() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.clients[b.last] != nil {
		return b.last
	}
	return ""
}

// listen sends the events, one line of JSON each.
func (b *browser) listen(w http.ResponseWriter, q *http.Request, id string) {
	flush, ok := w.(http.Flusher)
	if !ok || id == "" || len(id) > 64 {
		deny(w, http.StatusBadRequest, "invalid request")
		return
	}
	c := &client{send: make(chan []byte, 512), gone: make(chan struct{})}
	b.mu.Lock()
	if b.ended || len(b.clients) >= 64 {
		b.mu.Unlock()
		deny(w, http.StatusServiceUnavailable, "too many pages are open")
		return
	}
	if old := b.clients[id]; old != nil {
		b.drop(id, old)
	}
	b.clients[id] = c
	var waiting []*dialog
	for _, d := range b.dialogs {
		if d.client == "" || d.client == id {
			waiting = append(waiting, d)
		}
	}
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		b.drop(id, c)
		b.mu.Unlock()
		// A page that is closed or loaded again no longer waits for its dialog.
		time.AfterFunc(5*time.Second, func() { b.abandon(id) })
	}()
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("X-Accel-Buffering", "no")
	_, _ = w.Write(message("web:ready", nil))
	for _, d := range waiting {
		_, _ = w.Write(message("web:dialog", d))
	}
	flush.Flush()
	alive := time.NewTicker(20 * time.Second)
	defer alive.Stop()
	for {
		m := []byte("\n")
		select {
		case <-q.Context().Done():
			return
		case <-c.gone:
			return
		case <-alive.C:
		case m = <-c.send:
		}
		if _, err := w.Write(m); err != nil {
			return
		}
		flush.Flush()
	}
}

func (b *browser) abandon(id string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.clients[id] != nil {
		return
	}
	for _, d := range b.dialogs {
		if d.client == id {
			d.finish(answer{})
		}
	}
}

func (d *dialog) finish(a answer) {
	select {
	case d.done <- a:
	default:
	}
}

func (b *browser) ask(d *dialog, limit time.Duration) (answer, error) {
	d.ID, d.done = random(), make(chan answer, 1)
	b.mu.Lock()
	if b.ended {
		b.mu.Unlock()
		return answer{}, front.ErrNone
	}
	b.dialogs[d.ID] = d
	b.mu.Unlock()
	b.push(d.client, "web:dialog", d)
	t := time.NewTimer(limit)
	defer t.Stop()
	var a answer
	select {
	case a = <-d.done:
	case <-t.C:
	}
	b.mu.Lock()
	delete(b.dialogs, d.ID)
	b.mu.Unlock()
	b.push("", "web:answered", d.ID)
	return a, nil
}

func (b *browser) stop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.ended = true
	for _, d := range b.dialogs {
		d.finish(answer{})
	}
	for name, c := range b.clients {
		b.drop(name, c)
	}
}

func (b *browser) choose(kind string, o front.Files) ([]string, error) {
	client := b.target()
	if client == "" {
		return nil, errors.New("open the page of espcrypt first")
	}
	if o.Folder == "" {
		o.Folder, _ = os.UserHomeDir()
	}
	d := &dialog{Kind: kind, Title: o.Title, Folder: o.Folder, Name: o.Name, Copy: !o.InPlace && kind != "folder", hidden: o.Hidden, later: o.Later, client: client}
	a, err := b.ask(d, dialogFor)
	if err != nil {
		return nil, err
	}
	if kind == "save" && a.Download && d.Copy {
		p, err := b.s.files.save(o.Name)
		return []string{p}, err
	}
	for _, p := range a.Paths {
		b.s.files.chosen(p, d.later)
	}
	return a.Paths, nil
}

func one(paths []string, err error) (string, error) {
	if err != nil || len(paths) == 0 {
		return "", err
	}
	return paths[0], nil
}

func (b *browser) OpenFile(o front.Files) (string, error)    { return one(b.choose("file", o)) }
func (b *browser) OpenFiles(o front.Files) ([]string, error) { return b.choose("files", o) }
func (b *browser) OpenFolder(o front.Files) (string, error)  { return one(b.choose("folder", o)) }
func (b *browser) SaveFile(o front.Files) (string, error)    { return one(b.choose("save", o)) }

// Ask goes to every page: a program can ask for something, too.
func (b *browser) Ask(title, text string, buttons ...string) (string, error) {
	a, err := b.ask(&dialog{Kind: "ask", Title: title, Message: text, Buttons: buttons}, askFor)
	for _, known := range buttons {
		if err == nil && a.Button == known {
			return known, nil
		}
	}
	return buttons[len(buttons)-1], err
}

// The clipboard is the one of the computer with the browser. A page may not
// read it, so what was put there last is remembered here.
func (b *browser) Clipboard() (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.clip, nil
}

func (b *browser) SetClipboard(text string) error {
	b.mu.Lock()
	old := b.clip
	b.clip = text
	b.mu.Unlock()
	to := b.target()
	if to == "" {
		return errors.New("open the page of espcrypt first")
	}
	b.push(to, "web:clipboard", map[string]string{"text": text, "old": old})
	return nil
}

func (b *browser) Show()  {}
func (b *browser) Hide()  {}
func (b *browser) Close() {}
func (b *browser) Quit()  {}

func (b *browser) Notifications(func(page string)) error { return nil }
func (b *browser) NotificationsAllowed() bool            { return true }
func (b *browser) Notify(_, title, body, _ string) error {
	b.Emit("web:notify", title+". "+body)
	return nil
}

func (b *browser) Screen(_, name, path string) error {
	to := b.target()
	if to == "" {
		return errors.New("open the page of espcrypt first")
	}
	token := random()
	b.s.mu.Lock()
	for t, p := range b.s.screens {
		if p == path {
			token = t
		}
	}
	b.s.screens[token] = path
	b.s.mu.Unlock()
	b.push(to, "web:screen", map[string]string{"name": name, "token": token})
	return nil
}

func (b *browser) find(id string) *dialog {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.dialogs[id]
}

func (b *browser) answer(w http.ResponseWriter, q *http.Request) {
	var body struct {
		ID string `json:"id"`
		answer
	}
	raw, err := readAll(w, q, 1<<20)
	if err != nil || json.Unmarshal(raw, &body) != nil {
		deny(w, http.StatusBadRequest, "invalid request")
		return
	}
	d := b.find(body.ID)
	if d == nil {
		deny(w, http.StatusGone, "this question was already answered")
		return
	}
	if d.Kind != "files" && len(body.Paths) > 1 {
		body.Paths = body.Paths[:1]
	}
	for i, p := range body.Paths {
		if !filepath.IsAbs(p) {
			deny(w, http.StatusBadRequest, "choose a file first")
			return
		}
		body.Paths[i] = filepath.Clean(p)
	}
	d.finish(body.answer)
	w.WriteHeader(http.StatusNoContent)
}

type entry struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	Folder bool   `json:"folder"`
	Size   int64  `json:"size"`
}

// folder lists a folder of this computer, only while a dialog asks for a file.
func (b *browser) folder(w http.ResponseWriter, q *http.Request) {
	d := b.find(q.URL.Query().Get("dialog"))
	if d == nil || d.Kind == "ask" {
		deny(w, http.StatusForbidden, "no file is asked for")
		return
	}
	dir := q.URL.Query().Get("path")
	if dir == "" && runtime.GOOS == "windows" {
		var out []entry
		for c := 'A'; c <= 'Z'; c++ {
			root := string(c) + `:\`
			if _, err := os.Stat(root); err == nil {
				out = append(out, entry{Name: root, Path: root, Folder: true})
			}
		}
		reply(w, map[string]any{"path": "", "parent": "", "entries": out})
		return
	}
	if dir == "" {
		dir = "/"
	}
	if !filepath.IsAbs(dir) {
		deny(w, http.StatusBadRequest, "not a full path")
		return
	}
	dir = filepath.Clean(dir)
	// The folder to start in can still have to be made.
	for {
		if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) || filepath.Dir(dir) == dir {
			break
		}
		dir = filepath.Dir(dir)
	}
	list, err := os.ReadDir(dir)
	if err != nil {
		deny(w, http.StatusNotFound, fmt.Sprintf("this folder cannot be opened: %v", err))
		return
	}
	out := []entry{}
	for _, e := range list {
		if strings.HasPrefix(e.Name(), ".") && !d.hidden {
			continue
		}
		full := filepath.Join(dir, e.Name())
		st, err := os.Stat(full) // follows links
		if err != nil || d.Kind == "folder" && !st.IsDir() {
			continue
		}
		out = append(out, entry{Name: e.Name(), Path: full, Folder: st.IsDir(), Size: st.Size()})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Folder != out[j].Folder {
			return out[i].Folder
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	parent := filepath.Dir(dir)
	if parent == dir {
		parent = ""
	}
	reply(w, map[string]any{"path": dir, "parent": parent, "top": parent == "" && runtime.GOOS != "windows", "entries": out, "separator": string(filepath.Separator)})
}
