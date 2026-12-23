// Package web shows the pages of the app in a browser: espcrypt --web.
//
// It controls vaults and passwords, so every request needs three things: a
// cookie, a token that only the page of this address has, and an address and
// origin that are ours. Both come from the key in the link that the terminal
// shows; it is a new one at every start.
package web

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"reflect"
	"strings"
	"sync"
	"time"

	"espcrypt/internal/app"
	"espcrypt/internal/front"
)

const (
	maxCall    = 16 << 20
	maxTries   = 10 // wrong keys a minute from one address
	sessionFor = 7 * 24 * time.Hour
)

type session struct {
	token string
	until time.Time
}

type Server struct {
	pages   fs.FS
	methods map[string]reflect.Value
	key     string
	addr    *net.TCPAddr
	secure  bool
	files   *files

	mu       sync.Mutex
	sessions map[string]session // by cookie
	tries    map[string][]time.Time
	used     time.Time
	screens  map[string]string // token to socket

	front *browser
}

func random() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func same(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

// lastUsed is how long ago somebody did something on the pages.
func (s *Server) lastUsed() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return time.Since(s.used)
}

func (s *Server) touch() {
	s.mu.Lock()
	s.used = time.Now()
	s.mu.Unlock()
}

func (s *Server) cookieName() string {
	// Browsers send cookies to every port of a computer: one name for each.
	name := fmt.Sprintf("espcrypt-%d", s.addr.Port)
	if s.secure {
		return "__Host-" + name
	}
	return name
}

func (s *Server) origin(q *http.Request) string {
	if s.secure {
		return "https://" + q.Host
	}
	return "http://" + q.Host
}

// ours: the address in the browser is one of this computer. A page of somebody
// else can let its own name point here (DNS rebinding), but that name then is
// in the request.
func (s *Server) ours(host string) bool {
	name := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		name = h
	}
	name = strings.TrimSuffix(strings.ToLower(strings.Trim(name, "[]")), ".")
	ip := net.ParseIP(name)
	if s.addr.IP.IsLoopback() {
		return name == "localhost" || (ip != nil && ip.IsLoopback())
	}
	if ip != nil || name == "localhost" {
		return true
	}
	own, _ := os.Hostname()
	own = strings.ToLower(own)
	return own != "" && (name == own || name == own+".local")
}

func (s *Server) session(q *http.Request) (session, bool) {
	c, err := q.Cookie(s.cookieName())
	if err != nil {
		return session{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for cookie, one := range s.sessions {
		if same(cookie, c.Value) {
			return one, time.Now().Before(one.until)
		}
	}
	return session{}, false
}

func secureHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; frame-src 'self'; frame-ancestors 'self'; form-action 'none'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "SAMEORIGIN")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
}

func deny(w http.ResponseWriter, status int, text string) { http.Error(w, text, status) }

func (s *Server) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	secureHeaders(w)
	if !s.ours(q.Host) {
		deny(w, http.StatusForbidden, "this address is not allowed; use the one that espcrypt shows")
		return
	}
	if o := q.Header.Get("Origin"); o != "" && o != s.origin(q) || q.Method != http.MethodGet && o == "" {
		deny(w, http.StatusForbidden, "this request comes from another site")
		return
	}
	if site := q.Header.Get("Sec-Fetch-Site"); site == "cross-site" || site == "same-site" {
		// Following a link to the start page is fine; it shows nothing yet.
		if q.Method != http.MethodGet || q.Header.Get("Sec-Fetch-Mode") != "navigate" || q.Header.Get("Sec-Fetch-Dest") != "document" {
			deny(w, http.StatusForbidden, "this request comes from another site")
			return
		}
	}
	at := path.Clean("/" + q.URL.Path)
	switch {
	case at == "/login" && q.Method == http.MethodPost:
		s.login(w, q)
		return
	case at == "/login", at == "/login.js", at == "/login.css", at == "/icon.svg":
		s.own(w, at)
		return
	}
	one, ok := s.session(q)
	if !ok {
		if at == "/" {
			s.own(w, "/login")
		} else {
			deny(w, http.StatusUnauthorized, "sign in first")
		}
		return
	}
	if token, is := strings.CutPrefix(at, "/screen/"); is {
		s.screen(w, q, token)
		return
	}
	if strings.HasPrefix(at, "/api/") {
		if !same(q.Header.Get("X-Espcrypt"), one.token) {
			deny(w, http.StatusUnauthorized, "sign in first")
			return
		}
		s.api(w, q, strings.TrimPrefix(at, "/api/"))
		return
	}
	s.page(w, at)
}

func (s *Server) login(w http.ResponseWriter, q *http.Request) {
	from, _, _ := net.SplitHostPort(q.RemoteAddr)
	s.mu.Lock()
	var recent []time.Time
	for _, t := range s.tries[from] {
		if time.Since(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	s.tries[from] = recent
	s.mu.Unlock()
	if len(recent) >= maxTries {
		w.Header().Set("Retry-After", "60")
		deny(w, http.StatusTooManyRequests, "too many wrong keys; wait a minute")
		return
	}
	var body struct {
		Key string `json:"key"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, q.Body, 4096)).Decode(&body) != nil || !same(body.Key, s.key) {
		s.mu.Lock()
		s.tries[from] = append(s.tries[from], time.Now())
		s.mu.Unlock()
		deny(w, http.StatusForbidden, "this key is not right; every start of espcrypt --web has a new one")
		return
	}
	cookie, one := random(), session{token: random(), until: time.Now().Add(sessionFor)}
	s.mu.Lock()
	for c, old := range s.sessions {
		if time.Now().After(old.until) {
			delete(s.sessions, c)
		}
	}
	s.sessions[cookie] = one
	s.used = time.Now()
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: s.cookieName(), Value: cookie, Path: "/", HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteStrictMode})
	reply(w, map[string]string{"token": one.token})
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

var kinds = map[string]string{".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
	".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon", ".woff2": "font/woff2", ".woff": "font/woff", ".json": "application/json"}

func send(w http.ResponseWriter, name string, b []byte) {
	kind := kinds[path.Ext(name)]
	if kind == "" {
		kind = "application/octet-stream"
	}
	w.Header().Set("Content-Type", kind)
	_, _ = w.Write(b)
}

func (s *Server) own(w http.ResponseWriter, at string) {
	if at == "/login" {
		at = "/login.html"
	}
	b, err := own.ReadFile("page" + at)
	if err != nil {
		deny(w, http.StatusNotFound, "not found")
		return
	}
	send(w, at, b)
}

func (s *Server) page(w http.ResponseWriter, at string) {
	if at == "/web.js" {
		s.own(w, at)
		return
	}
	if at == "/" {
		at = "/index.html"
	}
	b, err := fs.ReadFile(s.pages, strings.TrimPrefix(at, "/"))
	if err != nil {
		deny(w, http.StatusNotFound, "not found")
		return
	}
	if at == "/index.html" {
		// Before the script of the page itself, which waits for the page.
		b = []byte(strings.Replace(string(b), "<head>", `<head><link rel="icon" href="/icon.svg"><script src="/web.js"></script>`, 1))
	} else if strings.HasPrefix(at, "/assets/") {
		w.Header().Set("Cache-Control", "private, max-age=31536000, immutable") // named after what is in it
	}
	send(w, at, b)
}

func (s *Server) api(w http.ResponseWriter, q *http.Request, what string) {
	client := q.Header.Get("X-Client")
	if what == "events" && q.Method == http.MethodGet {
		s.front.listen(w, q, client)
		return
	}
	if what == "download" && q.Method == http.MethodGet {
		s.files.download(w, q)
		return
	}
	if what == "folder" && q.Method == http.MethodGet {
		s.front.folder(w, q)
		return
	}
	if q.Method != http.MethodPost {
		deny(w, http.StatusMethodNotAllowed, "not allowed")
		return
	}
	if name, is := strings.CutPrefix(what, "call/"); is {
		f, known := s.methods[name]
		if !known {
			deny(w, http.StatusNotFound, "not available in the browser")
			return
		}
		raw, err := readAll(w, q, maxCall)
		if err != nil {
			deny(w, http.StatusRequestEntityTooLarge, "too much at once")
			return
		}
		if q.Header.Get("X-User") != "" {
			s.touch()
			s.front.busy(client)
		}
		done := s.files.begin()
		result, err := call(f, raw)
		downloads := done()
		out := map[string]any{"result": s.files.tidy(result)}
		if err != nil {
			out = map[string]any{"error": err.Error()}
		}
		if len(downloads) > 0 {
			out["downloads"] = downloads
		}
		reply(w, out)
		return
	}
	switch what {
	case "used":
		s.touch()
		w.WriteHeader(http.StatusNoContent)
	case "answer":
		s.front.answer(w, q)
	case "upload":
		s.files.upload(w, q)
	default:
		deny(w, http.StatusNotFound, "not found")
	}
}

func (s *Server) screen(w http.ResponseWriter, q *http.Request, token string) {
	s.mu.Lock()
	socket := ""
	for t, p := range s.screens {
		if same(t, token) {
			socket = p
		}
	}
	s.mu.Unlock()
	if socket == "" {
		deny(w, http.StatusNotFound, "not found")
		return
	}
	front.PassScreen(w, q, socket, func(q *http.Request) bool { return q.Header.Get("Origin") == s.origin(q) })
}

// Options says where the pages are and how they are reached.
type Options struct {
	Pages   fs.FS
	Addr    *net.TCPAddr
	Version string
	// Ready gets the addresses, with the key, and the fingerprint of the
	// certificate when there is one.
	Ready func(links []string, fingerprint string)
}

// Run serves the pages until ctx ends, and then locks everything as the app does.
func Run(ctx context.Context, o Options) error {
	unlock, err := onlyOne()
	if err != nil {
		return err
	}
	defer unlock()
	l, err := net.ListenTCP("tcp", o.Addr)
	if err != nil {
		return fmt.Errorf("port %d cannot be used, perhaps another program has it: %w", o.Addr.Port, err)
	}
	defer l.Close()
	s := &Server{pages: o.Pages, key: random(), addr: l.Addr().(*net.TCPAddr), secure: !o.Addr.IP.IsLoopback(),
		sessions: map[string]session{}, tries: map[string][]time.Time{}, screens: map[string]string{}, used: time.Now()}
	if s.files, err = newFiles(); err != nil {
		return err
	}
	defer s.files.close()
	s.front = &browser{s: s, clients: map[string]*client{}, dialogs: map[string]*dialog{}}
	front.Use(s.front)
	a, in := app.New(app.Carried{Web: true, Version: o.Version, LastUsed: s.lastUsed})
	s.methods = methods(a)

	srv := &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 32 << 10, ErrorLog: quiet}
	fingerprint := ""
	if s.secure {
		if srv.TLSConfig, fingerprint, err = certificate(); err != nil {
			return err
		}
	}
	appCtx, stop := context.WithCancel(context.Background())
	defer stop()
	in.Start(appCtx)
	failed := make(chan error, 1)
	go func() {
		if s.secure {
			failed <- srv.ServeTLS(l, "", "")
		} else {
			failed <- srv.Serve(l)
		}
	}()
	o.Ready(s.links(), fingerprint)
	select {
	case <-ctx.Done():
	case err = <-failed:
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
	}
	s.front.stop()
	_ = srv.Close()
	in.Stop()
	return err
}

func (s *Server) links() []string {
	scheme := "http://"
	if s.secure {
		scheme = "https://"
	}
	var hosts []string
	switch {
	case s.addr.IP.IsUnspecified():
		addrs, _ := net.InterfaceAddrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && !n.IP.IsLinkLocalUnicast() && (n.IP.To4() != nil || s.addr.IP.To4() == nil) {
				hosts = append(hosts, n.IP.String())
			}
		}
	default:
		hosts = []string{s.addr.IP.String()}
	}
	var out []string
	for _, h := range hosts {
		out = append(out, scheme+net.JoinHostPort(h, fmt.Sprint(s.addr.Port))+"/#key="+url.QueryEscape(s.key))
	}
	return out
}
