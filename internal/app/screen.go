package app

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/mac"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"espcrypt/internal/vault"
)

// The screen of a virtual machine has a window of its own, which is a second
// espcrypt: an app has one window only.

const screenArg = "--espcrypt-screen"

type screenJob struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

type openScreen struct {
	path string
	in   io.Writer
}

var (
	screensMu sync.Mutex
	screens   = map[string]*openScreen{}
)

// showScreen opens the window of a machine, or brings it to the front.
func showScreen(id, name, path string) error {
	screensMu.Lock()
	defer screensMu.Unlock()
	if s := screens[id]; s != nil && s.path == path {
		if _, err := io.WriteString(s.in, "show\n"); err == nil {
			return nil
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, screenArg)
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("the window could not be opened: %w", err)
	}
	job, _ := json.Marshal(screenJob{Name: name, Path: path})
	if _, err := in.Write(append(job, '\n')); err != nil {
		return fmt.Errorf("the window could not be opened: %w", err)
	}
	s := &openScreen{path: path, in: in}
	screens[id] = s
	go func() {
		_ = cmd.Wait()
		screensMu.Lock()
		if screens[id] == s {
			delete(screens, id)
		}
		screensMu.Unlock()
	}()
	return nil
}

// Screen is what the page of that window can use.
type Screen struct {
	job   screenJob
	token string
	port  int

	mu  sync.Mutex
	ctx context.Context
}

type ScreenInfo struct {
	Name string `json:"name"`
	URL  string `json:"url"`
}

func (s *Screen) Info() ScreenInfo {
	return ScreenInfo{Name: s.job.Name, URL: fmt.Sprintf("ws://localhost:%d/%s", s.port, s.token)}
}

func (s *Screen) Fullscreen() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	// The system can leave full screen by itself, so ask it.
	full := !runtime.WindowIsFullscreen(s.ctx)
	if full {
		runtime.WindowFullscreen(s.ctx)
	} else {
		runtime.WindowUnfullscreen(s.ctx)
	}
	return full
}

func (s *Screen) Clipboard() (string, error) { return runtime.ClipboardGetText(s.ctx) }

func (s *Screen) Close() { runtime.Quit(s.ctx) }

func (s *Screen) show() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx != nil {
		runtime.WindowUnminimise(s.ctx)
		runtime.WindowShow(s.ctx)
	}
}

// serve passes the screen on to the page. Only who knows the token gets in, and
// only from the page of this window.
func (s *Screen) serve() error {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	s.port = l.Addr().(*net.TCPAddr).Port
	up := websocket.Upgrader{ReadBufferSize: 32 << 10, WriteBufferSize: 64 << 10, CheckOrigin: func(q *http.Request) bool {
		o := q.Header.Get("Origin")
		return strings.HasPrefix(o, "wails://") || o == "http://wails.localhost" || o == "https://wails.localhost"
	}}
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if subtle.ConstantTimeCompare([]byte(q.URL.Path), []byte("/"+s.token)) != 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		vm, err := net.DialTimeout("unix", s.job.Path, 5*time.Second)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer vm.Close()
		page, err := up.Upgrade(w, q, nil)
		if err != nil {
			return
		}
		defer page.Close()
		go func() {
			defer vm.Close()
			for {
				_, data, err := page.ReadMessage()
				if err != nil {
					return
				}
				if _, err := vm.Write(data); err != nil {
					return
				}
			}
		}()
		buf := make([]byte, 64<<10)
		for {
			n, err := vm.Read(buf)
			if n > 0 && page.WriteMessage(websocket.BinaryMessage, buf[:n]) != nil {
				return
			}
			if err != nil {
				return
			}
		}
	})}
	go func() { _ = srv.Serve(l) }()
	return nil
}

func runScreen() int {
	in := bufio.NewReader(os.Stdin)
	line, err := in.ReadBytes('\n')
	s := &Screen{}
	if err != nil || json.Unmarshal(line, &s.job) != nil {
		return 1
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return 1
	}
	s.token = hex.EncodeToString(key)
	if err := s.serve(); err != nil {
		return 1
	}
	go func() {
		// The app may stop; the window stays as long as the machine runs.
		for {
			line, err := in.ReadString('\n')
			if err != nil {
				return
			}
			if line == "show\n" {
				s.show()
			}
		}
	}()
	err = wails.Run(&options.App{
		Title: s.job.Name, Width: 1100, Height: 760, MinWidth: 620, MinHeight: 360,
		AssetServer:      &assetserver.Options{Assets: files.Pages},
		BackgroundColour: &options.RGBA{R: 14, G: 14, B: 17, A: 1},
		Frameless:        goruntime.GOOS != "darwin",
		OnStartup:        func(ctx context.Context) { s.mu.Lock(); s.ctx = ctx; s.mu.Unlock(); ownTitleBar() },
		Windows:          &windows.Options{WebviewUserDataPath: filepath.Join(vault.ConfigDir(), "screen-window")},
		Mac:              &mac.Options{TitleBar: mac.TitleBarHidden(), Appearance: mac.NSAppearanceNameDarkAqua},
		Bind:             []interface{}{s},
	})
	if err != nil {
		return 1
	}
	return 0
}
