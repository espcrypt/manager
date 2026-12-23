package vmachine

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

// The screen of a machine goes through a socket file in a folder that only this
// user can open. A network port would be reachable by the machine itself.

type screen struct {
	dir  string
	path string
}

// screenOf is the screen for the arguments of a machine, or nil when it needs a
// window of QEMU itself: 3D graphics on a Mac, a real graphics card, no screen.
func (l *Launch) screenOf() *screen {
	at := slices.Index(l.Args, "-display")
	if at < 0 || at+1 >= len(l.Args) || l.Args[at+1] == "none" {
		return nil
	}
	gl := strings.Contains(l.Args[at+1], "gl=")
	if gl && runtime.GOOS != "linux" {
		return nil
	}
	dir, err := os.MkdirTemp("", "ecs")
	if err != nil {
		return nil
	}
	s := &screen{dir: dir, path: filepath.Join(dir, "s")}
	// Try it first: a socket file cannot be made everywhere.
	c, err := net.Listen("unix", s.path)
	if err != nil {
		s.close()
		return nil
	}
	_ = c.Close()
	_ = os.Remove(s.path)
	l.Args = slices.Clone(l.Args)
	l.Args[at+1] = "none"
	if gl {
		l.Args[at+1] = "egl-headless"
	}
	l.Args = slices.Insert(l.Args, at+2, "-vnc", "unix:"+inOption(s.path))
	return s
}

func (s *screen) name() string {
	if s == nil {
		return ""
	}
	return s.path
}

func (s *screen) close() {
	if s != nil {
		_ = os.RemoveAll(s.dir)
	}
}

// Screen is the socket with the screen of a machine that runs on this computer.
func (m *Manager) Screen(id string) (string, string, error) {
	if run, ok := findRun(id); ok && run.Screen != "" {
		return run.Name, run.Screen, nil
	}
	vm, err := m.Store.Get(id)
	if err != nil {
		return "", "", errors.New("this machine is not running")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.running[vm.ID]
	if p == nil {
		return "", "", errors.New("this machine is not running")
	}
	if p.screen == nil {
		return "", "", fmt.Errorf("%s has no screen to show here", vm.Name)
	}
	return vm.Name, p.screen.path, nil
}
