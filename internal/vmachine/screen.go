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

// The screen of a machine and its guest agent go through socket files in a folder
// that only this user can open. A network port would be reachable by the machine
// itself.

type sockets struct {
	dir     string
	control string // commands for QEMU from another espcrypt, see hereRun
	screen  string
	agent   string
}

// sockets connects a machine that is about to start. It is nil when this
// computer cannot make socket files; the machine then has a window of QEMU
// itself and no agent.
func (l *Launch) sockets(vm VM, inApp bool) *sockets {
	dir, err := os.MkdirTemp("", "ecs")
	if err != nil {
		return nil
	}
	s := &sockets{dir: dir}
	try := filepath.Join(dir, "t")
	c, err := net.Listen("unix", try)
	if err != nil {
		s.close()
		return nil
	}
	_ = c.Close()
	_ = os.Remove(try)
	l.Args = slices.Clone(l.Args)
	s.control = filepath.Join(dir, "c")
	l.Args = append(l.Args, "-chardev", "socket,id=eccontrol,server=on,wait=off,path="+inOption(s.control), "-mon", "chardev=eccontrol,mode=control")
	if vm.OS == "linux" {
		s.agent = filepath.Join(dir, "a")
		l.Args = append(l.Args, "-device", "virtio-serial-pci,id=ecserial", "-chardev", "socket,id=ecagent,server=on,wait=off,path="+inOption(s.agent),
			"-device", "virtserialport,bus=ecserial.0,chardev=ecagent,name=org.qemu.guest_agent.0")
	}
	// Some screens need a window of QEMU itself: 3D graphics on a Mac.
	at := slices.Index(l.Args, "-display")
	if !inApp || at < 0 || at+1 >= len(l.Args) || l.Args[at+1] == "none" {
		return s
	}
	gl := strings.Contains(l.Args[at+1], "gl=")
	if gl && runtime.GOOS != "linux" {
		return s
	}
	s.screen = filepath.Join(dir, "s")
	l.Args[at+1] = "none"
	if gl {
		l.Args[at+1] = "egl-headless"
	}
	l.Args = slices.Insert(l.Args, at+2, "-vnc", "unix:"+inOption(s.screen))
	return s
}

func (s *sockets) close() {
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
	p := m.find(vm.ID)
	if p == nil {
		return "", "", errors.New("this machine is not running")
	}
	if p.sockets.screen == "" {
		return "", "", fmt.Errorf("%s has no screen to show here", vm.Name)
	}
	return vm.Name, p.sockets.screen, nil
}
