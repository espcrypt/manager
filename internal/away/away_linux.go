package away

import (
	"context"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	login        = "org.freedesktop.login1"
	loginManager = "org.freedesktop.login1.Manager"
	loginSession = "org.freedesktop.login1.Session"
)

var buses struct {
	sync.Mutex
	system, session *dbus.Conn
	tried           time.Time
	own             dbus.ObjectPath
}

// connect opens the buses, and again when one is gone (at most every minute).
func connect() (system, session *dbus.Conn, own dbus.ObjectPath) {
	b := &buses
	b.Lock()
	defer b.Unlock()
	gone := func(c *dbus.Conn) bool { return c == nil || !c.Connected() }
	if (gone(b.system) || gone(b.session)) && time.Since(b.tried) > time.Minute {
		b.tried = time.Now()
		if gone(b.system) {
			b.system, b.own = nil, ""
			if c, err := dbus.ConnectSystemBus(); err == nil {
				b.system, b.own = c, ownSession(c)
			}
		}
		if gone(b.session) {
			b.session = nil
			// Without this address the library would start a bus of its own.
			if os.Getenv("DBUS_SESSION_BUS_ADDRESS") != "" {
				b.session, _ = dbus.ConnectSessionBus()
			}
		}
	}
	return b.system, b.session, b.own
}

// ownSession is the login session of this program; the app, which the desktop
// may start outside of it, uses the one that has the screen of this user.
func ownSession(c *dbus.Conn) dbus.ObjectPath {
	manager := c.Object(login, "/org/freedesktop/login1")
	var path dbus.ObjectPath
	if manager.Call(loginManager+".GetSessionByPID", 0, uint32(os.Getpid())).Store(&path) == nil {
		return path
	}
	var user dbus.ObjectPath
	if manager.Call(loginManager+".GetUser", 0, uint32(os.Getuid())).Store(&user) != nil {
		return ""
	}
	v, err := c.Object(login, user).GetProperty("org.freedesktop.login1.User.Display")
	if err != nil {
		return ""
	}
	if list, ok := v.Value().([]any); ok && len(list) == 2 {
		if p, ok := list[1].(dbus.ObjectPath); ok && p != "/" {
			return p
		}
	}
	return ""
}

func ask(o dbus.BusObject, method string, to any) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	call := o.CallWithContext(ctx, method, dbus.FlagNoAutoStart)
	return call.Err == nil && call.Store(to) == nil
}

func screenLocked() (locked, known bool) {
	system, session, own := connect()
	if session != nil {
		// Desktops that do not tell the login service. A black screen that is
		// not locked counts too there: it is one when nobody is looking.
		for _, name := range []string{"org.gnome.ScreenSaver", "org.freedesktop.ScreenSaver", "org.cinnamon.ScreenSaver", "org.mate.ScreenSaver", "org.xfce.ScreenSaver"} {
			paths := []dbus.ObjectPath{dbus.ObjectPath("/" + dotsToSlashes(name))}
			if name == "org.freedesktop.ScreenSaver" {
				paths = append(paths, "/ScreenSaver")
			}
			if name == "org.mate.ScreenSaver" || name == "org.xfce.ScreenSaver" {
				paths = append(paths, "/")
			}
			for _, path := range paths {
				var on bool
				if ask(session.Object(name, path), name+".GetActive", &on) {
					known = true
					if on {
						return true, true
					}
					break
				}
			}
		}
	}
	if system != nil && own != "" {
		if v, err := system.Object(login, own).GetProperty(loginSession + ".LockedHint"); err == nil {
			if on, ok := v.Value().(bool); ok {
				return on, true
			}
		}
	}
	return false, known
}

func dotsToSlashes(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] == '.' {
			b[i] = '/'
		}
	}
	return string(b)
}

func idleTime() (time.Duration, bool) {
	system, session, own := connect()
	if session != nil {
		var ms uint64
		if ask(session.Object("org.gnome.Mutter.IdleMonitor", "/org/gnome/Mutter/IdleMonitor/Core"), "org.gnome.Mutter.IdleMonitor.GetIdletime", &ms) {
			return time.Duration(ms) * time.Millisecond, true
		}
	}
	if system == nil || own == "" {
		return 0, false
	}
	// The desktop says when it calls the session idle, a terminal when it was
	// last typed in.
	o := system.Object(login, own)
	hint, err := o.GetProperty(loginSession + ".IdleHint")
	if err != nil {
		return 0, false
	}
	if on, ok := hint.Value().(bool); !ok || !on {
		return 0, ok
	}
	since, err := o.GetProperty(loginSession + ".IdleSinceHint")
	if err != nil {
		return 0, false
	}
	us, ok := since.Value().(uint64)
	if !ok || us == 0 {
		return 0, false
	}
	return max(0, time.Since(time.UnixMicro(int64(us)))), true
}

func onSleep(f func()) (stop func()) {
	c, err := dbus.ConnectSystemBus()
	if err != nil {
		return func() {}
	}
	if c.AddMatchSignal(dbus.WithMatchInterface(loginManager), dbus.WithMatchMember("PrepareForSleep")) != nil {
		c.Close()
		return func() {}
	}
	signals := make(chan *dbus.Signal, 8)
	c.Signal(signals)
	// While this is held the computer waits for us, 5 seconds at most.
	delay := -1
	hold := func() {
		var fd dbus.UnixFD
		if c.Object(login, "/org/freedesktop/login1").Call(loginManager+".Inhibit", 0, "sleep", "espcrypt", "Locks the espvault", "delay").Store(&fd) == nil {
			delay = int(fd)
		}
	}
	release := func() {
		if delay >= 0 {
			_ = syscall.Close(delay)
			delay = -1
		}
	}
	hold()
	go func() {
		defer release()
		for s := range signals {
			if s.Name != loginManager+".PrepareForSleep" || len(s.Body) != 1 {
				continue
			}
			if starts, _ := s.Body[0].(bool); starts {
				f()
				release()
			} else if delay < 0 {
				hold()
			}
		}
	}()
	return func() { _ = c.Close() }
}
