// Package fastscreen shows the screen of a machine straight from the memory of
// QEMU. The VNC server of QEMU sends 33 pictures a second at most; here the
// machine itself sets the pace, and it hears how fast the monitor is.
package fastscreen

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/windows"
)

const (
	consolePath  = "/org/qemu/Display1/Console_0"
	listenerPath = "/org/qemu/Display1/Listener"
	listenerName = "org.qemu.Display1.Listener"
	mapName      = listenerName + ".Win32.Map"
)

// Frame is where the picture is: a piece of memory that QEMU shares.
type Frame struct {
	Section       windows.Handle
	Offset        uint32
	Width, Height int
	Stride        int
}

// Picture gets what changes. The calls come one after the other.
type Picture interface {
	Show(Frame)
	// Update tells that a part of the memory is new.
	Update(x, y, w, h int)
	// Copy is a part of the picture that is not in shared memory.
	Copy(x, y, w, h, stride int, data []byte, whole bool)
}

type Link struct {
	main, listen *dbus.Conn
	once         sync.Once
	gone         chan struct{}
}

const siotAfUnixGetPeerPid = 0x58000100

func peerPID(c net.Conn) (uint32, error) {
	raw, err := c.(*net.UnixConn).SyscallConn()
	if err != nil {
		return 0, err
	}
	var pid, got uint32
	var ioErr error
	if err := raw.Control(func(fd uintptr) {
		ioErr = windows.WSAIoctl(windows.Handle(fd), siotAfUnixGetPeerPid, nil, 0, (*byte)(unsafe.Pointer(&pid)), 4, &got, nil, 0)
	}); err != nil {
		return 0, err
	}
	return pid, ioErr
}

// pair is a connection of which QEMU gets the other end.
func pair(pid uint32) (net.Conn, []byte, error) {
	dir, err := os.MkdirTemp("", "ecs")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(dir)
	name := filepath.Join(dir, "p")
	l, err := net.Listen("unix", name)
	if err != nil {
		return nil, nil, err
	}
	defer l.Close()
	other, err := windows.WSASocket(windows.AF_UNIX, windows.SOCK_STREAM, 0, nil, 0, windows.WSA_FLAG_OVERLAPPED|windows.WSA_FLAG_NO_HANDLE_INHERIT)
	if err != nil {
		return nil, nil, err
	}
	defer windows.Closesocket(other)
	if err := windows.Connect(other, &windows.SockaddrUnix{Name: name}); err != nil {
		return nil, nil, err
	}
	mine, err := l.Accept()
	if err != nil {
		return nil, nil, err
	}
	var info windows.WSAProtocolInfo
	if err := duplicateSocket(other, pid, &info); err != nil {
		mine.Close()
		return nil, nil, err
	}
	return mine, unsafe.Slice((*byte)(unsafe.Pointer(&info)), unsafe.Sizeof(info)), nil
}

var procDuplicateSocket = windows.NewLazySystemDLL("ws2_32.dll").NewProc("WSADuplicateSocketW")

func duplicateSocket(s windows.Handle, pid uint32, info *windows.WSAProtocolInfo) error {
	if r, _, err := procDuplicateSocket.Call(uintptr(s), uintptr(pid), uintptr(unsafe.Pointer(info))); r != 0 {
		return err
	}
	return nil
}

type command struct {
	Execute   string `json:"execute"`
	Arguments any    `json:"arguments,omitempty"`
}

// Open connects to a machine over its monitor. It returns after QEMU accepted
// the listener; the picture follows by itself.
func Open(monitor string, to Picture) (*Link, error) {
	c, err := net.DialTimeout("unix", monitor, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	pid, err := peerPID(c)
	if err != nil {
		return nil, fmt.Errorf("the process of the machine: %w", err)
	}
	lines := bufio.NewReader(c)
	run := func(name string, args any) error {
		b, _ := json.Marshal(command{name, args})
		if _, err := c.Write(append(b, '\n')); err != nil {
			return err
		}
		for {
			line, err := lines.ReadBytes('\n')
			if err != nil {
				return err
			}
			var r struct {
				Return json.RawMessage `json:"return"`
				Error  *struct {
					Desc string `json:"desc"`
				} `json:"error"`
			}
			if json.Unmarshal(line, &r) != nil {
				continue
			}
			if r.Error != nil {
				return errors.New(r.Error.Desc)
			}
			if r.Return != nil {
				return nil
			}
		}
	}
	mine, info, err := pair(pid)
	if err != nil {
		return nil, err
	}
	for _, step := range []command{
		{"qmp_capabilities", nil},
		{"get-win32-socket", map[string]string{"info": base64.StdEncoding.EncodeToString(info), "fdname": "ecpicture"}},
		{"add_client", map[string]string{"protocol": "@dbus-display", "fdname": "ecpicture"}},
	} {
		if err := run(step.Execute, step.Arguments); err != nil {
			mine.Close()
			return nil, fmt.Errorf("%s: %w", step.Execute, err)
		}
	}
	l := &Link{gone: make(chan struct{})}
	if l.main, err = talk(mine, nil); err != nil {
		mine.Close()
		return nil, err
	}
	if err := l.watch(pid, to); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func talk(c net.Conn, each func(*dbus.Message)) (*dbus.Conn, error) {
	var o []dbus.ConnOption
	if each != nil {
		o = append(o, dbus.WithIncomingInterceptor(each))
	}
	conn, err := dbus.NewConn(c, o...)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := conn.Auth([]dbus.Auth{dbus.AuthAnonymous()}); err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return conn, nil
}

// quiet answers the calls that the interceptor already did.
type quiet struct{}

func (quiet) ScanoutMap(uint64, uint32, uint32, uint32, uint32, uint32) *dbus.Error { return nil }
func (quiet) UpdateMap(int32, int32, int32, int32) *dbus.Error                      { return nil }
func (quiet) Scanout(uint32, uint32, uint32, uint32, []byte) *dbus.Error            { return nil }
func (quiet) Update(int32, int32, int32, int32, uint32, uint32, []byte) *dbus.Error { return nil }
func (quiet) Disable() *dbus.Error                                                  { return nil }
func (quiet) MouseSet(int32, int32, int32) *dbus.Error                              { return nil }
func (quiet) CursorDefine(int32, int32, int32, int32, []byte) *dbus.Error           { return nil }

type props struct{}

func (props) GetAll(name string) (map[string]dbus.Variant, *dbus.Error) {
	if name == listenerName {
		return map[string]dbus.Variant{"Interfaces": dbus.MakeVariant([]string{mapName})}, nil
	}
	return map[string]dbus.Variant{}, nil
}

func (p props) Get(name, prop string) (dbus.Variant, *dbus.Error) {
	all, _ := p.GetAll(name)
	if v, ok := all[prop]; ok {
		return v, nil
	}
	return dbus.Variant{}, dbus.MakeFailedError(errors.New("no such property"))
}

func (l *Link) watch(pid uint32, to Picture) error {
	mine, info, err := pair(pid)
	if err != nil {
		return err
	}
	each := func(m *dbus.Message) {
		if m.Type != dbus.TypeMethodCall {
			return
		}
		member, _ := m.Headers[dbus.FieldMember].Value().(string)
		switch b := m.Body; member {
		case "ScanoutMap":
			if len(b) == 6 {
				to.Show(Frame{Section: windows.Handle(b[0].(uint64)), Offset: b[1].(uint32), Width: int(b[2].(uint32)), Height: int(b[3].(uint32)), Stride: int(b[4].(uint32))})
			}
		case "UpdateMap":
			if len(b) == 4 {
				to.Update(int(b[0].(int32)), int(b[1].(int32)), int(b[2].(int32)), int(b[3].(int32)))
			}
		case "Scanout":
			if len(b) == 5 {
				to.Copy(0, 0, int(b[0].(uint32)), int(b[1].(uint32)), int(b[2].(uint32)), b[4].([]byte), true)
			}
		case "Update":
			if len(b) == 7 {
				to.Copy(int(b[0].(int32)), int(b[1].(int32)), int(b[2].(int32)), int(b[3].(int32)), int(b[4].(uint32)), b[6].([]byte), false)
			}
		}
	}
	// QEMU accepts the listener only after it answered the call.
	call := l.main.Object("", consolePath).Go("org.qemu.Display1.Console.RegisterListener", 0, make(chan *dbus.Call, 1), info)
	select {
	case <-call.Done:
		if call.Err != nil {
			mine.Close()
			return call.Err
		}
	case <-time.After(10 * time.Second):
		mine.Close()
		return errors.New("the machine did not answer")
	}
	conn, err := dbus.NewConn(mine, dbus.WithIncomingInterceptor(each))
	if err != nil {
		mine.Close()
		return err
	}
	for name, v := range map[string]any{listenerName: quiet{}, mapName: quiet{}, "org.freedesktop.DBus.Properties": props{}} {
		if err := conn.Export(v, listenerPath, name); err != nil {
			conn.Close()
			return err
		}
	}
	_ = mine.SetDeadline(time.Now().Add(10 * time.Second))
	if err := conn.Auth([]dbus.Auth{dbus.AuthAnonymous()}); err != nil {
		conn.Close()
		return err
	}
	_ = mine.SetDeadline(time.Time{})
	l.listen = conn
	go func() {
		<-conn.Context().Done()
		l.Close()
	}()
	return nil
}

// Fit asks the machine for a picture of this size and speed. Its system does
// that when it has a driver for the screen of QEMU.
func (l *Link) Fit(width, height, dpi int, hertz float64) error {
	mm := func(px int) uint16 { return uint16(float64(px) * 25.4 / float64(max(dpi, 48))) }
	info := map[string]dbus.Variant{
		"width": dbus.MakeVariant(uint32(width)), "height": dbus.MakeVariant(uint32(height)),
		"width_mm": dbus.MakeVariant(mm(width)), "height_mm": dbus.MakeVariant(mm(height)),
		"refresh_rate": dbus.MakeVariant(uint32(hertz * 1000)),
	}
	console := l.main.Object("", consolePath)
	if console.Call("org.qemu.Display1.UIInfo.Apply", 0, info).Err == nil {
		return nil
	}
	// Before QEMU 11 the speed could not be told.
	return console.Call("org.qemu.Display1.Console.SetUIInfo", 0, mm(width), mm(height), int32(0), int32(0), uint32(width), uint32(height)).Err
}

// Gone closes when the machine stopped or the link broke.
func (l *Link) Gone() <-chan struct{} { return l.gone }

func (l *Link) Close() {
	l.once.Do(func() {
		close(l.gone)
		if l.listen != nil {
			l.listen.Close()
		}
		if l.main != nil {
			l.main.Close()
		}
	})
}
