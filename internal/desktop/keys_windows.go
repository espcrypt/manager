package desktop

import (
	"context"
	goruntime "runtime"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"

	"espcrypt/internal/fastscreen"
)

// keyGrab gives every key to the machine while its window fills the screen, also
// the ones Windows keeps for itself: the Windows key, Alt+Tab, Ctrl+Esc. Other
// remote screens do it the same way. Outside full screen nothing is caught.
type keyGrab struct {
	mu     sync.Mutex
	thread uint32
}

type keyPress struct {
	Scan int  `json:"scan"`
	Key  int  `json:"key"`
	Down bool `json:"down"`
}

var (
	user32        = windows.NewLazySystemDLL("user32.dll")
	setHook       = user32.NewProc("SetWindowsHookExW")
	unhook        = user32.NewProc("UnhookWindowsHookEx")
	nextHook      = user32.NewProc("CallNextHookEx")
	getMessage    = user32.NewProc("GetMessageW")
	postToThread  = user32.NewProc("PostThreadMessageW")
	hookProcedure = sync.OnceValue(func() uintptr { return windows.NewCallback(onKey) })
	// Only one window per process has a machine, so one of these is enough.
	hooked atomic.Pointer[catcher]
)

type catcher struct {
	window windows.HWND
	out    chan keyPress
	down   map[int]keyPress
}

func (k *keyGrab) grab(ctx context.Context, on bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !on {
		if k.thread != 0 {
			_, _, _ = postToThread.Call(uintptr(k.thread), 0x0012, 0, 0) // WM_QUIT
			k.thread = 0
		}
		return
	}
	if k.thread != 0 {
		return
	}
	ready := make(chan uint32)
	go catch(ctx, ready)
	k.thread = <-ready
}

func catch(ctx context.Context, ready chan<- uint32) {
	goruntime.LockOSThread()
	defer goruntime.UnlockOSThread()
	c := &catcher{window: fastscreen.PageWindow(), out: make(chan keyPress, 256), down: map[int]keyPress{}}
	hooked.Store(c)
	h, _, _ := setHook.Call(13, hookProcedure(), 0, 0) // WH_KEYBOARD_LL
	ready <- windows.GetCurrentThreadId()
	go func() {
		for p := range c.out {
			runtime.EventsEmit(ctx, "screen:key", p)
		}
	}()
	msg := make([]uint64, 8)
	for {
		if r, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&msg[0])), 0, 0, 0); int32(r) <= 0 {
			break
		}
	}
	if h != 0 {
		_, _, _ = unhook.Call(h)
	}
	hooked.CompareAndSwap(c, nil)
	c.release()
	close(c.out)
}

// release lifts the keys that are still down: the machine would keep them.
func (c *catcher) release() {
	for _, p := range c.down {
		p.Down = false
		c.send(p)
	}
	clear(c.down)
}

func (c *catcher) send(p keyPress) {
	select {
	case c.out <- p:
	default: // the page does not keep up; Windows drops a slow hook
	}
}

func onKey(code int, message uintptr, info *struct{ Key, Scan, Flags, Time uint32 }) uintptr {
	if c := hooked.Load(); c != nil && code == 0 && c.take(int(info.Key), int(info.Scan), info.Flags) {
		return 1
	}
	r, _, _ := nextHook.Call(0, uintptr(code), message, uintptr(unsafe.Pointer(info)))
	return r
}

func (c *catcher) take(key, scan int, flags uint32) bool {
	if windows.GetForegroundWindow() != c.window {
		c.release()
		return false
	}
	switch {
	case key == 0x14 || key == 0x90 || key == 0x91:
		return false // Caps, Num and Scroll Lock have a light on this computer too
	case key >= 0xA6 && key <= 0xB7 || key == 0xE7 || scan == 0:
		return false // sound, media and what is not a key
	case scan > 0xFF:
		return true // the Ctrl that Windows adds to AltGr
	}
	switch {
	case key == 0x13:
		scan = 0xE046 // Pause
	case key == 0x2C:
		scan = 0x54 // Print Screen
	case flags&1 != 0 && key != 0xA1:
		scan |= 0xE000
	}
	p := keyPress{Scan: scan, Key: key, Down: flags&0x80 == 0}
	if p.Down {
		c.down[scan] = p
	} else if _, ok := c.down[scan]; ok {
		delete(c.down, scan)
	} else {
		return false // it went down before the machine had the keys
	}
	c.send(p)
	return true
}
