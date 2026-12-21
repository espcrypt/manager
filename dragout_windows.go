package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"espcrypt/internal/server"
)

// Dragging files out of the window: the browser starts a native OLE drag that
// carries the files as CF_HDROP. They point at placeholders in a temp folder;
// only when the mouse is released over another program are the real files
// fetched from the server into those places, so hovering costs nothing. A
// release over our own window cancels the drag and the page does a move or
// copy on the server instead.

var (
	ole32    = syscall.NewLazyDLL("ole32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")
	user32   = syscall.NewLazyDLL("user32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")

	procOleInitialize      = ole32.NewProc("OleInitialize")
	procOleUninitialize    = ole32.NewProc("OleUninitialize")
	procDoDragDrop         = ole32.NewProc("DoDragDrop")
	procSHCreateDataObject = shell32.NewProc("SHCreateDataObject")
	procGetAsyncKeyState   = user32.NewProc("GetAsyncKeyState")
	procGetCursorPos       = user32.NewProc("GetCursorPos")
	procWindowFromPoint    = user32.NewProc("WindowFromPoint")
	procGetAncestor        = user32.NewProc("GetAncestor")
	procGetWindowThreadPID = user32.NewProc("GetWindowThreadProcessId")
	procGetForegroundWnd   = user32.NewProc("GetForegroundWindow")
	procAttachThreadInput  = user32.NewProc("AttachThreadInput")
	procGetCurrentThreadID = kernel32.NewProc("GetCurrentThreadId")
	procGlobalAlloc        = kernel32.NewProc("GlobalAlloc")
	procGlobalLock         = kernel32.NewProc("GlobalLock")
	procGlobalUnlock       = kernel32.NewProc("GlobalUnlock")
)

const (
	sOK                  = 0
	eNoInterface         = 0x80004002
	dragdropSDrop        = 0x00040100
	dragdropSCancel      = 0x00040101
	dragdropSUseDefault  = 0x00040102
	dropEffectCopy       = 1
	cfHDROP              = 15
	tymedHGlobal         = 1
	dvaspectContent      = 1
	gmemMoveableZeroInit = 0x0042
	vkLButton            = 0x01
	vkControl            = 0x11
	gaRoot               = 2
)

var (
	iidIUnknown    = syscall.GUID{Data1: 0x00000000, Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
	iidIDropSource = syscall.GUID{Data1: 0x00000121, Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
	iidIDataObject = syscall.GUID{Data1: 0x0000010e, Data4: [8]byte{0xC0, 0, 0, 0, 0, 0, 0, 0x46}}
)

type DragResult struct {
	Inside bool   `json:"inside"`
	Copy   bool   `json:"copy"`
	Done   bool   `json:"done"`
	Error  string `json:"error"`
}

type dropSource struct{ vtbl *[5]uintptr }

type dragState struct {
	release func() error // fetches the real files; runs on the drop
	inside  bool
	dropped bool
	copy    bool
	err     error
}

var (
	dragMu     sync.Mutex
	dragNow    *dragState
	sourceOnce sync.Once
	theSource  *dropSource
)

func keyDown(vk uintptr) bool {
	r, _, _ := procGetAsyncKeyState.Call(vk)
	return r&0x8000 != 0
}

func cursorOverUs() bool {
	var pt struct{ X, Y int32 }
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	h, _, _ := procWindowFromPoint.Call(uintptr(*(*uint64)(unsafe.Pointer(&pt))))
	if h == 0 {
		return false
	}
	root, _, _ := procGetAncestor.Call(h, gaRoot)
	var pid uint32
	procGetWindowThreadPID.Call(root, uintptr(unsafe.Pointer(&pid)))
	return int(pid) == os.Getpid()
}

func source() *dropSource {
	sourceOnce.Do(func() {
		vt := &[5]uintptr{
			syscall.NewCallback(func(this, riid, ppv uintptr) uintptr {
				g := (*syscall.GUID)(unsafe.Pointer(riid))
				if *g == iidIUnknown || *g == iidIDropSource {
					*(*uintptr)(unsafe.Pointer(ppv)) = this
					return sOK
				}
				*(*uintptr)(unsafe.Pointer(ppv)) = 0
				return eNoInterface
			}),
			syscall.NewCallback(func(this uintptr) uintptr { return 1 }),
			syscall.NewCallback(func(this uintptr) uintptr { return 1 }),
			syscall.NewCallback(func(this, escape, keys uintptr) uintptr {
				d := dragNow
				if escape != 0 || d == nil {
					return dragdropSCancel
				}
				if keys&1 != 0 && keyDown(vkLButton) {
					return sOK
				}
				if cursorOverUs() {
					d.inside, d.copy = true, keyDown(vkControl)
					return dragdropSCancel
				}
				if d.err = d.release(); d.err != nil {
					return dragdropSCancel
				}
				d.dropped = true
				return dragdropSDrop
			}),
			syscall.NewCallback(func(this, effect uintptr) uintptr { return dragdropSUseDefault }),
		}
		theSource = &dropSource{vtbl: vt}
	})
	return theSource
}

func hdrop(paths []string) (uintptr, error) {
	var w []uint16
	for _, p := range paths {
		u, err := syscall.UTF16FromString(p)
		if err != nil {
			return 0, err
		}
		w = append(w, u...)
	}
	w = append(w, 0)
	const head = 20 // DROPFILES: pFiles, pt.x, pt.y, fNC, fWide
	size := head + len(w)*2
	h, _, err := procGlobalAlloc.Call(gmemMoveableZeroInit, uintptr(size))
	if h == 0 {
		return 0, err
	}
	p, _, err := procGlobalLock.Call(h)
	if p == 0 {
		return 0, err
	}
	buf := unsafe.Slice((*byte)(unsafe.Pointer(p)), size)
	*(*uint32)(unsafe.Pointer(&buf[0])) = head
	*(*uint32)(unsafe.Pointer(&buf[16])) = 1
	copy(buf[head:], unsafe.Slice((*byte)(unsafe.Pointer(&w[0])), len(w)*2))
	procGlobalUnlock.Call(h)
	return h, nil
}

type formatEtc struct {
	cf     uint16
	ptd    uintptr
	aspect uint32
	index  int32
	tymed  uint32
}

type stgMedium struct {
	tymed   uint32
	hGlobal uintptr
	release uintptr
}

func comCall(obj uintptr, slot int, args ...uintptr) uintptr {
	vtbl := *(*uintptr)(unsafe.Pointer(obj))
	fn := *(*uintptr)(unsafe.Pointer(vtbl + uintptr(slot)*unsafe.Sizeof(uintptr(0))))
	r, _, _ := syscall.SyscallN(fn, append([]uintptr{obj}, args...)...)
	return r
}

func dragOutTemp() string { return filepath.Join(os.TempDir(), "espcrypt-drag") }

func cleanDragTemp() {
	list, _ := os.ReadDir(dragOutTemp())
	for _, e := range list {
		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > 2*time.Hour {
			_ = os.RemoveAll(filepath.Join(dragOutTemp(), e.Name()))
		}
	}
}

// DragOutFiles runs a native drag of server files. The mouse button must still
// be down: the page calls it from dragstart after cancelling the HTML drag.
func (a *App) DragOutFiles(place string, paths []string) (DragResult, error) {
	if len(paths) == 0 {
		return DragResult{}, errors.New("nothing is selected")
	}
	m := a.servers()
	fs, err := m.Place(place)
	if err != nil {
		return DragResult{}, err
	}
	cleanDragTemp()
	dir := filepath.Join(dragOutTemp(), strconv.FormatInt(time.Now().UnixNano(), 36))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return DragResult{}, err
	}
	var locals []string
	for _, p := range paths {
		_, name := fs.Split(p)
		local := filepath.Join(dir, server.LocalFS{}.SafeName(name))
		e, err := fs.Stat(a.ctxOrBg(), p)
		if err != nil {
			_ = os.RemoveAll(dir)
			return DragResult{}, err
		}
		if e.Dir {
			err = os.Mkdir(local, 0o700)
		} else {
			err = os.WriteFile(local, nil, 0o600)
		}
		if err != nil {
			_ = os.RemoveAll(dir)
			return DragResult{}, err
		}
		locals = append(locals, local)
	}
	state := &dragState{release: func() error {
		t, err := m.StartTransfer(server.TransferRequest{Kind: "copy", From: place, Paths: paths, To: server.LocalPlace, Dir: dir, Policy: server.PolicyReplace})
		if err != nil {
			return err
		}
		t, err = m.WaitTransfer(a.ctxOrBg(), t.ID)
		if err != nil {
			return err
		}
		if t.State != server.TransferDone {
			if len(t.Errors) > 0 {
				return errors.New(t.Errors[0])
			}
			return errors.New("the files could not be fetched")
		}
		return nil
	}}

	dragMu.Lock()
	defer dragMu.Unlock()
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		procOleInitialize.Call(0)
		defer procOleUninitialize.Call()
		// Share input state with the window thread, so the drag loop sees the
		// mouse button that was pressed in the web view.
		me, _, _ := procGetCurrentThreadID.Call()
		if fg, _, _ := procGetForegroundWnd.Call(); fg != 0 {
			var pid uint32
			ui, _, _ := procGetWindowThreadPID.Call(fg, uintptr(unsafe.Pointer(&pid)))
			if int(pid) == os.Getpid() && ui != me {
				procAttachThreadInput.Call(me, ui, 1)
				defer procAttachThreadInput.Call(me, ui, 0)
			}
		}
		var data uintptr
		if hr, _, _ := procSHCreateDataObject.Call(0, 0, 0, 0, uintptr(unsafe.Pointer(&iidIDataObject)), uintptr(unsafe.Pointer(&data))); hr != sOK || data == 0 {
			done <- errors.New("Windows could not start the drag")
			return
		}
		defer comCall(data, 2)
		h, err := hdrop(locals)
		if err != nil {
			done <- err
			return
		}
		f := formatEtc{cf: cfHDROP, aspect: dvaspectContent, index: -1, tymed: tymedHGlobal}
		s := stgMedium{tymed: tymedHGlobal, hGlobal: h}
		if hr := comCall(data, 7, uintptr(unsafe.Pointer(&f)), uintptr(unsafe.Pointer(&s)), 1); hr != sOK {
			done <- errors.New("Windows could not start the drag")
			return
		}
		dragNow = state
		var effect uint32
		src := source()
		procDoDragDrop.Call(data, uintptr(unsafe.Pointer(src)), dropEffectCopy, uintptr(unsafe.Pointer(&effect)))
		dragNow = nil
		runtime.KeepAlive(src)
		done <- nil
	}()
	ctx, cancel := context.WithTimeout(a.ctxOrBg(), 6*time.Hour)
	defer cancel()
	select {
	case err = <-done:
	case <-ctx.Done():
		err = ctx.Err()
	}
	r := DragResult{Inside: state.inside, Copy: state.copy}
	switch {
	case err != nil:
		r.Error = err.Error()
	case state.err != nil:
		r.Error = strings.TrimSpace(state.err.Error())
	case state.dropped:
		r.Done = true
	}
	if !r.Done {
		_ = os.RemoveAll(dir)
	}
	return r, nil
}
