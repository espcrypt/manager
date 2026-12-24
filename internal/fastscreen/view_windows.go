package fastscreen

import (
	"errors"
	"image"
	"os"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	kernelbs = windows.NewLazySystemDLL("kernelbase.dll")

	registerClass   = user32.NewProc("RegisterClassExW")
	createWindow    = user32.NewProc("CreateWindowExW")
	destroyWindow   = user32.NewProc("DestroyWindow")
	defWindowProc   = user32.NewProc("DefWindowProcW")
	getMessage      = user32.NewProc("GetMessageW")
	dispatchMessage = user32.NewProc("DispatchMessageW")
	postMessage     = user32.NewProc("PostMessageW")
	postQuit        = user32.NewProc("PostQuitMessage")
	setLayered      = user32.NewProc("SetLayeredWindowAttributes")
	setWindowPos    = user32.NewProc("SetWindowPos")
	setWindowRgn    = user32.NewProc("SetWindowRgn")
	getDC           = user32.NewProc("GetDC")
	releaseDC       = user32.NewProc("ReleaseDC")
	beginPaint      = user32.NewProc("BeginPaint")
	endPaint        = user32.NewProc("EndPaint")
	getClass        = user32.NewProc("GetClassNameW")
	monitorFrom     = user32.NewProc("MonitorFromWindow")
	getMonitorInfo  = user32.NewProc("GetMonitorInfoW")
	displaySettings = user32.NewProc("EnumDisplaySettingsW")
	createDC        = gdi32.NewProc("CreateCompatibleDC")
	deleteDC        = gdi32.NewProc("DeleteDC")
	createSection   = gdi32.NewProc("CreateDIBSection")
	selectObject    = gdi32.NewProc("SelectObject")
	deleteObject    = gdi32.NewProc("DeleteObject")
	bitBlt          = gdi32.NewProc("BitBlt")
	patBlt          = gdi32.NewProc("PatBlt")
	stretchBlt      = gdi32.NewProc("StretchBlt")
	stretchMode     = gdi32.NewProc("SetStretchBltMode")
	brushOrigin     = gdi32.NewProc("SetBrushOrgEx")
	rectRegion      = gdi32.NewProc("CreateRectRgn")
	roundRegion     = gdi32.NewProc("CreateRoundRectRgn")
	combineRegion   = gdi32.NewProc("CombineRgn")
	compareObjects  = kernelbs.NewProc("CompareObjectHandles")
	viewClass       = windows.StringToUTF16Ptr("espcryptPicture")
	registerOnce    sync.Once
	views           sync.Map // window to *View
)

const (
	msgPaint = 0x8000 + iota
	msgPlace
	msgStop
)

// View is the picture as a window over a part of the window with the page. The
// mouse goes through it: the page keeps doing the mouse, the keys and the cursor.
type View struct {
	parent, window windows.HWND

	mu     sync.Mutex
	place  image.Rectangle // in the window with the page
	hole   image.Rectangle // where the page shows through
	round  int
	shot   *surface
	from   *shared
	kept   []*shared // the last ones: a machine goes back and forth between two
	dirty  image.Rectangle
	asked  bool
	closed bool
}

// surface is the picture as it is on the screen.
type surface struct {
	size            image.Point
	dc, bitmap, old uintptr
	bits            []byte
}

// shared is the picture in the memory of the machine.
type shared struct {
	Frame
	view uintptr
	bits []byte
}

func open(f Frame) (*shared, error) {
	if f.Width < 1 || f.Height < 1 || f.Width > 16384 || f.Height > 16384 || f.Stride < f.Width*4 || f.Stride > 1<<20 {
		return nil, errors.New("this picture cannot be shown")
	}
	size := f.Stride * f.Height
	at, err := windows.MapViewOfFile(f.Section, windows.FILE_MAP_READ, 0, 0, uintptr(f.Offset)+uintptr(size))
	if err != nil {
		return nil, err
	}
	return &shared{Frame: f, view: at, bits: unsafe.Slice((*byte)(unsafe.Add(unsafe.Pointer(nil), at)), int(f.Offset)+size)[f.Offset:]}, nil
}

func (s *shared) free() {
	_ = windows.UnmapViewOfFile(s.view)
	_ = windows.CloseHandle(s.Section)
}

type bitmapInfo struct {
	Size                   uint32
	Width, Height          int32
	Planes, BitCount       uint16
	Compression, SizeImage uint32
	XPels, YPels           int32
	Used, Important        uint32
	Colors                 [4]byte
}

func newSurface(w, h int) (*surface, error) {
	s := &surface{size: image.Pt(w, h)}
	info := bitmapInfo{Size: 40, Width: int32(w), Height: -int32(h), Planes: 1, BitCount: 32}
	var bits unsafe.Pointer
	s.dc, _, _ = createDC.Call(0)
	s.bitmap, _, _ = createSection.Call(s.dc, uintptr(unsafe.Pointer(&info)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if s.dc == 0 || s.bitmap == 0 {
		s.free()
		return nil, errors.New("there is no room for the picture")
	}
	s.old, _, _ = selectObject.Call(s.dc, s.bitmap)
	s.bits = unsafe.Slice((*byte)(bits), w*h*4)
	return s, nil
}

func (s *surface) free() {
	if s.bitmap != 0 {
		_, _, _ = selectObject.Call(s.dc, s.old)
		_, _, _ = deleteObject.Call(s.bitmap)
	}
	if s.dc != 0 {
		_, _, _ = deleteDC.Call(s.dc)
	}
}

// PageWindow is the window of this program that has the page.
func PageWindow() windows.HWND {
	var found windows.HWND
	pid := uint32(os.Getpid())
	_ = windows.EnumWindows(windows.NewCallback(func(h windows.HWND, _ uintptr) uintptr {
		var owner uint32
		_, _ = windows.GetWindowThreadProcessId(h, &owner)
		if owner == pid && windows.IsWindowVisible(h) {
			name := make([]uint16, 64)
			_, _, _ = getClass.Call(uintptr(h), uintptr(unsafe.Pointer(&name[0])), uintptr(len(name)))
			if windows.UTF16ToString(name) == "wailsWindow" {
				found = h
				return 0
			}
		}
		return 1
	}), nil)
	return found
}

// Hertz is how fast the monitor with this window is.
func Hertz(h windows.HWND) float64 {
	monitor, _, _ := monitorFrom.Call(uintptr(h), 2)
	var info struct {
		Size       uint32
		Rect, Work [4]int32
		Flags      uint32
		Device     [32]uint16
	}
	info.Size = uint32(unsafe.Sizeof(info))
	if ok, _, _ := getMonitorInfo.Call(monitor, uintptr(unsafe.Pointer(&info))); ok == 0 {
		return 60
	}
	var mode struct { // DEVMODEW
		_     [34]uint16
		Size  uint16
		_     [57]uint16
		Hertz uint32
		_     [32]byte
	}
	mode.Size = uint16(unsafe.Sizeof(mode))
	if ok, _, _ := displaySettings.Call(uintptr(unsafe.Pointer(&info.Device[0])), ^uintptr(0), uintptr(unsafe.Pointer(&mode))); ok == 0 || mode.Hertz < 24 {
		return 60
	}
	return float64(mode.Hertz)
}

func NewView(parent windows.HWND) (*View, error) {
	if parent == 0 {
		return nil, errors.New("there is no window")
	}
	registerOnce.Do(func() {
		class := struct {
			Size, Style                        uint32
			Proc                               uintptr
			ClassExtra, WindowExtra            int32
			Instance, Icon, Cursor, Background uintptr
			Menu, Name                         *uint16
			SmallIcon                          uintptr
		}{Proc: windows.NewCallback(viewProc), Name: viewClass}
		class.Size = uint32(unsafe.Sizeof(class))
		_, _, _ = registerClass.Call(uintptr(unsafe.Pointer(&class)))
	})
	v := &View{parent: parent}
	ready := make(chan error)
	go v.run(ready)
	return v, <-ready
}

const (
	styleChild   = 0x40000000 | 0x04000000 // WS_CHILD, WS_CLIPSIBLINGS
	styleThrough = 0x00080000 | 0x00000020 | 0x08000000 | 0x00000004
)

func (v *View) run(ready chan<- error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	h, _, err := createWindow.Call(styleThrough, uintptr(unsafe.Pointer(viewClass)), 0, styleChild, 0, 0, 1, 1, uintptr(v.parent), 0, 0, 0)
	if h == 0 {
		ready <- err
		return
	}
	v.window = windows.HWND(h)
	_, _, _ = setLayered.Call(h, 0, 255, 2)
	views.Store(h, v)
	ready <- nil
	var msg struct {
		Window  uintptr
		Message uint32
		_       uint32
		W, L    uintptr
		Time    uint32
		X, Y    int32
		_       uint32
	}
	for {
		if r, _, _ := getMessage.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0); int32(r) <= 0 {
			break
		}
		_, _, _ = dispatchMessage.Call(uintptr(unsafe.Pointer(&msg)))
	}
	views.Delete(h)
	v.mu.Lock()
	defer v.mu.Unlock()
	v.closed = true
	for _, s := range v.kept {
		s.free()
	}
	if v.shot != nil {
		v.shot.free()
	}
	v.kept, v.shot, v.from = nil, nil, nil
}

func viewProc(h, msg, w, l uintptr) uintptr {
	if x, ok := views.Load(h); ok {
		v := x.(*View)
		switch msg {
		case msgPaint:
			v.paint()
			return 0
		case msgPlace:
			v.move()
			return 0
		case msgStop:
			_, _, _ = destroyWindow.Call(h)
			return 0
		case 0x000F: // WM_PAINT
			var p [80]byte // PAINTSTRUCT
			_, _, _ = beginPaint.Call(h, uintptr(unsafe.Pointer(&p[0])))
			_, _, _ = endPaint.Call(h, uintptr(unsafe.Pointer(&p[0])))
			v.mu.Lock()
			v.dirty = image.Rect(0, 0, 1<<20, 1<<20)
			v.mu.Unlock()
			v.paint()
			return 0
		case 0x0014: // WM_ERASEBKGND
			return 1
		}
	}
	if msg == 0x0002 { // WM_DESTROY
		_, _, _ = postQuit.Call(0)
		return 0
	}
	r, _, _ := defWindowProc.Call(h, msg, w, l)
	return r
}

func (v *View) post(msg uintptr) { _, _, _ = postMessage.Call(uintptr(v.window), msg, 0, 0) }

// Place puts the picture somewhere in the window, in real pixels.
func (v *View) Place(at image.Rectangle) {
	v.mu.Lock()
	v.place = at
	v.mu.Unlock()
	v.post(msgPlace)
}

// Hole shows the page through the picture there; an empty one closes it.
func (v *View) Hole(at image.Rectangle, round int) {
	v.mu.Lock()
	v.hole, v.round = at, round
	v.mu.Unlock()
	v.post(msgPlace)
}

func (v *View) Close() { v.post(msgStop) }

func (v *View) move() {
	v.mu.Lock()
	at, hole, round, show := v.place, v.hole.Sub(v.place.Min), v.round, v.shot != nil && !v.place.Empty()
	empty := v.hole.Empty()
	v.dirty = image.Rect(0, 0, 1<<20, 1<<20)
	v.mu.Unlock()
	h := uintptr(v.window)
	region := uintptr(0)
	if !empty {
		region, _, _ = rectRegion.Call(0, 0, uintptr(at.Dx()), uintptr(at.Dy()))
		out, _, _ := roundRegion.Call(uintptr(hole.Min.X), uintptr(hole.Min.Y), uintptr(hole.Max.X+1), uintptr(hole.Max.Y+1), uintptr(round*2), uintptr(round*2))
		_, _, _ = combineRegion.Call(region, region, out, 4)
		_, _, _ = deleteObject.Call(out)
	}
	_, _, _ = setWindowRgn.Call(h, region, 1)
	flags := uintptr(0x0010 | 0x0080) // no activation, hide
	if show {
		flags = 0x0010 | 0x0040
	}
	_, _, _ = setWindowPos.Call(h, 0, uintptr(at.Min.X), uintptr(at.Min.Y), uintptr(at.Dx()), uintptr(at.Dy()), flags)
	v.paint()
}

func (v *View) touch(r image.Rectangle) {
	v.dirty = v.dirty.Union(r)
	if !v.asked {
		v.asked = true
		v.post(msgPaint)
	}
}

func sameSection(a, b windows.Handle) bool {
	r, _, _ := compareObjects.Call(uintptr(a), uintptr(b))
	return r != 0
}

// resize makes room for a picture of this size.
func (v *View) resize(w, h int) bool {
	if v.shot != nil && v.shot.size == image.Pt(w, h) {
		return true
	}
	s, err := newSurface(w, h)
	if err != nil {
		return false
	}
	if v.shot != nil {
		v.shot.free()
	} else {
		v.post(msgPlace)
	}
	v.shot = s
	return true
}

func (v *View) Show(f Frame) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.from = nil
	for _, s := range v.kept {
		if s.Width == f.Width && s.Height == f.Height && s.Stride == f.Stride && s.Offset == f.Offset && sameSection(s.Section, f.Section) {
			_ = windows.CloseHandle(f.Section)
			v.from = s
			break
		}
	}
	if v.from == nil {
		s, err := open(f)
		if err != nil || v.closed {
			_ = windows.CloseHandle(f.Section)
			return
		}
		if len(v.kept) == 4 {
			v.kept[0].free()
			v.kept = v.kept[1:]
		}
		v.kept = append(v.kept, s)
		v.from = s
	}
	if v.resize(f.Width, f.Height) {
		v.touch(image.Rect(0, 0, f.Width, f.Height))
	}
}

func (v *View) Update(x, y, w, h int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.from != nil && !v.closed {
		v.touch(image.Rect(x, y, x+w, y+h))
	}
}

func (v *View) Copy(x, y, w, h, stride int, data []byte, whole bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed || w < 1 || h < 1 || w > 16384 || h > 16384 || x < 0 || y < 0 || stride < w*4 || len(data) < stride*(h-1)+w*4 {
		return
	}
	if whole {
		v.from = nil
		if !v.resize(w, h) {
			return
		}
	}
	if v.from != nil || v.shot == nil || x+w > v.shot.size.X || y+h > v.shot.size.Y {
		return
	}
	for i := range h {
		copy(v.shot.bits[((y+i)*v.shot.size.X+x)*4:], data[i*stride:i*stride+w*4])
	}
	v.touch(image.Rect(x, y, x+w, y+h))
}

// fit is where a picture of this size goes, as the page does it with its own.
func fit(place image.Point, w, h int) image.Rectangle {
	if place.X == w && place.Y == h {
		return image.Rect(0, 0, w, h)
	}
	tw, th := place.X, h*place.X/w
	if th > place.Y {
		tw, th = w*place.Y/h, place.Y
	}
	x, y := (place.X-tw)/2, (place.Y-th)/2
	return image.Rect(x, y, x+tw, y+th)
}

func (v *View) paint() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.asked = false
	s, size := v.shot, v.place.Size()
	r := v.dirty
	v.dirty = image.Rectangle{}
	if s == nil || size.X < 1 || size.Y < 1 || r.Empty() {
		return
	}
	all := image.Rectangle{Max: s.size}
	whole := !r.In(all) || r == all
	r = r.Intersect(all)
	if from := v.from; from != nil && from.Width == s.size.X && from.Height == s.size.Y {
		for y := r.Min.Y; y < r.Max.Y; y++ {
			copy(s.bits[(y*s.size.X+r.Min.X)*4:(y*s.size.X+r.Max.X)*4], from.bits[y*from.Stride+r.Min.X*4:])
		}
	}
	h := uintptr(v.window)
	dc, _, _ := getDC.Call(h)
	if dc == 0 {
		return
	}
	defer releaseDC.Call(h, dc)
	const copyPixels = 0x00CC0020
	to := fit(size, s.size.X, s.size.Y)
	if to.Dx() == s.size.X && to.Dy() == s.size.Y {
		_, _, _ = bitBlt.Call(dc, uintptr(to.Min.X+r.Min.X), uintptr(to.Min.Y+r.Min.Y), uintptr(r.Dx()), uintptr(r.Dy()), s.dc, uintptr(r.Min.X), uintptr(r.Min.Y), copyPixels)
	} else {
		_, _, _ = stretchMode.Call(dc, 4)
		_, _, _ = brushOrigin.Call(dc, 0, 0, 0)
		_, _, _ = stretchBlt.Call(dc, uintptr(to.Min.X), uintptr(to.Min.Y), uintptr(to.Dx()), uintptr(to.Dy()), s.dc, 0, 0, uintptr(s.size.X), uintptr(s.size.Y), copyPixels)
	}
	if whole {
		for _, b := range []image.Rectangle{image.Rect(0, 0, size.X, to.Min.Y), image.Rect(0, to.Max.Y, size.X, size.Y), image.Rect(0, to.Min.Y, to.Min.X, to.Max.Y), image.Rect(to.Max.X, to.Min.Y, size.X, to.Max.Y)} {
			if !b.Empty() {
				_, _, _ = patBlt.Call(dc, uintptr(b.Min.X), uintptr(b.Min.Y), uintptr(b.Dx()), uintptr(b.Dy()), 0x00000042)
			}
		}
	}
}
