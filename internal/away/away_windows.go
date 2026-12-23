package away

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32           = windows.NewLazySystemDLL("user32.dll")
	kernel32         = windows.NewLazySystemDLL("kernel32.dll")
	wtsapi32         = windows.NewLazySystemDLL("wtsapi32.dll")
	powrprof         = windows.NewLazySystemDLL("powrprof.dll")
	getLastInputInfo = user32.NewProc("GetLastInputInfo")
	getTickCount     = kernel32.NewProc("GetTickCount")
	querySession     = wtsapi32.NewProc("WTSQuerySessionInformationW")
	freeMemory       = wtsapi32.NewProc("WTSFreeMemory")
	registerSuspend  = powrprof.NewProc("PowerRegisterSuspendResumeNotification")
	unregisterSusp   = powrprof.NewProc("PowerUnregisterSuspendResumeNotification")
)

func idleTime() (time.Duration, bool) {
	info := struct{ size, tick uint32 }{size: 8}
	if ok, _, _ := getLastInputInfo.Call(uintptr(unsafe.Pointer(&info))); ok == 0 {
		return 0, false
	}
	now, _, _ := getTickCount.Call()
	// Both wrap around after 49 days; their difference does not.
	return time.Duration(uint32(now)-info.tick) * time.Millisecond, true
}

// sessionInfo is the start of WTSINFOEXW.
type sessionInfo struct {
	level, _  uint32
	sessionID uint32
	state     uint32
	flags     int32
}

func screenLocked() (locked, known bool) {
	const (
		currentSession   = 0xFFFFFFFF
		sessionInfoEx    = 25
		wtsDisconnected  = 4
		sessionStateLock = 0
		sessionStateOpen = 1
	)
	var info *sessionInfo
	var size uint32
	ok, _, _ := querySession.Call(0, currentSession, sessionInfoEx, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&size)))
	if ok == 0 || info == nil {
		return false, false
	}
	defer freeMemory.Call(uintptr(unsafe.Pointer(info)))
	if uintptr(size) < unsafe.Sizeof(*info) || info.level != 1 {
		return false, false
	}
	// A remote desktop that was closed, or another user signed in.
	if info.state == wtsDisconnected {
		return true, true
	}
	switch info.flags {
	case sessionStateLock:
		return true, true
	case sessionStateOpen:
		return false, true
	}
	return false, false
}

func onSleep(f func()) (stop func()) {
	const (
		deviceNotifyCallback = 2
		apmSuspend           = 4
	)
	if registerSuspend.Find() != nil {
		return func() {}
	}
	params := &struct{ callback, context uintptr }{callback: windows.NewCallback(func(_ uintptr, kind uint32, _ uintptr) uintptr {
		if kind == apmSuspend {
			f()
		}
		return 0
	})}
	var handle uintptr
	if code, _, _ := registerSuspend.Call(deviceNotifyCallback, uintptr(unsafe.Pointer(params)), uintptr(unsafe.Pointer(&handle))); code != 0 {
		return func() {}
	}
	return func() { _, _, _ = unregisterSusp.Call(handle) }
}
