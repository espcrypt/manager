package away

/*
#cgo LDFLAGS: -framework CoreFoundation -framework CoreGraphics -framework IOKit
#include <CoreFoundation/CoreFoundation.h>
#include <CoreGraphics/CoreGraphics.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOMessage.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <dispatch/dispatch.h>

extern void espcryptAwaySleep(void);

static double espcryptIdleSeconds(void) {
	return CGEventSourceSecondsSinceLastEventType(kCGEventSourceStateCombinedSessionState, (CGEventType)~0u);
}

// 1 locked, 0 not locked, -1 unknown (no session with a screen).
static int espcryptScreenLocked(void) {
	CFDictionaryRef d = CGSessionCopyCurrentDictionary();
	if (d == NULL) return -1;
	int locked = 0;
	CFTypeRef v = CFDictionaryGetValue(d, CFSTR("CGSSessionScreenIsLocked"));
	if (v != NULL && CFGetTypeID(v) == CFBooleanGetTypeID()) locked = CFBooleanGetValue((CFBooleanRef)v) ? 1 : 0;
	// Another user is at the screen now.
	CFTypeRef c = CFDictionaryGetValue(d, kCGSessionOnConsoleKey);
	if (c != NULL && CFGetTypeID(c) == CFBooleanGetTypeID() && !CFBooleanGetValue((CFBooleanRef)c)) locked = 1;
	CFRelease(d);
	return locked;
}

static io_connect_t espcryptPower;

static void espcryptPowerChanged(void *context, io_service_t service, natural_t kind, void *argument) {
	if (kind == kIOMessageSystemWillSleep) espcryptAwaySleep();
	// Without this answer the Mac waits half a minute before it sleeps.
	if (kind == kIOMessageSystemWillSleep || kind == kIOMessageCanSystemSleep) IOAllowPowerChange(espcryptPower, (long)argument);
}

static void espcryptWatchSleep(void) {
	IONotificationPortRef port = NULL;
	io_object_t notifier = 0;
	espcryptPower = IORegisterForSystemPower(NULL, &port, espcryptPowerChanged, &notifier);
	if (espcryptPower == 0) return;
	IONotificationPortSetDispatchQueue(port, dispatch_queue_create("espcrypt.sleep", DISPATCH_QUEUE_SERIAL));
}
*/
import "C"

import (
	"sync"
	"time"
)

var sleeping struct {
	sync.Mutex
	once sync.Once
	f    func()
}

//export espcryptAwaySleep
func espcryptAwaySleep() {
	sleeping.Lock()
	f := sleeping.f
	sleeping.Unlock()
	if f != nil {
		f()
	}
}

func onSleep(f func()) (stop func()) {
	set := func(f func()) {
		sleeping.Lock()
		sleeping.f = f
		sleeping.Unlock()
	}
	set(f)
	sleeping.once.Do(func() { C.espcryptWatchSleep() })
	return func() { set(nil) }
}

func idleTime() (time.Duration, bool) {
	s := float64(C.espcryptIdleSeconds())
	return time.Duration(s * float64(time.Second)), s >= 0
}

func screenLocked() (locked, known bool) {
	n := C.espcryptScreenLocked()
	return n == 1, n >= 0
}
