//go:build darwin

package desktop

/*
#cgo CFLAGS: -x objective-c
#cgo LDFLAGS: -framework Foundation
void espcryptTrayStartOnMain(void);
*/
import "C"

import "fyne.io/systray"

const isWindows = false

// Wails owns the AppKit event loop on macOS, so the menu bar icon uses the
// external-loop mode and is created on the main thread.
var trayStart, trayEnd func()

func (a tray) start() {
	trayStart, trayEnd = systray.RunWithExternalLoop(a.ready, nil)
	C.espcryptTrayStartOnMain()
}

//export espcryptTrayStart
func espcryptTrayStart() {
	if trayStart != nil {
		trayStart()
	}
}

func (a tray) stop() {
	if trayEnd != nil {
		trayEnd()
	}
}
