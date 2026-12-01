//go:build darwin

package main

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

func (a *App) startTray() {
	trayStart, trayEnd = systray.RunWithExternalLoop(a.trayReady, nil)
	C.espcryptTrayStartOnMain()
}

//export espcryptTrayStart
func espcryptTrayStart() {
	if trayStart != nil {
		trayStart()
	}
}

func (a *App) stopTray() {
	if trayEnd != nil {
		trayEnd()
	}
}
