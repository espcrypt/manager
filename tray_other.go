//go:build !darwin

package main

import (
	goruntime "runtime"

	"fyne.io/systray"
)

const isWindows = goruntime.GOOS == "windows"

// startTray runs the tray icon on its own locked OS thread: on Windows the
// icon's hidden window and its message loop must share one thread.
func (a *App) startTray() {
	go func() {
		goruntime.LockOSThread()
		systray.Run(a.trayReady, nil)
	}()
}

func (a *App) stopTray() { systray.Quit() }
