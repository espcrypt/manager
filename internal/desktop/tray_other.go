//go:build !darwin

package desktop

import (
	goruntime "runtime"

	"fyne.io/systray"
)

const isWindows = goruntime.GOOS == "windows"

// start runs the tray icon on its own locked OS thread: on Windows the
// icon's hidden window and its message loop must share one thread.
func (a tray) start() {
	go func() {
		goruntime.LockOSThread()
		systray.Run(a.ready, nil)
	}()
}

func (a tray) stop() { systray.Quit() }
