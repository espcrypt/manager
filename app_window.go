package main

import (
	goruntime "runtime"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

func (a *App) HideWindow() {
	runtime.WindowHide(a.ctx)
}

// CloseWindow is the close button of the title bar.
func (a *App) CloseWindow() {
	switch {
	case !a.GetSettings().RunInBackground:
		runtime.Quit(a.ctx)
	case goruntime.GOOS == "darwin":
		runtime.Hide(a.ctx)
	default:
		runtime.WindowHide(a.ctx)
	}
}
