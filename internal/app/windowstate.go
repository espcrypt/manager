package app

import "espcrypt/internal/front"

func (a *App) HideWindow() { front.Hide() }

// CloseWindow is the close button of the title bar.
func (a *App) CloseWindow() {
	if a.GetSettings().RunInBackground {
		front.Close()
	} else {
		front.Quit()
	}
}
