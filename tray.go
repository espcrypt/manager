package main

import (
	_ "embed"
	"time"

	"fyne.io/systray"
)

//go:embed build/windows/icon.ico
var trayIconICO []byte

//go:embed build/trayicon.png
var trayIconPNG []byte

// trayReady builds the menu of the tray icon (Windows, Linux) or menu bar
// icon (macOS), so espcrypt stays reachable while it runs without a window.
func (a *App) trayReady() {
	if isWindows {
		systray.SetIcon(trayIconICO)
	} else {
		systray.SetIcon(trayIconPNG)
	}
	systray.SetTooltip("espcrypt")
	if isWindows {
		// A click opens the window; right-click shows the menu. On macOS a
		// click on a menu bar icon shows the menu, as users expect there.
		systray.SetOnTapped(func() { a.ShowWindow("") })
	}

	open := systray.AddMenuItem("Open espcrypt", "Show the espcrypt window")
	systray.AddSeparator()
	state := systray.AddMenuItem("No espvault connected", "")
	state.Disable()
	lock := systray.AddMenuItem("Lock espvault", "Lock the espvault and close its open vaults")
	lock.Hide()
	slots := systray.AddMenuItem("Slots", "Show the slots on the espvault")
	systray.AddSeparator()
	quit := systray.AddMenuItem("Quit espcrypt", "Stop espcrypt; espvault keeps typing passwords on its own")

	go func() {
		for {
			select {
			case <-open.ClickedCh:
				a.ShowWindow("")
			case <-slots.ClickedCh:
				a.ShowWindow("slots")
			case <-lock.ClickedCh:
				if err := a.Logout(); err != nil {
					a.logf("error", "Could not lock the espvault: %v", err)
				}
			case <-quit.ClickedCh:
				a.QuitApp()
				return
			}
		}
	}()

	go func() {
		last := ""
		for {
			st := a.GetStatus()
			text := "No espvault connected"
			unlocked := false
			if st.Connected {
				switch {
				case st.PIN.Verified:
					text, unlocked = "espvault connected · unlocked", true
				case st.PIN.NotInitialized:
					text = "espvault connected · no passphrase"
				default:
					text = "espvault connected · locked"
				}
			}
			if text != last {
				last = text
				state.SetTitle(text)
				if unlocked {
					lock.Show()
				} else {
					lock.Hide()
				}
			}
			time.Sleep(3 * time.Second)
		}
	}()
}
