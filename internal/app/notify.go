package app

import (
	"fmt"
	"sync/atomic"
	"time"

	"espcrypt/internal/front"
)

var notifySeq atomic.Int64

func (a *App) initNotifications() {
	if err := front.Notifications(a.ShowWindow); err != nil {
		a.logf("debug", "Notifications unavailable: %v", err)
		return
	}
	if front.NotificationsAllowed() {
		a.logf("info", "Notifications enabled")
	} else {
		a.logf("warn", "Notifications are not allowed (enable them in System Settings > Notifications)")
	}
	a.notifyReady.Store(true)
}

func (a *App) NotificationsStatus() string {
	if !a.notifyReady.Load() {
		return "unavailable"
	}
	if !front.NotificationsAllowed() {
		return "not allowed"
	}
	return "allowed"
}

func (a *App) TestNotification() error {
	if a.NotificationsStatus() != "allowed" {
		return fmt.Errorf("notifications are %s — allow them in your system settings", a.NotificationsStatus())
	}
	a.notifyForce("espvault connected", "Click to manage your encrypted vaults.", "dashboard")
	return nil
}

func (a *App) notifyForce(title, body, page string) {
	if !a.notifyReady.Load() {
		return
	}
	id := fmt.Sprintf("phm-%d-%d", time.Now().Unix(), notifySeq.Add(1))
	if err := front.Notify(id, title, body, page); err != nil {
		a.logf("warn", "Notification failed: %v", err)
	} else {
		a.logf("debug", "Notification shown: %s", title)
	}
}

func (a *App) ShowWindow(page string) {
	front.Show()
	if page != "" {
		front.Emit("app:navigate", page)
	}
}

func (a *App) QuitApp() { front.Quit() }
