package main

import (
	_ "embed"
	"sync"
	"time"

	"fyne.io/systray"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"espcrypt/internal/vault"
)

//go:embed build/windows/icon.ico
var trayIconICO []byte

//go:embed build/trayicon.png
var trayIconPNG []byte

type trayList struct {
	parent *systray.MenuItem
	mu     sync.Mutex
	items  []*systray.MenuItem
	ids    []string
}

func newTrayList(title, tooltip string, size int, pick func(id string)) *trayList {
	l := &trayList{parent: systray.AddMenuItem(title, tooltip), ids: make([]string, size)}
	l.parent.Hide()
	for i := range size {
		item := l.parent.AddSubMenuItem("", "")
		item.Hide()
		l.items = append(l.items, item)
		go func() {
			for range item.ClickedCh {
				l.mu.Lock()
				id := l.ids[i]
				l.mu.Unlock()
				if id != "" {
					pick(id)
				}
			}
		}()
	}
	return l
}

func (l *trayList) set(titles, ids []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, item := range l.items {
		if i < len(ids) {
			l.ids[i] = ids[i]
			item.SetTitle(titles[i])
			item.Show()
		} else {
			l.ids[i] = ""
			item.Hide()
		}
	}
	if len(ids) == 0 {
		l.parent.Hide()
	} else {
		l.parent.Show()
	}
}

func (a *App) trayCopy(what string, err error) {
	if err != nil {
		a.logf("error", "Could not copy %s: %v", what, err)
		a.notifyForce("Could not copy "+what, err.Error(), "log")
		return
	}
	a.notifyForce(what+" copied", "The clipboard clears in 30 seconds.", "")
}

func (a *App) trayVault(id string) {
	v, err := a.vm.Get(id)
	if err != nil {
		a.logf("error", "Vault: %v", err)
		return
	}
	switch {
	case v.Mounted:
		if err := a.vm.Lock(a.ctxOrBg(), id); err != nil {
			a.logf("error", "Could not lock %s: %v", v.Name, err)
			a.notifyForce("Could not lock "+v.Name, err.Error(), "vaults")
		}
	case v.HasPassword || !a.GetStatus().PIN.Verified:
		a.ShowWindow("vaults")
	default:
		if _, err := a.UnlockVault(id, ""); err != nil {
			a.logf("error", "Could not unlock %s: %v", v.Name, err)
			a.notifyForce("Could not unlock "+v.Name, err.Error(), "vaults")
		}
	}
	runtime.EventsEmit(a.ctx, "vaults:changed", nil)
}

func vaultTitle(v vault.View) string {
	if v.Mounted {
		return "Lock " + v.Name
	}
	return "Unlock " + v.Name
}

func (a *App) trayReady() {
	if isWindows {
		systray.SetIcon(trayIconICO)
	} else {
		systray.SetIcon(trayIconPNG)
	}
	systray.SetTooltip("espcrypt")
	if isWindows {
		systray.SetOnTapped(func() { a.ShowWindow("") })
	}

	open := systray.AddMenuItem("Open espcrypt", "Show the espcrypt window")
	systray.AddSeparator()
	state := systray.AddMenuItem("No espvault connected", "")
	state.Disable()
	unlock := systray.AddMenuItem("Unlock…", "Enter the passphrase of the espvault")
	unlock.Hide()
	lock := systray.AddMenuItem("Lock espvault", "Lock the espvault and close its open vaults")
	lock.Hide()
	systray.AddSeparator()

	vaults := newTrayList("Vaults", "Unlock or lock a vault", 8, a.trayVault)
	codes := newTrayList("Copy code or password", "From the slots on the espvault", 8, func(id string) {
		a.trayCopy("Code", a.CopySlot(atoi(id)))
	})
	keys := newTrayList("Copy static key", "From the espvault", 20, func(id string) {
		a.trayCopy("Key", a.CopyStaticKey(atoi(id)))
	})
	lockAll := systray.AddMenuItem("Lock all vaults", "")
	lockAll.Hide()
	agent := systray.AddMenuItemCheckbox("SSH agent", "Sign in with the keys on the espvault", false)
	systray.AddSeparator()
	show := systray.AddMenuItem("Go to", "Open a page")
	pages := [][2]string{{"vaults", "Vaults"}, {"slots", "Slots"}, {"keys", "Static keys"}, {"ssh", "SSH keys"}, {"esp32", "Firmware"}, {"settings", "Settings"}, {"log", "Activity"}}
	for _, page := range pages {
		item := show.AddSubMenuItem(page[1], "")
		go func() {
			for range item.ClickedCh {
				a.ShowWindow(page[0])
			}
		}()
	}
	quit := systray.AddMenuItem("Quit espcrypt", "Lock open vaults and stop espcrypt")

	go func() {
		for {
			select {
			case <-open.ClickedCh:
				a.ShowWindow("")
			case <-unlock.ClickedCh:
				a.ShowWindow("")
				runtime.EventsEmit(a.ctx, "app:unlock", nil)
			case <-lock.ClickedCh:
				if err := a.Logout(); err != nil {
					a.logf("error", "Could not lock the espvault: %v", err)
				}
			case <-lockAll.ClickedCh:
				if err := a.LockAllVaults(); err != nil {
					a.logf("error", "Could not lock the vaults: %v", err)
					a.notifyForce("Could not lock the vaults", err.Error(), "vaults")
				}
				runtime.EventsEmit(a.ctx, "vaults:changed", nil)
			case <-agent.ClickedCh:
				var err error
				if a.AgentStatus().Running {
					a.StopAgent()
				} else {
					err = a.StartAgent()
				}
				if err != nil {
					a.logf("error", "SSH agent: %v", err)
				}
			case <-quit.ClickedCh:
				a.QuitApp()
				return
			}
		}
	}()

	go a.trayLoop(state, unlock, lock, lockAll, agent, vaults, codes, keys)
}

func (a *App) trayLoop(state, unlock, lock, lockAll, agent *systray.MenuItem, vaults, codes, keys *trayList) {
	last, lastUnlocked := "", false
	var listed time.Time
	for {
		st := a.GetStatus()
		text := "No espvault connected"
		unlocked, locked := false, false
		if st.Connected {
			switch {
			case st.PIN.Verified:
				text, unlocked = "espvault unlocked", true
			case st.PIN.NotInitialized:
				text = "espvault has no passphrase"
			default:
				text, locked = "espvault locked", true
			}
			if st.Transport == "wifi" {
				text += " · Wi-Fi"
			}
		}
		if text != last {
			last = text
			state.SetTitle(text)
			toggle(unlock, locked)
			toggle(lock, unlocked)
		}
		if a.AgentStatus().Running != agent.Checked() {
			if agent.Checked() {
				agent.Uncheck()
			} else {
				agent.Check()
			}
		}
		if unlocked != lastUnlocked || time.Since(listed) > 2*time.Minute {
			lastUnlocked, listed = unlocked, time.Now()
			a.trayLists(unlocked, lockAll, vaults, codes, keys)
		}
		time.Sleep(3 * time.Second)
	}
}

func (a *App) trayLists(unlocked bool, lockAll *systray.MenuItem, vaults, codes, keys *trayList) {
	var titles, ids []string
	open := false
	for _, v := range a.ListVaults() {
		titles, ids = append(titles, vaultTitle(v)), append(ids, v.ID)
		open = open || v.Mounted
	}
	vaults.set(titles, ids)
	toggle(lockAll, open)

	titles, ids = nil, nil
	if unlocked {
		if list, err := a.ListTOTPSlots(); err == nil {
			for _, s := range list {
				titles, ids = append(titles, s.Label), append(ids, itoa(s.ID))
			}
		}
	}
	codes.set(titles, ids)

	titles, ids = nil, nil
	if unlocked {
		if d, err := a.keyStore(); err == nil {
			if list, err := listStaticKeyNames(d); err == nil {
				for _, k := range list {
					titles, ids = append(titles, k.Label), append(ids, itoa(k.ID))
				}
			}
		}
	}
	keys.set(titles, ids)
}

func toggle(item *systray.MenuItem, show bool) {
	if show {
		item.Show()
	} else {
		item.Hide()
	}
}
