package desktop

import (
	"strconv"
	"sync"
	"time"

	"fyne.io/systray"

	"espcrypt/internal/app"
	"espcrypt/internal/front"
	"espcrypt/internal/i18n"
	"espcrypt/internal/vault"
)

type tray struct {
	app *app.App
	in  app.Inside
}

// said is an item with a text of the app, which changes with the language.
type said struct {
	item           *systray.MenuItem
	title, tooltip string
}

var texts []said

func say(title, tooltip string, add func(title, tooltip string) *systray.MenuItem) *systray.MenuItem {
	item := add(i18n.Text(title), i18n.Text(tooltip))
	texts = append(texts, said{item, title, tooltip})
	return item
}

func number(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

type trayList struct {
	parent *systray.MenuItem
	mu     sync.Mutex
	items  []*systray.MenuItem
	ids    []string
}

func newTrayList(title, tooltip string, size int, pick func(id string)) *trayList {
	l := &trayList{parent: say(title, tooltip, systray.AddMenuItem), ids: make([]string, size)}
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

func (a tray) copied(what string, err error) {
	if err != nil {
		a.in.Log("error", "Could not copy %s: %v", what, err)
		a.in.Notify("Could not copy "+what, err.Error(), "log")
		return
	}
	a.in.Notify(what+" copied", "The clipboard clears in 30 seconds.", "")
}

func (a tray) vault(id string) {
	v, err := a.in.Vault(id)
	if err != nil {
		a.in.Log("error", "Vault: %v", err)
		return
	}
	switch {
	case v.Mounted:
		if err := a.in.LockVault(id); err != nil {
			a.in.Log("error", "Could not lock %s: %v", v.Name, err)
			a.in.Notify("Could not lock "+v.Name, err.Error(), "vaults")
		}
	case v.HasPassword || !a.app.GetStatus().PIN.Verified:
		a.app.ShowWindow("vaults")
	default:
		if _, err := a.app.UnlockVault(id, ""); err != nil {
			a.in.Log("error", "Could not unlock %s: %v", v.Name, err)
			a.in.Notify("Could not unlock "+v.Name, err.Error(), "vaults")
		}
	}
	front.Emit("vaults:changed", nil)
}

func vaultTitle(v vault.View) string {
	if v.Mounted {
		return i18n.Text("Lock " + v.Name)
	}
	return i18n.Text("Unlock " + v.Name)
}

func (a tray) ready() {
	if isWindows {
		systray.SetIcon(files.TrayICO)
	} else {
		systray.SetIcon(files.TrayPNG)
	}
	systray.SetTooltip("espcrypt")
	if isWindows {
		systray.SetOnTapped(func() { a.app.ShowWindow("") })
	}

	open := say("Open espcrypt", "Show the espcrypt window", systray.AddMenuItem)
	systray.AddSeparator()
	state := systray.AddMenuItem(i18n.Text("No espvault connected"), "")
	state.Disable()
	unlock := say("Unlock…", "Enter the passphrase of the espvault", systray.AddMenuItem)
	unlock.Hide()
	lock := say("Lock espvault", "Lock the espvault and close its open vaults", systray.AddMenuItem)
	lock.Hide()
	systray.AddSeparator()

	vaults := newTrayList("Vaults", "Unlock or lock a vault", 8, a.vault)
	codes := newTrayList("Copy code or password", "From the slots on the espvault", 8, func(id string) {
		a.copied("Code", a.app.CopySlot(number(id)))
	})
	keys := newTrayList("Copy static key", "From the espvault", 20, func(id string) {
		a.copied("Key", a.app.CopyStaticKey(number(id)))
	})
	lockAll := say("Lock all vaults", "", systray.AddMenuItem)
	lockAll.Hide()
	agent := say("SSH agent", "Sign in with the keys on the espvault", func(title, tooltip string) *systray.MenuItem {
		return systray.AddMenuItemCheckbox(title, tooltip, false)
	})
	systray.AddSeparator()
	show := say("Go to", "Open a page", systray.AddMenuItem)
	pages := [][2]string{{"vaults", "Vaults"}, {"slots", "Slots"}, {"keys", "Static keys"}, {"ssh", "SSH keys"}, {"esp32", "Firmware"}, {"settings", "Settings"}, {"log", "Activity"}}
	for _, page := range pages {
		item := say(page[1], "", show.AddSubMenuItem)
		go func() {
			for range item.ClickedCh {
				a.app.ShowWindow(page[0])
			}
		}()
	}
	quit := say("Quit espcrypt", "Lock open vaults and stop espcrypt", systray.AddMenuItem)

	go func() {
		for {
			select {
			case <-open.ClickedCh:
				a.app.ShowWindow("")
			case <-unlock.ClickedCh:
				a.app.ShowWindow("")
				front.Emit("app:unlock", nil)
			case <-lock.ClickedCh:
				if err := a.app.Logout(); err != nil {
					a.in.Log("error", "Could not lock the espvault: %v", err)
				}
			case <-lockAll.ClickedCh:
				if err := a.app.LockAllVaults(); err != nil {
					a.in.Log("error", "Could not lock the vaults: %v", err)
					a.in.Notify("Could not lock the vaults", err.Error(), "vaults")
				}
				front.Emit("vaults:changed", nil)
			case <-agent.ClickedCh:
				var err error
				if a.app.AgentStatus().Running {
					a.app.StopAgent()
				} else {
					err = a.app.StartAgent()
				}
				if err != nil {
					a.in.Log("error", "SSH agent: %v", err)
				}
			case <-quit.ClickedCh:
				a.app.QuitApp()
				return
			}
		}
	}()

	go a.loop(state, unlock, lock, lockAll, agent, vaults, codes, keys)
}

func (a tray) loop(state, unlock, lock, lockAll, agent *systray.MenuItem, vaults, codes, keys *trayList) {
	last, lastUnlocked, language := "", false, i18n.Language()
	var listed time.Time
	for {
		if l := i18n.Language(); l != language {
			language, last, listed = l, "", time.Time{}
			for _, s := range texts {
				s.item.SetTitle(i18n.Text(s.title))
				s.item.SetTooltip(i18n.Text(s.tooltip))
			}
		}
		st := a.app.GetStatus()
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
			state.SetTitle(i18n.Text(text))
			toggle(unlock, locked)
			toggle(lock, unlocked)
		}
		if a.app.AgentStatus().Running != agent.Checked() {
			if agent.Checked() {
				agent.Uncheck()
			} else {
				agent.Check()
			}
		}
		if unlocked != lastUnlocked || time.Since(listed) > 2*time.Minute {
			lastUnlocked, listed = unlocked, time.Now()
			a.lists(unlocked, lockAll, vaults, codes, keys)
		}
		time.Sleep(3 * time.Second)
	}
}

func (a tray) lists(unlocked bool, lockAll *systray.MenuItem, vaults, codes, keys *trayList) {
	var titles, ids []string
	open := false
	for _, v := range a.app.ListVaults() {
		titles, ids = append(titles, vaultTitle(v)), append(ids, v.ID)
		open = open || v.Mounted
	}
	vaults.set(titles, ids)
	toggle(lockAll, open)

	titles, ids = nil, nil
	if unlocked {
		if list, err := a.app.ListTOTPSlots(); err == nil {
			for _, s := range list {
				titles, ids = append(titles, s.Label), append(ids, strconv.Itoa(s.ID))
			}
		}
	}
	codes.set(titles, ids)

	titles, ids = nil, nil
	if unlocked {
		if list, err := a.in.StaticKeys(); err == nil {
			for _, k := range list {
				titles, ids = append(titles, k.Label), append(ids, strconv.Itoa(k.ID))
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
