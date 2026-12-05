package main

import (
	"errors"
	"os"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"espcrypt/internal/slots"
)

// The slot logic lives in internal/slots, shared with the command line.
// These types stay here as they were, for the frontend bindings.

type TOTPSlot struct {
	ID          int    `json:"id"`
	Label       string `json:"label"`
	Kind        string `json:"kind"`
	Code        string `json:"code"`
	Remaining   int    `json:"remaining"`
	Algorithm   string `json:"algorithm"`
	Digits      int    `json:"digits"`
	Period      int    `json:"period"`
	Length      int    `json:"length"`
	Enter       bool   `json:"enter"`
	BootPresses int    `json:"bootPresses"`
	BootHoldMS  int    `json:"bootHoldMs"`
}

type TOTPImportItem struct {
	Label     string `json:"label"`
	Secret    string `json:"secret"`
	Algorithm string `json:"algorithm"`
	Digits    int    `json:"digits"`
	Period    int    `json:"period"`
}

func (a *App) SelectTOTPImportFile() ([]TOTPImportItem, error) {
	path, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Import TOTP accounts",
	})
	if err != nil || path == "" {
		return nil, errors.New("cancelled")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer wipeBytes(data)
	items, skipped, err := slots.ParseImport(data)
	for _, s := range skipped {
		a.logf("warn", "TOTP import: skipped %s", s)
	}
	if err != nil {
		return nil, err
	}
	a.logf("info", "Read %d TOTP accounts from %s", len(items), path)
	out := make([]TOTPImportItem, len(items))
	for i, it := range items {
		out[i] = TOTPImportItem(it)
	}
	return out, nil
}

// slots picks the store for the connected espvault.
func (a *App) slots() (slots.Store, error) {
	d, err := a.keyStore()
	if err != nil {
		return nil, err
	}
	return slots.For(d, a.logf)
}

func (a *App) ListTOTPSlots() ([]TOTPSlot, error) {
	store, err := a.slots()
	if err != nil {
		return nil, err
	}
	list, err := slots.List(store)
	if err != nil {
		return nil, err
	}
	out := make([]TOTPSlot, len(list))
	for i, s := range list {
		out[i] = TOTPSlot(s)
	}
	return out, nil
}

func (a *App) UpdateSlot(id int, label, password string, enter bool, bootPresses, bootHoldMS int) error {
	store, err := a.slots()
	if err != nil {
		return err
	}
	label, err = slots.Update(store, id, label, password, enter, bootPresses, bootHoldMS)
	if err != nil {
		return err
	}
	a.logf("info", "Slot %q updated", label)
	return nil
}

func (a *App) AddTOTPSlot(label, secret, algorithm string, digits, period, bootPresses, bootHoldMS int) error {
	store, err := a.slots()
	if err != nil {
		return err
	}
	label, err = slots.AddTOTP(store, label, secret, algorithm, digits, period, bootPresses, bootHoldMS)
	if err != nil {
		return err
	}
	a.logf("info", "TOTP slot %q saved on the espvault", label)
	return nil
}

func (a *App) AddPasswordSlot(label, password string, enter bool, bootPresses, bootHoldMS int) error {
	store, err := a.slots()
	if err != nil {
		return err
	}
	label, err = slots.AddPassword(store, label, password, enter, bootPresses, bootHoldMS)
	if err != nil {
		return err
	}
	a.logf("info", "Password slot %q saved on the espvault", label)
	return nil
}

// CopySlot copies the current TOTP code or the password of a slot to the
// clipboard and clears the clipboard again after 30 seconds if it still holds it.
func (a *App) CopySlot(id int) error {
	store, err := a.slots()
	if err != nil {
		return err
	}
	value, err := slots.Value(store, id)
	if err != nil {
		return err
	}
	if err := runtime.ClipboardSetText(a.ctx, value); err != nil {
		return err
	}
	go func() {
		time.Sleep(30 * time.Second)
		if current, err := runtime.ClipboardGetText(a.ctx); err == nil && current == value {
			_ = runtime.ClipboardSetText(a.ctx, "")
		}
	}()
	return nil
}

func (a *App) DeleteTOTPSlot(id int) error {
	store, err := a.slots()
	if err != nil {
		return err
	}
	e, err := slots.Find(store, id)
	if err != nil {
		return err
	}
	if err := store.Remove(id); err != nil {
		return err
	}
	a.logf("info", "Slot %q deleted", e.Label)
	return nil
}
