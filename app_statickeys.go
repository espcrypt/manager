package main

import (
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"espcrypt/internal/espcrypt"
	"espcrypt/internal/statickeys"
)

type StaticKey struct {
	ID    int            `json:"id"`
	Label string         `json:"label"`
	Size  int            `json:"size"`
	Value string         `json:"value"`
	Usage espcrypt.Usage `json:"usage"`
}

func (a *App) ListStaticKeys() ([]StaticKey, error) {
	d, err := a.keyStore()
	if err != nil {
		return nil, err
	}
	keys, err := statickeys.ListValues(d)
	if err != nil {
		return nil, err
	}
	out := make([]StaticKey, len(keys))
	for i, k := range keys {
		out[i] = StaticKey(k)
	}
	return out, nil
}

func (a *App) AddStaticKey(label, value string) error {
	d, err := a.keyStore()
	if err != nil {
		return err
	}
	label, err = statickeys.Add(d, label, value)
	if err != nil {
		return err
	}
	a.logf("info", "Static key %q saved on the espvault", label)
	return nil
}

func (a *App) staticKeyValue(id int) (string, error) {
	d, err := a.keyStore()
	if err != nil {
		return "", err
	}
	return statickeys.Value(d, id)
}

// CopyStaticKey copies a key to the clipboard and clears the clipboard again
// after 30 seconds if it still holds it.
func (a *App) CopyStaticKey(id int) error {
	value, err := a.staticKeyValue(id)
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

func (a *App) DeleteStaticKey(id int) error {
	d, err := a.keyStore()
	if err != nil {
		return err
	}
	label, err := statickeys.Delete(d, id)
	if err != nil {
		return err
	}
	a.logf("info", "Static key %q deleted", label)
	return nil
}
