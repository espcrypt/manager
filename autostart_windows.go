//go:build windows

package main

import (
	"os"

	"golang.org/x/sys/windows/registry"
)

const autostartName = "espcrypt"

// setStartAtLogin adds or removes the per-user Run entry that starts espcrypt
// hidden at sign-in, so the espvault gets its clock without opening the app.
func setStartAtLogin(on bool) error {
	key, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	if !on {
		if err := key.DeleteValue(autostartName); err != nil && err != registry.ErrNotExist {
			return err
		}
		return nil
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	want := `"` + exe + `" ` + backgroundArg
	if current, _, err := key.GetStringValue(autostartName); err == nil && current == want {
		return nil
	}
	return key.SetStringValue(autostartName, want)
}
