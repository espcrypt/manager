package main

import (
	"context"

	"espcrypt/internal/pamu2f"
)

// PamView is the setup helper for signing in to sudo (and the login screen
// on Linux) with the espvault.
type PamView struct {
	pamu2f.Status
	Terminal string `json:"terminal"`
}

func (a *App) PamStatus() PamView {
	return PamView{Status: pamu2f.GetStatus(), Terminal: pamu2f.TerminalCommand()}
}

// PamRegister adds this espvault (over USB) to the user's u2f_keys; press
// BOOT when it blinks.
func (a *App) PamRegister() (int, error) {
	n, err := pamu2f.Register(context.Background())
	if err != nil {
		a.logf("warn", "[Passkey] sudo sign-in setup: %v", err)
		return 0, err
	}
	a.logf("info", "[Passkey] espvault added for sudo sign-in (%d key(s) for this user)", n)
	return n, nil
}
