//go:build windows

package main

import (
	"encoding/json"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/registry"

	"espcrypt/internal/vault"
)

// registerNativeHost tells the browsers of this user where the app is, so
// that the extension can talk to it. Without it the extension finds no app.
func (a *App) registerNativeHost() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	manifest, _ := json.MarshalIndent(map[string]any{
		"name": nativeHostName, "description": "espcrypt", "path": exe, "type": "stdio",
		"allowed_origins": []string{"chrome-extension://" + extensionID + "/"},
	}, "", "  ")
	file := filepath.Join(vault.ConfigDir(), nativeHostName+".json")
	if err := os.WriteFile(file, manifest, 0o644); err != nil {
		a.logf("warn", "The browser extension cannot reach this app: %v", err)
		return
	}
	for _, browser := range []string{`Google\Chrome`, `Microsoft\Edge`, `BraveSoftware\Brave-Browser`, `Chromium`} {
		// Only for browsers that were ever used here.
		k, err := registry.OpenKey(registry.CURRENT_USER, `Software\`+browser, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		k.Close()
		k, _, err = registry.CreateKey(registry.CURRENT_USER, `Software\`+browser+`\NativeMessagingHosts\`+nativeHostName, registry.SET_VALUE)
		if err != nil {
			a.logf("warn", "The browser extension cannot reach this app from %s: %v", browser, err)
			continue
		}
		_ = k.SetStringValue("", file)
		k.Close()
	}
}
