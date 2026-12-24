//go:build windows

package app

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows/registry"

	"espcrypt/internal/vault"
	"espcrypt/internal/webext"
)

// registerNativeHost tells the browsers of this user where the app is, so
// that the extension can talk to it. Without it the extension finds no app.
func (a *App) registerNativeHost() {
	a.registerFor(webext.Chrome, nativeHostName+".json", `Google\Chrome`, `Microsoft\Edge`, `BraveSoftware\Brave-Browser`, `Chromium`)
	a.registerFor(webext.Firefox, nativeHostName+".firefox.json", `Mozilla`)
}

func (a *App) registerFor(b webext.Browser, name string, browsers ...string) {
	file := filepath.Join(vault.ConfigDir(), name)
	manifest, err := nativeManifest(b)
	if err == nil {
		err = os.WriteFile(file, manifest, 0o644)
	}
	if err != nil {
		a.logf("warn", "The browser extension cannot reach this app: %v", err)
		return
	}
	for _, browser := range browsers {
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
