//go:build !windows

package app

import (
	"os"
	"path/filepath"
	goruntime "runtime"

	"espcrypt/internal/webext"
)

// nativeHostPlace is where a browser looks for the programs an extension may
// talk to. It is there when one of the folders in seen is: the browser was used.
type nativeHostPlace struct {
	browser webext.Browser
	dir     string
	seen    []string
}

func nativeHostPlaces(home string) []nativeHostPlace {
	if goruntime.GOOS == "darwin" {
		base := filepath.Join(home, "Library", "Application Support")
		out := []nativeHostPlace{{webext.Firefox, filepath.Join(base, "Mozilla", "NativeMessagingHosts"), []string{filepath.Join(base, "Firefox"), filepath.Join(base, "Mozilla")}}}
		for _, name := range []string{"Google/Chrome", "Chromium", "Microsoft Edge", "BraveSoftware/Brave-Browser"} {
			dir := filepath.Join(base, filepath.FromSlash(name))
			out = append(out, nativeHostPlace{webext.Chrome, filepath.Join(dir, "NativeMessagingHosts"), []string{dir}})
		}
		return out
	}
	var out []nativeHostPlace
	// A new Firefox keeps its files with the settings of the other programs.
	for _, dir := range []string{filepath.Join(home, ".mozilla"), filepath.Join(home, ".config", "mozilla")} {
		out = append(out, nativeHostPlace{webext.Firefox, filepath.Join(dir, "native-messaging-hosts"), []string{dir}})
	}
	for _, name := range []string{"google-chrome", "chromium", "microsoft-edge", "BraveSoftware/Brave-Browser"} {
		dir := filepath.Join(home, ".config", filepath.FromSlash(name))
		out = append(out, nativeHostPlace{webext.Chrome, filepath.Join(dir, "NativeMessagingHosts"), []string{dir}})
	}
	return out
}

// registerNativeHost tells the browsers of this user where the app is. Safari
// needs none of it: the app carries the extension along for that one.
func (a *App) registerNativeHost() {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	for _, place := range nativeHostPlaces(home) {
		used := false
		for _, dir := range place.seen {
			_, err := os.Stat(dir)
			used = used || err == nil
		}
		if !used {
			continue
		}
		manifest, err := nativeManifest(place.browser)
		if err == nil {
			err = os.MkdirAll(place.dir, 0o755)
		}
		if err == nil {
			err = os.WriteFile(filepath.Join(place.dir, nativeHostName+".json"), manifest, 0o644)
		}
		if err != nil {
			a.logf("warn", "The browser extension cannot reach this app: %v", err)
		}
	}
}
