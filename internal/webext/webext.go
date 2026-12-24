// Package webext makes the browser extension fit for each browser. The folder
// extension is the one for Chrome, Edge and Brave; the others take the same
// files with a manifest of their own.
package webext

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
)

type Browser string

const (
	Chrome  Browser = "chrome"
	Firefox Browser = "firefox"
	Safari  Browser = "safari"
)

const (
	ChromeID  = "ahgbihcioafplcliaofcgbcdeaglopof" // the one the app puts in a folder
	StoreID   = "ocfofjmiimibbdpkgjckoemlcnflpcgd" // the one of the Chrome Web Store, which gives its own
	FirefoxID = "extension@espcrypt.org"
)

// StoreOrigin is what the app gets to hear from the one of the Chrome Web Store.
const StoreOrigin = "chrome-extension://" + StoreID + "/"

// Origins are the extensions that may talk to the app; nothing else may.
var Origins = []string{Origin(Chrome), StoreOrigin, Origin(Firefox), Origin(Safari)}

// Origin is what the app gets to hear from the extension of a browser.
func Origin(b Browser) string {
	switch b {
	case Firefox:
		return "firefox:" + FirefoxID
	case Safari:
		return "safari:espcrypt"
	}
	return "chrome-extension://" + ChromeID + "/"
}

const Manifest = "manifest.json"

// updates is where a copy that Firefox keeps looks for a newer one. Without it
// Firefox would ask Mozilla, which does not have this extension.
const updates = "https://github.com/espcrypt/manager/releases/latest/download/espcrypt-firefox-updates.json"

type object = map[string]any

// Files is every file of the extension for a browser by its name. version ""
// keeps the one in the manifest. For Chrome the manifest also has a mark of all
// files: with it the extension that runs in the browser sees that the app
// wrote a newer one.
func Files(from fs.FS, b Browser, version string) (map[string][]byte, error) {
	out := map[string][]byte{}
	sum := sha256.New()
	err := fs.WalkDir(from, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(from, name)
		if err != nil {
			return err
		}
		out[name] = data
		fmt.Fprintf(sum, "%s %d\n", name, len(data))
		sum.Write(data)
		return nil
	})
	if err != nil {
		return nil, err
	}
	var m object
	if err := json.Unmarshal(out[Manifest], &m); err != nil {
		return nil, fmt.Errorf("the manifest of the extension: %w", err)
	}
	if version != "" {
		m["version"] = version
	}
	switch b {
	case Chrome:
		m["version_name"] = fmt.Sprintf("%v (%x)", m["version"], sum.Sum(nil)[:4])
	case Firefox:
		err = forFirefox(m)
	case Safari:
		err = forSafari(m)
	default:
		err = fmt.Errorf("unknown browser %q", b)
	}
	if err != nil {
		return nil, err
	}
	if b != Chrome {
		// Only for the hidden page that Chrome needs for USB.
		delete(out, "usb.html")
		delete(out, "usb.js")
	}
	delete(out, "README.md")
	var text bytes.Buffer
	enc := json.NewEncoder(&text)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	out[Manifest] = text.Bytes()
	return out, nil
}

// asPage makes the background a page. Firefox has no other kind, and in Safari
// it can tell which panels are open.
func asPage(m object) error {
	background, _ := m["background"].(object)
	script, _ := background["service_worker"].(string)
	if script == "" {
		return errors.New("the manifest of the extension has no background")
	}
	m["background"] = object{"scripts": []string{script}, "type": "module"}
	var kept []any
	for _, p := range m["permissions"].([]any) {
		if p != "offscreen" {
			kept = append(kept, p)
		}
	}
	m["permissions"] = kept
	delete(m, "key")
	delete(m, "minimum_chrome_version")
	return nil
}

func key(m object, command, keys, mac string) {
	c, _ := m["commands"].(object)[command].(object)
	c["suggested_key"] = object{"default": keys, "mac": mac}
}

func forFirefox(m object) error {
	if err := asPage(m); err != nil {
		return err
	}
	// Ctrl+Shift+E is the network page of its developer tools.
	key(m, "_execute_action", "Alt+Shift+E", "Alt+Shift+E")
	// Without this it turns the ws:// of the espvault into wss://.
	m["content_security_policy"] = object{"extension_pages": "script-src 'self'; object-src 'self'"}
	m["browser_specific_settings"] = object{"gecko": object{
		"id": FirefoxID, "strict_min_version": "140.0", "update_url": updates,
		// What it reads and saves goes to the app and the espvault, which is
		// outside the browser. Firefox shows this at the install.
		"data_collection_permissions": object{"required": []string{"authenticationInfo"}},
	}}
	return nil
}

func forSafari(m object) error {
	if err := asPage(m); err != nil {
		return err
	}
	// Command+Shift+L is its sidebar.
	key(m, "fill-login", "Ctrl+Shift+F", "Command+Shift+F")
	m["browser_specific_settings"] = object{"safari": object{"strict_min_version": "18.4"}}
	return nil
}
