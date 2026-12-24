package app

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"time"

	"espcrypt/internal/vault"
	"espcrypt/internal/webext"
)

// ExtensionBrowser is a browser, or a family of them, the extension is for.
type ExtensionBrowser struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Found bool   `json:"found"`
}

// extensionDir is the folder a browser loads the extension from.
func extensionDir(b webext.Browser) string {
	name := "extension"
	if b != webext.Chrome {
		name += "-" + string(b)
	}
	return filepath.Join(vault.ConfigDir(), name)
}

func extensionFiles(b webext.Browser) (map[string][]byte, error) {
	from, err := fs.Sub(files.Extension, "extension")
	if err != nil {
		return nil, err
	}
	return webext.Files(from, b, "")
}

// writeExtension writes the folder the browser loads the extension from. A
// browser can have it open, so it is never without files, and the manifest
// goes last: with that one the rest is there.
func (a *App) writeExtension(b webext.Browser) (string, error) {
	dir := extensionDir(b)
	want, err := extensionFiles(b)
	if err != nil {
		return dir, err
	}
	write := func(name string) error {
		target := filepath.Join(dir, filepath.FromSlash(name))
		if have, err := os.ReadFile(target); err == nil && bytes.Equal(have, want[name]) {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return os.WriteFile(target, want[name], 0o644)
	}
	for name := range want {
		if name != webext.Manifest {
			if err := write(name); err != nil {
				return dir, err
			}
		}
	}
	if err := write(webext.Manifest); err != nil {
		return dir, err
	}
	// What an earlier version had and this one does not.
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if rel, err := filepath.Rel(dir, path); err == nil && want[filepath.ToSlash(rel)] == nil {
			_ = os.Remove(path)
		}
		return nil
	})
	return dir, nil
}

// refreshExtension brings the folders the browsers load the extension from to
// this version of the app. In Chrome it sees that by itself and starts again.
func (a *App) refreshExtension() {
	for _, b := range []webext.Browser{webext.Chrome, webext.Firefox} {
		have, err := os.ReadFile(filepath.Join(extensionDir(b), webext.Manifest))
		if err != nil {
			continue // it was never asked for
		}
		want, err := extensionFiles(b)
		if err != nil || b == webext.Chrome && bytes.Equal(have, want[webext.Manifest]) {
			continue
		}
		if _, err := a.writeExtension(b); err != nil {
			a.logf("warn", "Could not update the browser extension: %v", err)
			continue
		}
		if b == webext.Chrome {
			a.logf("info", "Browser extension updated; the browser takes it over within 15 minutes, or at its next start")
		}
	}
}

// ---- installing it

// browserProgram is a command that opens a page in the first of the browsers
// that is here, or nil.
func browserProgram(b webext.Browser, page string) *exec.Cmd {
	type names struct{ windows, mac, linux []string }
	known := map[webext.Browser]names{
		webext.Chrome: {
			[]string{"chrome.exe", "brave.exe", "msedge.exe"},
			[]string{"Google Chrome", "Brave Browser", "Microsoft Edge", "Chromium"},
			[]string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "brave-browser", "microsoft-edge"},
		},
		webext.Firefox: {
			[]string{"firefox.exe"},
			[]string{"Firefox", "Firefox Developer Edition"},
			[]string{"firefox", "firefox-esr", "firefox-developer-edition"},
		},
		webext.Safari: {nil, []string{"Safari"}, nil},
	}[b]
	switch goruntime.GOOS {
	case "darwin":
		for _, name := range known.mac {
			if _, err := os.Stat("/Applications/" + name + ".app"); err == nil {
				args := []string{"-a", name}
				if page != "" {
					args = append(args, page)
				}
				return exec.Command("open", args...)
			}
		}
	case "windows":
		if path := installedBrowser(known.windows...); path != "" {
			return exec.Command(path, page)
		}
	default:
		for _, name := range known.linux {
			if path, err := exec.LookPath(name); err == nil {
				return exec.Command(path, page)
			}
		}
	}
	return nil
}

// safariPart is the part of the app that is the extension in Safari.
func safariPart() string {
	exe, err := os.Executable()
	if err != nil || goruntime.GOOS != "darwin" {
		return ""
	}
	part := filepath.Join(filepath.Dir(filepath.Dir(exe)), "PlugIns", "espcrypt-safari.appex")
	if _, err := os.Stat(part); err != nil {
		return ""
	}
	return part
}

// GetExtensionBrowsers lists the browsers there is an extension for on this
// kind of computer.
func (a *App) GetExtensionBrowsers() []ExtensionBrowser {
	out := []ExtensionBrowser{
		{string(webext.Chrome), "Chrome, Edge or Brave", browserProgram(webext.Chrome, "") != nil},
		{string(webext.Firefox), "Firefox", browserProgram(webext.Firefox, "") != nil},
	}
	if safariPart() != "" {
		out = append(out, ExtensionBrowser{string(webext.Safari), "Safari", true})
	}
	return out
}

const (
	storePage  = "https://chromewebstore.google.com/detail/" + webext.StoreID
	storeCheck = "https://clients2.google.com/service/update2/crx?response=updatecheck&prodversion=140.0&acceptformat=crx3&x=id%3D" + webext.StoreID + "%26uc"
)

// inStore asks the store whether the extension can be installed from there.
// The page of the store itself looks the same for one that it does not have.
func inStore(ctx context.Context, url string) bool {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var answer struct {
		Apps []struct {
			ID     string `xml:"appid,attr"`
			Status string `xml:"status,attr"`
		} `xml:"app"`
	}
	if resp.StatusCode != http.StatusOK || xml.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&answer) != nil {
		return false
	}
	for _, app := range answer.Apps {
		if app.ID == webext.StoreID {
			return app.Status == "ok"
		}
	}
	return false
}

// ExtensionInstall is what is left to do in the browser. With a folder the
// steps are on a sheet of their own, which has buttons to copy what they need.
type ExtensionInstall struct {
	Steps  []string `json:"steps"`
	Folder string   `json:"folder"`
}

// InstallExtension does what this app can do to add the extension to a browser
// and gives back what is left to do there.
func (a *App) InstallExtension(browser string) (ExtensionInstall, error) {
	// A browser that is new here does not know the app yet.
	a.registerNativeHost()
	if browser == string(webext.Chrome) {
		if inStore(a.ctxOrBg(), storeCheck) {
			return ExtensionInstall{Steps: []string{"On the page that just opened in your browser, click Add to Chrome"}}, openIn(webext.Chrome, storePage)
		}
		dir, err := a.writeExtension(webext.Chrome)
		return ExtensionInstall{Folder: dir}, err
	}
	steps, err := a.installSteps(webext.Browser(browser))
	return ExtensionInstall{Steps: steps}, err
}

func openIn(b webext.Browser, page string) error {
	program := browserProgram(b, page)
	if program == nil {
		return errors.New("Chrome, Edge or Brave was not found on this computer")
	}
	return program.Start()
}

// OpenExtensionsPage opens the browser with the address of its extensions page
// on the clipboard: Chrome does not go there when another program asks for it.
func (a *App) OpenExtensionsPage() error {
	if err := a.CopyText("chrome://extensions"); err != nil {
		return err
	}
	return openIn(webext.Chrome, "about:blank")
}

func (a *App) installSteps(b webext.Browser) ([]string, error) {
	switch b {
	case webext.Firefox:
		if steps, err := a.installSigned(); steps != nil || err != nil {
			return steps, err
		}
		return a.installFolder(b, "about:debugging#/runtime/this-firefox", []string{
			"On the page about:debugging, under This Firefox, click Load Temporary Add-on",
			"Pick the file manifest.json in the folder that just opened",
			"Firefox takes it away again when it closes: it only keeps extensions that Mozilla signed, and this version is not signed yet",
		})
	case webext.Safari:
		return a.installSafari()
	}
	return nil, errors.New("there is no extension for this browser")
}

func (a *App) installFolder(b webext.Browser, page string, steps []string) ([]string, error) {
	dir, err := a.writeExtension(b)
	if err != nil {
		return nil, err
	}
	a.RevealPath(filepath.Join(dir, webext.Manifest))
	program := browserProgram(b, page)
	if program == nil {
		return append([]string{"This browser was not found here. Open it yourself"}, steps...), nil
	}
	return steps, program.Start()
}

const signedFirefox = "https://github.com/" + updateRepo + "/releases/latest/download/espcrypt-firefox.xpi"

// installSigned gives Firefox the copy that Mozilla signed. A release has none
// when nobody signed it: then there are no steps and no error.
func (a *App) installSigned() ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, signedFirefox, nil)
	req.Header.Set("User-Agent", "espcrypt-app")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not reach GitHub: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub answered %s", resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, fmt.Errorf("download failed: %w", err)
	}
	// Firefox reads it when it is open; the app is long gone from here then.
	file := filepath.Join(vault.ConfigDir(), "espcrypt-firefox.xpi")
	if err := os.WriteFile(file, data, 0o644); err != nil {
		return nil, err
	}
	program := browserProgram(webext.Firefox, file)
	if program == nil {
		return nil, errors.New("Firefox was not found on this computer")
	}
	return []string{"Firefox asks whether to add espcrypt: choose Add"}, program.Start()
}

func (a *App) installSafari() ([]string, error) {
	part := safariPart()
	if part == "" {
		return nil, errors.New("this app has no part for Safari")
	}
	steps := []string{
		"In the settings of Safari, under Extensions, turn on espcrypt",
		"Click Edit Websites there and allow it on all websites",
	}
	// Apple gives a developer a team; without one Safari only takes it by hand.
	about, _ := exec.Command("codesign", "-dv", part).CombinedOutput()
	if !strings.Contains(string(about), "TeamIdentifier=") || strings.Contains(string(about), "TeamIdentifier=not set") {
		steps = append([]string{
			"In the settings of Safari, under Advanced, turn on Show features for web developers",
			"Under Developer, turn on Allow unsigned extensions. Safari forgets this when it quits: this version is not signed with a certificate of Apple yet",
		}, steps...)
	}
	return steps, browserProgram(webext.Safari, "").Start()
}
