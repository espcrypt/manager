package app

import (
	"context"
	"embed"
	"time"

	"espcrypt/internal/statickeys"
	"espcrypt/internal/vault"
)

// Carried is what the program brings along.
type Carried struct {
	Extension embed.FS
	// Web: the pages are shown by espcrypt --web, which is not the installed
	// app: it does not start itself at sign-in, updates itself in another way,
	// and leaves the browser extension to the app.
	Web bool
	// Version of the program, when it is not the app itself.
	Version string
	// LastUsed is how long ago somebody used the pages from another computer.
	LastUsed func() time.Duration
}

var files Carried

// BackgroundArg starts the app without its window.
const BackgroundArg = "--background"

// Inside is for the program that runs the app. The pages can call every method
// of App, so what they must not get is here.
type Inside struct{ a *App }

func New(carried Carried) (*App, Inside) {
	files = carried
	if carried.Version != "" {
		appVersion = carried.Version
	}
	a := NewApp()
	a.loadSettings()
	a.useLanguage()
	return a, Inside{a}
}

func (i Inside) Start(ctx context.Context)             { i.a.startup(ctx) }
func (i Inside) Stop()                                 { i.a.shutdown() }
func (i Inside) OpenArgs(args []string) bool           { return i.a.handleArgs(args) }
func (i Inside) OpenFile(path string)                  { i.a.openVaultFromOS(path) }
func (i Inside) EncryptFiles(paths []string)           { i.a.askForFiles(PendingFiles{Encrypt: paths}) }
func (i Inside) Log(level, format string, args ...any) { i.a.logf(level, format, args...) }
func (i Inside) Notify(title, body, page string)       { i.a.notifyForce(title, body, page) }

func (i Inside) Vault(id string) (vault.View, error) { return i.a.vm.Get(id) }
func (i Inside) LockVault(id string) error           { return i.a.vm.Lock(i.a.ctxOrBg(), id) }

func (i Inside) StaticKeys() ([]statickeys.Key, error) {
	d, err := i.a.keyStore()
	if err != nil {
		return nil, err
	}
	return statickeys.List(d)
}

// IsNativeHost: the browser started this program to talk to its extension.
func IsNativeHost(args []string) bool { return isNativeHostLaunch(args) }
func RunNativeHost(args []string)     { runNativeHost(args) }
