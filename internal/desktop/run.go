// Package desktop is the window of the app: everything that needs Wails.
package desktop

import (
	"context"
	"embed"
	"io/fs"
	"os"
	"path/filepath"
	goruntime "runtime"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/menu"
	"github.com/wailsapp/wails/v2/pkg/menu/keys"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/mac"
	"github.com/wailsapp/wails/v2/pkg/options/windows"

	"espcrypt/internal/app"
	"espcrypt/internal/front"
	"espcrypt/internal/server"
	"espcrypt/internal/vault"
	"espcrypt/internal/vmachine"
)

// Files is what the program carries along; main.go embeds it.
type Files struct {
	Pages     fs.FS
	Extension embed.FS
	// The tray icon for Windows and for the others.
	TrayICO, TrayPNG []byte
}

var files Files

func startedInBackground(args []string) bool {
	for _, arg := range args {
		if arg == app.BackgroundArg {
			return true
		}
	}
	return false
}

const windowWidth, windowHeight = 1000, 720

// Run starts the app, or one of its helpers when the arguments ask for that.
func Run(carried Files) {
	files = carried
	if app.IsNativeHost(os.Args[1:]) {
		app.RunNativeHost(os.Args[1:])
		return
	}
	if server.IsKeeper(os.Args[1:]) {
		os.Exit(server.RunKeeper(os.Args[1:]))
	}
	if len(os.Args) > 1 && os.Args[1] == vmachine.RunnerArg {
		os.Exit(vmachine.RunRunner())
	}
	if len(os.Args) > 1 && os.Args[1] == vmachine.USBArg {
		os.Exit(vmachine.RunUSB(os.Args[2:]))
	}
	if len(os.Args) > 1 && os.Args[1] == screenArg {
		os.Exit(runScreen())
	}
	// Before the single instance: a right click on many files starts many.
	args, more := app.FromMenu(os.Args[1:])
	if !more {
		return
	}
	os.Args = append(os.Args[:1:1], args...)
	a, in := app.New(app.Carried{Extension: files.Extension})
	in.OpenArgs(args)
	t := tray{app: a, in: in}

	var appMenu *menu.Menu
	if goruntime.GOOS == "darwin" {
		appMenu = menuOf(a)
	}

	err := wails.Run(&options.App{
		Title:  "espcrypt",
		Width:  windowWidth,
		Height: windowHeight,
		// One size: the pages are made for it.
		MinWidth:      windowWidth,
		MinHeight:     windowHeight,
		MaxWidth:      windowWidth,
		MaxHeight:     windowHeight,
		DisableResize: true,
		Menu:          appMenu,
		AssetServer: &assetserver.Options{
			Assets: files.Pages,
		},
		// The page draws the title bar. On macOS see ownTitleBar.
		Frameless:        goruntime.GOOS != "darwin",
		BackgroundColour: &options.RGBA{R: 14, G: 14, B: 17, A: 1},
		OnStartup: func(ctx context.Context) {
			front.Use(window{ctx})
			ownTitleBar()
			fileService(in.EncryptFiles)
			in.Start(ctx)
			t.start()
		},
		OnShutdown: func(context.Context) {
			t.stop()
			in.Stop()
		},

		DragAndDrop: &options.DragAndDrop{EnableFileDrop: true},

		HideWindowOnClose: a.GetSettings().RunInBackground,
		// Started at sign-in: run without a window so espvault gets its clock
		// and slots work; opening espcrypt again shows the window.
		StartHidden: startedInBackground(os.Args[1:]),

		Windows: &windows.Options{WebviewUserDataPath: filepath.Join(vault.ConfigDir(), "window")},
		Mac:     &mac.Options{OnFileOpen: in.OpenFile, TitleBar: mac.TitleBarHidden(), Appearance: mac.NSAppearanceNameDarkAqua},
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: instanceID,
			OnSecondInstanceLaunch: func(d options.SecondInstanceData) {
				if !in.OpenArgs(d.Args) {
					a.ShowWindow("")
				}
			},
		},
		Bind: []interface{}{
			a,
		},
	})
	if err != nil {
		println("Error:", err.Error())
	}
}

func menuOf(a *app.App) *menu.Menu {
	m := menu.NewMenu()
	own := m.AddSubmenu("espcrypt")
	own.AddText("Show window", keys.CmdOrCtrl("0"), func(*menu.CallbackData) { a.ShowWindow("") })
	own.AddSeparator()
	own.AddText("Quit espcrypt", keys.CmdOrCtrl("q"), func(*menu.CallbackData) { a.QuitApp() })
	m.Append(menu.EditMenu())
	m.Append(menu.WindowMenu())
	return m
}
