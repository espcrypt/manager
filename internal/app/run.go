package app

import (
	"embed"
	"io/fs"
	"os"
	"path/filepath"
	goruntime "runtime"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/menu"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/mac"
	"github.com/wailsapp/wails/v2/pkg/options/windows"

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

const backgroundArg = "--background"

func startedInBackground(args []string) bool {
	for _, arg := range args {
		if arg == backgroundArg {
			return true
		}
	}
	return false
}

const windowWidth, windowHeight = 1000, 720

// Run starts the app, or one of its helpers when the arguments ask for that.
func Run(carried Files) {
	files = carried
	if isNativeHostLaunch(os.Args[1:]) {
		runNativeHost(os.Args[1:])
		return
	}
	if server.IsKeeper(os.Args[1:]) {
		os.Exit(server.RunKeeper(os.Args[1:]))
	}
	if len(os.Args) > 1 && os.Args[1] == vmachine.RunnerArg {
		os.Exit(vmachine.RunRunner())
	}
	if len(os.Args) > 1 && os.Args[1] == screenArg {
		os.Exit(runScreen())
	}
	app := NewApp()
	app.loadSettings()
	app.handleArgs(os.Args[1:])

	var appMenu *menu.Menu
	if goruntime.GOOS == "darwin" {
		appMenu = app.appMenu()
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
		OnStartup:        app.startup,
		OnShutdown:       app.shutdown,

		DragAndDrop: &options.DragAndDrop{EnableFileDrop: true},

		HideWindowOnClose: app.GetSettings().RunInBackground,
		// Started at sign-in: run without a window so espvault gets its clock
		// and slots work; opening espcrypt again shows the window.
		StartHidden: startedInBackground(os.Args[1:]),

		Windows: &windows.Options{WebviewUserDataPath: filepath.Join(vault.ConfigDir(), "window")},
		Mac:     &mac.Options{OnFileOpen: app.openVaultFromOS, TitleBar: mac.TitleBarHidden(), Appearance: mac.NSAppearanceNameDarkAqua},
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: instanceID,
			OnSecondInstanceLaunch: func(d options.SecondInstanceData) {
				app.ShowWindow("")
				app.handleArgs(d.Args)
			},
		},
		Bind: []interface{}{
			app,
		},
	})
	if err != nil {
		println("Error:", err.Error())
	}
}
