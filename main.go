package main

import (
	"embed"

	"espcrypt/internal/app"
)

//go:embed all:frontend/dist
var pages embed.FS

//go:embed all:extension
var extension embed.FS

//go:embed build/windows/icon.ico
var trayICO []byte

//go:embed build/trayicon.png
var trayPNG []byte

func main() {
	app.Run(app.Files{Pages: pages, Extension: extension, TrayICO: trayICO, TrayPNG: trayPNG})
}
