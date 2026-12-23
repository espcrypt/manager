package main

import (
	"embed"

	"espcrypt/internal/desktop"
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
	desktop.Run(desktop.Files{Pages: pages, Extension: extension, TrayICO: trayICO, TrayPNG: trayPNG})
}
