// extension writes the browser extension for one browser in a folder:
//
//	go run ./scripts/extension <chrome|firefox|safari> <folder> [version]
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"espcrypt/internal/webext"
)

func write() error {
	if len(os.Args) < 3 {
		return fmt.Errorf("usage: extension <chrome|firefox|safari> <folder> [version]")
	}
	version := ""
	if len(os.Args) > 3 {
		version = os.Args[3]
	}
	files, err := webext.Files(os.DirFS("extension"), webext.Browser(os.Args[1]), version)
	if err != nil {
		return err
	}
	for name, data := range files {
		path := filepath.Join(os.Args[2], filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	if err := write(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
