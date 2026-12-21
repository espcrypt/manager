package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const mimePackage = `<?xml version="1.0" encoding="UTF-8"?>
<mime-info xmlns="http://www.freedesktop.org/standards/shared-mime-info">
  <mime-type type="application/x-espcrypt-vault">
    <comment>espcrypt vault</comment>
    <generic-icon name="drive-harddisk"/>
    <glob pattern="*.hc32"/>
  </mime-type>
  <mime-type type="application/x-espcrypt-machine">
    <comment>espcrypt machine</comment>
    <generic-icon name="computer"/>
    <glob pattern="*.vm32"/>
  </mime-type>
</mime-info>
`

func desktopEntry(exe string) string {
	quoted := `"` + strings.NewReplacer(`\`, `\\\\`, `"`, `\\"`, "`", "\\\\`", `$`, `\\$`, `%`, `%%`).Replace(exe) + `"`
	return "[Desktop Entry]\nType=Application\nName=espcrypt\nComment=Open encrypted vaults and virtual machines\nExec=" + quoted +
		" open --pause %f\nTerminal=true\nNoDisplay=true\nMimeType=application/x-espcrypt-vault;application/x-espcrypt-machine;\n"
}

func fileTypesCmd(a []string) error {
	if runtime.GOOS != "linux" {
		return errors.New("on macOS and Windows the espcrypt app opens .hc32 and .vm32 files by itself")
	}
	data := os.Getenv("XDG_DATA_HOME")
	if data == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		data = filepath.Join(home, ".local", "share")
	}
	mime, desktop := filepath.Join(data, "mime", "packages", "espcrypt.xml"), filepath.Join(data, "applications", "espcrypt.desktop")
	on := true
	if v := arg(a, 0); v != "" {
		var err error
		if on, err = onOff(v); err != nil {
			return err
		}
	}
	if on {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		for path, text := range map[string]string{mime: mimePackage, desktop: desktopEntry(exe)} {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
				return err
			}
		}
	} else {
		_ = os.Remove(mime)
		_ = os.Remove(desktop)
	}
	for _, c := range [][]string{{"update-mime-database", filepath.Join(data, "mime")}, {"update-desktop-database", filepath.Join(data, "applications")}} {
		if p, err := exec.LookPath(c[0]); err == nil {
			_ = exec.Command(p, c[1:]...).Run()
		}
	}
	if on {
		for _, t := range []string{"vault", "machine"} {
			if p, err := exec.LookPath("xdg-mime"); err == nil {
				_ = exec.Command(p, "default", "espcrypt.desktop", "application/x-espcrypt-"+t).Run()
			}
		}
		fmt.Println("Your file manager now opens .hc32 and .vm32 files with espcrypt")
		return nil
	}
	fmt.Println("Your file manager no longer opens .hc32 and .vm32 files with espcrypt")
	return nil
}
