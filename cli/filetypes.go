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
  <mime-type type="application/x-espcrypt-file">
    <comment>espcrypt file</comment>
    <generic-icon name="text-x-generic"/>
    <glob pattern="*.ef32"/>
  </mime-type>
</mime-info>
`

func desktopEntry(exe string) string {
	quoted := `"` + strings.NewReplacer(`\`, `\\\\`, `"`, `\\"`, "`", "\\\\`", `$`, `\\$`, `%`, `%%`).Replace(exe) + `"`
	return "[Desktop Entry]\nType=Application\nName=espcrypt\nComment=Open encrypted vaults and virtual machines\nExec=" + quoted +
		" open --pause %f\nTerminal=true\nNoDisplay=true\nMimeType=application/x-espcrypt-vault;application/x-espcrypt-machine;application/x-espcrypt-file;\n"
}

// fileMenus are "Encrypt with espcrypt" for the menu of the right mouse button:
// one file for each file manager.
func fileMenus(data, exe string) map[string]string {
	sh := "'" + strings.ReplaceAll(exe, "'", `'\''`) + "'"
	// A terminal shows the question for the passphrase.
	script := "#!/bin/sh\n# Made by espcrypt filetypes on\nset -- " + sh + ` encrypt --pause "$@"
for t in xdg-terminal-exec x-terminal-emulator gnome-terminal konsole xfce4-terminal kitty foot alacritty xterm; do
  command -v "$t" >/dev/null 2>&1 || continue
  case "$t" in
    gnome-terminal) exec "$t" -- "$@" ;;
    xdg-terminal-exec|kitty|foot) exec "$t" "$@" ;;
    xfce4-terminal) exec "$t" -x "$@" ;;
    *) exec "$t" -e "$@" ;;
  esac
done
`
	run := filepath.Join(data, "espcrypt", "encrypt.sh")
	quoted := `"` + strings.NewReplacer(`\`, `\\\\`, `"`, `\\"`, "`", "\\\\`", `$`, `\\$`, `%`, `%%`).Replace(run) + `"`
	const name = "Encrypt with espcrypt"
	return map[string]string{
		run: script,
		filepath.Join(data, "nautilus", "scripts", name): script,
		filepath.Join(data, "caja", "scripts", name):     script,
		filepath.Join(data, "nemo", "actions", "espcrypt.nemo_action"): "[Nemo Action]\nName=" + name + "\nComment=Only your espvault can open it\nExec=" + quoted +
			" %F\nIcon-Name=channel-secure-symbolic\nSelection=notnone\nExtensions=any;\nQuote=double\n",
		filepath.Join(data, "kio", "servicemenus", "espcrypt.desktop"): "[Desktop Entry]\nType=Service\nMimeType=application/octet-stream;inode/directory;\nX-KDE-ServiceTypes=KonqPopupMenu/Plugin\nActions=encrypt;\n\n[Desktop Action encrypt]\nName=" + name +
			"\nIcon=document-encrypt\nExec=" + quoted + " %F\n",
	}
}

// renewFileTypes: a new version can have more kinds of files.
func renewFileTypes(exe string) {
	if runtime.GOOS != "linux" {
		return
	}
	if data, err := fileTypesDir(); err == nil {
		if _, err := os.Stat(filepath.Join(data, "applications", "espcrypt.desktop")); err == nil {
			_ = exec.Command(exe, "filetypes", "on").Run()
		}
	}
}

func fileTypesDir() (string, error) {
	if data := os.Getenv("XDG_DATA_HOME"); data != "" {
		return data, nil
	}
	home, err := os.UserHomeDir()
	return filepath.Join(home, ".local", "share"), err
}

func fileTypesCmd(a []string) error {
	if runtime.GOOS != "linux" {
		return errors.New("on macOS and Windows the espcrypt app opens encrypted files by itself")
	}
	data, err := fileTypesDir()
	if err != nil {
		return err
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
		for path, text := range fileMenus(data, exe) {
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				return err
			}
			if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
				return err
			}
		}
	} else {
		for path := range fileMenus(data, "") {
			_ = os.Remove(path)
		}
		_ = os.Remove(mime)
		_ = os.Remove(desktop)
	}
	for _, c := range [][]string{{"update-mime-database", filepath.Join(data, "mime")}, {"update-desktop-database", filepath.Join(data, "applications")}} {
		if p, err := exec.LookPath(c[0]); err == nil {
			_ = exec.Command(p, c[1:]...).Run()
		}
	}
	if on {
		for _, t := range []string{"vault", "machine", "file"} {
			if p, err := exec.LookPath("xdg-mime"); err == nil {
				_ = exec.Command(p, "default", "espcrypt.desktop", "application/x-espcrypt-"+t).Run()
			}
		}
		fmt.Println("Your file manager now opens .hc32, .vm32 and .ef32 files with espcrypt, and has “Encrypt with espcrypt” in the menu of the right mouse button")
		return nil
	}
	fmt.Println("Your file manager no longer works with espcrypt")
	return nil
}
