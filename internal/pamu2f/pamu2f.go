// Package pamu2f helps set up pam-u2f, so the espvault (as a FIDO2
// security key over USB) unlocks sudo and the login screen on Linux and
// macOS. It registers the board with pamu2fcfg, keeps ~/.config/Yubico/
// u2f_keys and tells which line goes in which PAM file. It never edits files
// under /etc itself: a wrong PAM file can lock you out of sudo.
package pamu2f

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Status is what the setup helper shows.
type Status struct {
	OS        string `json:"os"`
	Supported bool   `json:"supported"`
	// Tool: pamu2fcfg is installed (it comes with pam-u2f).
	Tool       bool   `json:"tool"`
	ToolPath   string `json:"toolPath"`
	User       string `json:"user"`
	KeysFile   string `json:"keysFile"`
	Registered int    `json:"registered"`
	// Install is the command that installs pam-u2f here.
	Install string `json:"install"`
	// PamFile and PamLine: where the line goes and the line itself.
	PamFile   string `json:"pamFile"`
	PamLine   string `json:"pamLine"`
	LoginFile string `json:"loginFile"`
	Note      string `json:"note"`
}

// KeysFile is the default file pam_u2f reads for the current user.
func KeysFile() (string, error) {
	if dir := os.Getenv("XDG_CONFIG_HOME"); dir != "" {
		return filepath.Join(dir, "Yubico", "u2f_keys"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "Yubico", "u2f_keys"), nil
}

func userName() string {
	if u, err := user.Current(); err == nil {
		name := u.Username
		if i := strings.LastIndex(name, `\`); i >= 0 {
			name = name[i+1:]
		}
		return name
	}
	return os.Getenv("USER")
}

func linuxInstall() string {
	switch {
	case has("apt-get"):
		return "sudo apt install libpam-u2f pamu2fcfg"
	case has("dnf"):
		return "sudo dnf install pam-u2f pamu2fcfg"
	case has("pacman"):
		return "sudo pacman -S pam-u2f"
	case has("zypper"):
		return "sudo zypper install pam_u2f"
	}
	return "install pam-u2f (often called libpam-u2f) with your package manager"
}

func has(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

// tool finds pamu2fcfg, also where Homebrew puts it.
func tool() string {
	if path, err := exec.LookPath("pamu2fcfg"); err == nil {
		return path
	}
	for _, path := range []string{"/opt/homebrew/bin/pamu2fcfg", "/usr/local/bin/pamu2fcfg"} {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return ""
}

// GetStatus looks what is there already.
func GetStatus() Status {
	st := Status{OS: runtime.GOOS, User: userName()}
	st.KeysFile, _ = KeysFile()
	st.ToolPath = tool()
	st.Tool = st.ToolPath != ""
	st.Registered = count(st.KeysFile, st.User)
	switch runtime.GOOS {
	case "linux":
		st.Supported = true
		st.Install = linuxInstall()
		st.PamFile = "/etc/pam.d/sudo"
		st.PamLine = "auth sufficient pam_u2f.so cue"
		st.LoginFile = "/etc/pam.d/gdm-password (GNOME) or /etc/pam.d/sddm (KDE), and /etc/pam.d/polkit-1 for admin prompts"
		st.Note = "Put the line above the other auth lines (above @include common-auth on Debian and Ubuntu)."
	case "darwin":
		st.Supported = true
		st.Install = "brew install pam-u2f"
		lib := "/opt/homebrew/lib/pam/pam_u2f.so"
		if runtime.GOARCH == "amd64" {
			lib = "/usr/local/lib/pam/pam_u2f.so"
		}
		st.PamFile = "/etc/pam.d/sudo_local"
		st.PamLine = "auth sufficient " + lib + " cue"
		st.Note = "macOS 14 and later keep sudo_local through updates; copy /etc/pam.d/sudo_local.template if the file is not there yet. The macOS login screen does not use PAM for this, so only sudo (and Terminal prompts) take the espvault."
	default:
		st.Note = "Windows only signs in with a security key for work or school (Microsoft Entra) accounts, not for local accounts, so there is nothing to set up here. Passkeys on websites and in Windows Hello for sites work as they are."
	}
	return st
}

// count tells how many credentials the file holds for name.
func count(file, name string) int {
	data, err := os.ReadFile(file)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(line, name+":"); ok && rest != "" {
			return len(strings.Split(rest, ":"))
		}
	}
	return 0
}

// Register makes a new credential on the espvault with pamu2fcfg (press
// BOOT when it blinks) and adds it to the keys file. When the board has a
// passkey PIN, pamu2fcfg asks it in a terminal, so the app then says to run
// it there (TerminalCommand).
func Register(ctx context.Context) (int, error) {
	path := tool()
	if path == "" {
		return 0, errors.New("pamu2fcfg is not installed; install pam-u2f first")
	}
	file, err := KeysFile()
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	// -n: no user name, so the credential can be added to an existing line.
	cmd := exec.CommandContext(ctx, path, "-n")
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errOut.String())
		if strings.Contains(strings.ToLower(msg), "pin") || strings.Contains(strings.ToLower(msg), "tty") {
			return 0, fmt.Errorf("the espvault has a passkey PIN, which pamu2fcfg asks in a terminal; run the command shown below in a terminal (%s)", msg)
		}
		if ctx.Err() != nil {
			return 0, errors.New("no BOOT press in time; try again and press BOOT on the espvault when it blinks")
		}
		if msg == "" {
			msg = err.Error()
		}
		return 0, fmt.Errorf("pamu2fcfg: %s (is the espvault plugged in over USB?)", msg)
	}
	return Add(file, userName(), out.String())
}

// TerminalCommand registers from a terminal, where pamu2fcfg can ask the PIN.
func TerminalCommand() string { return "espcrypt pam register" }

// RegisterInteractive is Register for a terminal: pamu2fcfg asks the PIN
// there itself; only its output (the credential) is kept.
func RegisterInteractive() (int, error) {
	path := tool()
	if path == "" {
		return 0, errors.New("pamu2fcfg is not installed; install pam-u2f first")
	}
	file, err := KeysFile()
	if err != nil {
		return 0, err
	}
	cmd := exec.Command(path, "-n")
	var out bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, &out, os.Stderr
	if err := cmd.Run(); err != nil {
		return 0, fmt.Errorf("pamu2fcfg: %w (is the espvault plugged in over USB?)", err)
	}
	return Add(file, userName(), out.String())
}

// Add puts the credential line pamu2fcfg printed (with or without the user
// name) into file for name, keeping other users' lines. It returns how many
// credentials name has then.
func Add(file, name, printed string) (int, error) {
	cred := strings.TrimSpace(printed)
	if i := strings.Index(cred, ":"); i >= 0 && !strings.Contains(cred[:i], ",") {
		cred = cred[i+1:]
	}
	cred = strings.Trim(cred, ":")
	if cred == "" || !strings.Contains(cred, ",") {
		return 0, errors.New("pamu2fcfg gave no credential")
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return 0, err
	}
	data, err := os.ReadFile(file)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	var lines []string
	found := false
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, name+":") {
			line = strings.TrimRight(line, ":") + ":" + cred
			found = true
		}
		lines = append(lines, line)
	}
	if !found {
		lines = append(lines, name+":"+cred)
	}
	tmp := file + ".new"
	if err := os.WriteFile(tmp, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp, file); err != nil {
		os.Remove(tmp)
		return 0, err
	}
	return count(file, name), nil
}
