// Package gitsign sets Git up to sign commits and tags with an SSH key that
// the espcrypt SSH agent offers.
package gitsign

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"espcrypt/internal/sshagent"
)

type Status struct {
	Git     bool   `json:"git"`
	Email   string `json:"email"`
	Key     string `json:"key"`
	Format  string `json:"format"`
	Sign    bool   `json:"sign"`
	Agent   string `json:"agent"`
	EnvSet  bool   `json:"envSet"`
	EnvLine string `json:"envLine"`
	OS      string `json:"os"`
}

func get(key string) string {
	out, _ := exec.Command("git", "config", "--global", key).Output()
	return strings.TrimSpace(string(out))
}

func GetStatus() Status {
	s := Status{Agent: sshagent.SocketPath(), OS: runtime.GOOS}
	if runtime.GOOS == "windows" {
		s.EnvLine = `setx SSH_AUTH_SOCK \\.\pipe\espcrypt-ssh-agent`
	} else {
		s.EnvLine = "export SSH_AUTH_SOCK=" + sshagent.SocketPath()
	}
	s.EnvSet = os.Getenv("SSH_AUTH_SOCK") == sshagent.SocketPath()
	if _, err := exec.LookPath("git"); err != nil {
		return s
	}
	s.Git = true
	s.Email, s.Key, s.Format = get("user.email"), get("user.signingkey"), get("gpg.format")
	s.Sign = get("commit.gpgsign") == "true"
	return s
}

// Setup makes Git sign with the key in authorized (an authorized_keys line)
// and trust it for email in ~/.config/git/allowed_signers.
func Setup(authorized, email string) error {
	if _, err := exec.LookPath("git"); err != nil {
		return errors.New("Git is not installed")
	}
	email = strings.TrimSpace(email)
	if email == "" || !strings.Contains(email, "@") || strings.ContainsAny(email, " \t\"\n") {
		return errors.New("give the e-mail address your commits use")
	}
	fields := strings.Fields(authorized)
	if len(fields) < 2 {
		return errors.New("no public key")
	}
	pub := fields[0] + " " + fields[1]
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	signers := filepath.Join(home, ".config", "git", "allowed_signers")
	if err := os.MkdirAll(filepath.Dir(signers), 0o700); err != nil {
		return err
	}
	old, err := os.ReadFile(signers)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	line := email + ` namespaces="git" ` + pub + "\n"
	if !bytes.Contains(old, []byte(line)) {
		data := append([]byte(nil), old...)
		if len(data) > 0 && !bytes.HasSuffix(data, []byte("\n")) {
			data = append(data, '\n')
		}
		data = append(data, line...)
		tmp := signers + ".tmp"
		if err := os.WriteFile(tmp, data, 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmp, signers); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	settings := [][2]string{
		{"user.email", email},
		{"gpg.format", "ssh"},
		{"user.signingkey", "key::" + pub},
		{"commit.gpgsign", "true"},
		{"tag.gpgsign", "true"},
		{"gpg.ssh.allowedSignersFile", filepath.ToSlash(signers)},
	}
	if runtime.GOOS == "windows" {
		// Windows' own OpenSSH reaches the agent's named pipe; the ssh-keygen
		// that comes with Git for Windows cannot.
		if p := `C:\Windows\System32\OpenSSH\ssh-keygen.exe`; exists(p) {
			settings = append(settings, [2]string{"gpg.ssh.program", filepath.ToSlash(p)})
		}
	}
	for _, s := range settings {
		if out, err := exec.Command("git", "config", "--global", s[0], s[1]).CombinedOutput(); err != nil {
			return fmt.Errorf("git config %s: %s", s[0], strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// Stop turns commit and tag signing off (the rest stays, for verifying).
func Stop() error {
	for _, key := range []string{"commit.gpgsign", "tag.gpgsign"} {
		if out, err := exec.Command("git", "config", "--global", key, "false").CombinedOutput(); err != nil {
			return fmt.Errorf("git config %s: %s", key, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// SetAgentEnvironment (Windows) points SSH_AUTH_SOCK at the agent for new
// programs.
func SetAgentEnvironment() error {
	if runtime.GOOS != "windows" {
		return errors.New("add the line to your shell profile (~/.profile or ~/.zshrc)")
	}
	if out, err := exec.Command("setx", "SSH_AUTH_SOCK", sshagent.SocketPath()).CombinedOutput(); err != nil {
		return fmt.Errorf("setx: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
