//go:build darwin

package quickunlock

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const Name = "Touch ID"

func helper() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	home, _ := os.UserHomeDir()
	// The helper sits inside the app. The command line has the same name and no
	// helper of its own, so it uses the one of the installed app.
	paths := []string{filepath.Join(filepath.Dir(exe), "espcrypt")}
	for _, dir := range []string{"/Applications", filepath.Join(home, "Applications")} {
		for _, app := range []string{"espcrypt.app", "ESP Crypt.app"} {
			paths = append(paths, filepath.Join(dir, app, "Contents", "MacOS", "espcrypt"))
		}
	}
	self, _ := os.Stat(exe)
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil || info.IsDir() || info.Mode()&0o111 == 0 || os.SameFile(info, self) {
			continue
		}
		return path, nil
	}
	return "", errors.New("the Touch ID helper is missing")
}

func run(timeout time.Duration, stdin []byte, args ...string) ([]byte, error) {
	path, err := helper()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		message := strings.TrimSpace(errOut.String())
		if strings.Contains(strings.ToLower(message), "cancel") || ctx.Err() != nil {
			return nil, ErrCancelled
		}
		if message == "" {
			message = err.Error()
		}
		return nil, errors.New(message)
	}
	return out.Bytes(), nil
}

var availableOnce = sync.OnceValue(func() bool {
	_, err := run(10*time.Second, nil, "available")
	return err == nil
})

func Available() bool { return availableOnce() }

func seal(path string, secret []byte) error {
	_, err := run(15*time.Second, secret, "seal", path)
	return err
}

func open(path, reason string) ([]byte, error) { return run(2*time.Minute, nil, "open", path, reason) }
