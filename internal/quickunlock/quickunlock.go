// Package quickunlock keeps the passphrase of an espvault behind the sign-in of
// the computer (Touch ID, Windows Hello), so it is typed only once.
package quickunlock

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"espcrypt/internal/vault"
)

var ErrCancelled = errors.New("cancelled")

var folder = func() string { return filepath.Join(vault.ConfigDir(), "quickunlock") }

func file(board string) (string, error) {
	board = strings.ToUpper(strings.TrimSpace(board))
	if board == "" {
		return "", errors.New("unknown espvault")
	}
	sum := sha256.Sum256([]byte(board))
	return filepath.Join(folder(), hex.EncodeToString(sum[:12])+".json"), nil
}

func Saved(board string) bool {
	path, err := file(board)
	if err != nil {
		return false
	}
	_, err = os.Stat(path)
	return err == nil
}

func Save(board string, secret []byte) error {
	path, err := file(board)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(folder(), 0o700); err != nil {
		return err
	}
	return seal(path, secret)
}

// Open asks the user to confirm with the computer's sign-in and returns the
// passphrase.
func Open(board, reason string) ([]byte, error) {
	path, err := file(board)
	if err != nil {
		return nil, err
	}
	if !Saved(board) {
		return nil, errors.New("no passphrase is saved for this espvault")
	}
	return open(path, reason)
}

func Forget(board string) {
	if path, err := file(board); err == nil {
		_ = os.Remove(path)
	}
}

func ForgetAll() error { return os.RemoveAll(folder()) }

// Count is how many passphrases are kept on this computer.
func Count() int {
	kept, _ := filepath.Glob(filepath.Join(folder(), "*.json"))
	return len(kept)
}
