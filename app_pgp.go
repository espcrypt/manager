package main

// OpenPGP and file checks with the RSA keys on the board (internal/pgpkey).

import (
	"errors"
	"os"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"espcrypt/internal/pgpkey"
)

func (a *App) PGPPublicKey(id int) (pgpkey.Key, error) {
	entry, k, err := a.findRSA(id)
	if err != nil {
		return pgpkey.Key{}, err
	}
	key, err := pgpkey.PublicKey(entry.Device, k)
	return key, rsaError(err)
}

func (a *App) ExportPGPPublicKey(id int) (string, error) {
	entry, k, err := a.findRSA(id)
	if err != nil {
		return "", err
	}
	key, err := pgpkey.PublicKey(entry.Device, k)
	if err != nil {
		return "", rsaError(err)
	}
	return a.saveFile("Export PGP public key", safeName(k.Label)+".asc", []byte(key.Armored))
}

func (a *App) SignPGPMessage(id int, text string) (string, error) {
	entry, k, err := a.findRSA(id)
	if err != nil {
		return "", err
	}
	out, err := pgpkey.Sign(entry.Device, k, text)
	return out, rsaError(err)
}

func (a *App) VerifyPGPMessage(text string) (pgpkey.Result, error) {
	entry, err := a.rsaDevice()
	if err != nil {
		return pgpkey.Result{}, err
	}
	keys, err := entry.Device.ListRSAKeys()
	if err != nil {
		return pgpkey.Result{}, rsaError(err)
	}
	return pgpkey.Verify(keys, text)
}

// VerifyFileWithRSAKey checks a file against its signature: <file>.sig if
// it exists, otherwise one you choose.
func (a *App) VerifyFileWithRSAKey(id int) (string, error) {
	_, k, err := a.findRSA(id)
	if err != nil {
		return "", err
	}
	file, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: "Choose the signed file"})
	if err != nil || file == "" {
		return "", errors.New("cancelled")
	}
	sigPath := file + ".sig"
	if _, err := os.Stat(sigPath); err != nil {
		sigPath, err = runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: "Choose its signature (.sig)"})
		if err != nil || sigPath == "" {
			return "", errors.New("cancelled")
		}
	}
	return pgpkey.VerifyFile(k, file, sigPath)
}
