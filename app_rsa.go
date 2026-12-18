package main

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/crypto/ssh"

	"espcrypt/internal/espcrypt"
)

// RSAKeyView is an RSA key on the board as the app shows it.
type RSAKeyView struct {
	ID          int    `json:"id"`
	Label       string `json:"label"`
	Bits        int    `json:"bits"`
	Private     bool   `json:"private"`
	Origin      string `json:"origin"`
	Fingerprint string `json:"fingerprint"`
	PEM         string `json:"pem"`
	OpenSSH     string `json:"openssh"`
}

// RSAKeyFile is a key file picked for import, before it is stored.
type RSAKeyFile struct {
	Name            string `json:"name"`
	NeedsPassphrase bool   `json:"needsPassphrase"`
	Private         bool   `json:"private"`
	Bits            int    `json:"bits"`
	Error           string `json:"error"`
}

var pendingRSA struct {
	sync.Mutex
	data []byte
	name string
}

func setPendingRSA(data []byte, name string) {
	pendingRSA.Lock()
	wipeBytes(pendingRSA.data)
	pendingRSA.data, pendingRSA.name = data, name
	pendingRSA.Unlock()
}

func rsaView(k espcrypt.RSAKey) RSAKeyView {
	return RSAKeyView{
		ID: k.ID, Label: k.Label, Bits: k.Bits, Private: k.Private, Origin: k.Origin,
		Fingerprint: espcrypt.RSAFingerprint(k.Public),
		PEM:         espcrypt.RSAPublicPEM(k.Public),
		OpenSSH:     espcrypt.RSAPublicOpenSSH(k.Public, sshComment(k.Label)),
	}
}

func (a *App) rsaDevice() (*vaultDeviceConnection, error) {
	entry, err := a.activeVault()
	if err != nil {
		return nil, err
	}
	if st, ok := entry.Device.LastStatus(time.Minute); ok && st.Version != "" && !st.RSAKeys {
		return nil, fmt.Errorf("%s runs firmware %s, which has no RSA keys yet; update its firmware first", entry.Info.Label, st.Version)
	}
	return entry, nil
}

func rsaError(err error) error {
	if err != nil && strings.Contains(err.Error(), "unknown command") {
		return errors.New("this espvault's firmware has no RSA keys yet; update its firmware first")
	}
	return err
}

func (a *App) ListRSAKeys() ([]RSAKeyView, error) {
	entry, err := a.rsaDevice()
	if err != nil {
		return nil, err
	}
	keys, err := entry.Device.ListRSAKeys()
	if err != nil {
		return nil, rsaError(err)
	}
	out := make([]RSAKeyView, 0, len(keys))
	for _, k := range keys {
		out = append(out, rsaView(k))
	}
	return out, nil
}

// RSAKeySizes: the sizes the board makes.
func (a *App) RSAKeySizes() []int { return espcrypt.RSAKeySizes }

func (a *App) GenerateRSAKey(label string, bits int) (RSAKeyView, error) {
	label = strings.TrimSpace(label)
	if label == "" {
		return RSAKeyView{}, errors.New("give the RSA key a name")
	}
	entry, err := a.rsaDevice()
	if err != nil {
		return RSAKeyView{}, err
	}
	started := time.Now()
	k, millis, err := entry.Device.GenerateRSAKey(label, bits)
	if err != nil {
		a.logf("error", "RSA key generation failed: %v", err)
		return RSAKeyView{}, rsaError(err)
	}
	a.logf("info", "RSA-%d key %q made on %s by its RSA accelerator in %.1f s (%.1f s with the transfer)", k.Bits, label, entry.Info.Label, float64(millis)/1000, time.Since(started).Seconds())
	return rsaView(k), nil
}

// PickRSAKeyFile lets the user choose a key file and says what is in it.
// The file stays in memory (never in the frontend) until ImportPickedRSAKey.
func (a *App) PickRSAKeyFile() (RSAKeyFile, error) {
	p, b, err := a.openFile("Choose an RSA key", runtime.FileFilter{DisplayName: "Keys (*.pem, *.der, *.key, *.pub, id_rsa, *.crt)", Pattern: "*.pem;*.der;*.key;*.pub;*.crt;*.cer;id_rsa*;*"})
	if err != nil {
		return RSAKeyFile{}, err
	}
	if len(b) > 64*1024 {
		wipeBytes(b)
		return RSAKeyFile{}, errors.New("this file is too large to be a key")
	}
	name := strings.TrimSuffix(filepath.Base(p), filepath.Ext(p))
	setPendingRSA(b, name)
	return describeRSA(b, name), nil
}

func describeRSA(b []byte, name string) RSAKeyFile {
	info := RSAKeyFile{Name: name}
	parsed, err := espcrypt.ParseRSAKey(b, "")
	switch {
	case errors.Is(err, espcrypt.ErrPassphraseNeeded):
		info.NeedsPassphrase, info.Private = true, true
	case err != nil:
		info.Error = err.Error()
	default:
		info.Private, info.Bits = parsed.Private, parsed.Bits
		if parsed.Comment != "" && (name == "" || strings.HasSuffix(name, ".pub")) {
			info.Name = parsed.Comment
		}
		parsed.Wipe()
	}
	return info
}

// DescribeRSAKeyText says what pasted text holds, like PickRSAKeyFile.
func (a *App) DescribeRSAKeyText(text string) RSAKeyFile {
	b := []byte(text)
	defer wipeBytes(b)
	return describeRSA(b, "")
}

func (a *App) storeRSA(label string, data []byte, passphrase string) (RSAKeyView, error) {
	label = strings.TrimSpace(label)
	if label == "" {
		return RSAKeyView{}, errors.New("give the RSA key a name")
	}
	parsed, err := espcrypt.ParseRSAKey(data, passphrase)
	if err != nil {
		return RSAKeyView{}, err
	}
	defer parsed.Wipe()
	entry, err := a.rsaDevice()
	if err != nil {
		return RSAKeyView{}, err
	}
	k, err := entry.Device.ImportRSAKey(label, parsed.DER)
	if err != nil {
		a.logf("error", "RSA key import failed: %v", err)
		return RSAKeyView{}, rsaError(err)
	}
	k.Private = parsed.Private
	kind := "public key"
	if parsed.Private {
		kind = "private key"
	}
	a.logf("info", "RSA-%d %s %q stored on %s", k.Bits, kind, label, entry.Info.Label)
	return rsaView(k), nil
}

// ImportPickedRSAKey stores the key file chosen with PickRSAKeyFile.
func (a *App) ImportPickedRSAKey(label, passphrase string) (RSAKeyView, error) {
	pendingRSA.Lock()
	data := append([]byte(nil), pendingRSA.data...)
	pendingRSA.Unlock()
	defer wipeBytes(data)
	if len(data) == 0 {
		return RSAKeyView{}, errors.New("choose a key file first")
	}
	view, err := a.storeRSA(label, data, passphrase)
	if err == nil {
		setPendingRSA(nil, "")
	}
	return view, err
}

// ForgetPickedRSAKey drops a picked key file that was not imported.
func (a *App) ForgetPickedRSAKey() { setPendingRSA(nil, "") }

// ImportRSAKeyText stores a pasted key.
func (a *App) ImportRSAKeyText(label, text, passphrase string) (RSAKeyView, error) {
	b := []byte(text)
	defer wipeBytes(b)
	return a.storeRSA(label, b, passphrase)
}

func (a *App) findRSA(id int) (*vaultDeviceConnection, espcrypt.RSAKey, error) {
	entry, err := a.rsaDevice()
	if err != nil {
		return nil, espcrypt.RSAKey{}, err
	}
	keys, err := entry.Device.ListRSAKeys()
	if err != nil {
		return nil, espcrypt.RSAKey{}, rsaError(err)
	}
	for _, k := range keys {
		if k.ID == id {
			return entry, k, nil
		}
	}
	return nil, espcrypt.RSAKey{}, errors.New("that RSA key is no longer on the board")
}

func (a *App) RenameRSAKey(id int, label string) error {
	label = strings.TrimSpace(label)
	if label == "" {
		return errors.New("give the RSA key a name")
	}
	entry, _, err := a.findRSA(id)
	if err != nil {
		return err
	}
	return entry.Device.RenameDataObject(byte(id), label)
}

func (a *App) DeleteRSAKey(id int) error {
	entry, k, err := a.findRSA(id)
	if err != nil {
		return err
	}
	if err := entry.Device.DeleteDataObject(byte(id)); err != nil {
		return err
	}
	a.logf("warn", "RSA key %q deleted from %s", k.Label, entry.Info.Label)
	return nil
}

// ExportRSAPublicKey saves the public key as PEM or as an OpenSSH line.
func (a *App) ExportRSAPublicKey(id int, format string) (string, error) {
	_, k, err := a.findRSA(id)
	if err != nil {
		return "", err
	}
	v := rsaView(k)
	if format == "openssh" {
		return a.saveFile("Export public key", safeName(k.Label)+".pub", []byte(v.OpenSSH+"\n"))
	}
	return a.saveFile("Export public key", safeName(k.Label)+".pem", []byte(v.PEM))
}

// ExportRSAPrivateKey saves the private key of a stored RSA key, unencrypted,
// as PKCS#8 PEM ("pem") or an OpenSSH private key ("openssh"). The file is
// chosen first; then the board asks for a BOOT press before it hands the key
// out.
func (a *App) ExportRSAPrivateKey(id int, format string) (string, error) {
	entry, k, err := a.findRSA(id)
	if err != nil {
		return "", err
	}
	if !k.Private {
		return "", errors.New("only the public part of this key is stored")
	}
	if st, ok := entry.Device.LastStatus(time.Minute); ok && st.Version != "" && !st.RSAExport {
		return "", fmt.Errorf("firmware %s cannot export private keys yet; update its firmware first", st.Version)
	}
	name := safeName(k.Label) + ".key.pem"
	if format == "openssh" {
		name = safeName(k.Label) + ".id_rsa"
	}
	p, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{Title: "Export private key", DefaultFilename: name})
	if err != nil || p == "" {
		return "", errors.New("cancelled")
	}
	a.logf("info", "Exporting the private RSA key %q: press BOOT on the board", k.Label)
	der, err := entry.Device.ExportRSAPrivateKey(k)
	if err != nil {
		if strings.Contains(err.Error(), "unknown command") {
			return "", errors.New("this firmware cannot export private keys yet; update it first")
		}
		return "", err
	}
	defer clear(der)
	var out []byte
	if format == "openssh" {
		parsed, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return "", err
		}
		block, err := ssh.MarshalPrivateKey(parsed, sshComment(k.Label))
		if err != nil {
			return "", err
		}
		out = pem.EncodeToMemory(block)
		if priv, ok := parsed.(*rsa.PrivateKey); ok {
			priv.D.SetInt64(0)
		}
	} else {
		out = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	defer clear(out)
	if err := os.WriteFile(p, out, 0o600); err != nil {
		return "", err
	}
	a.logf("warn", "Private RSA key %q saved unencrypted to %s", k.Label, p)
	return p, nil
}

// SignFileWithRSAKey signs a file (SHA-256, PKCS#1 v1.5) on the board and
// saves the signature next to it as <file>.sig.
func (a *App) SignFileWithRSAKey(id int) (string, error) {
	entry, k, err := a.findRSA(id)
	if err != nil {
		return "", err
	}
	if !k.Private {
		return "", errors.New("only the public part of this key is stored, so it cannot sign")
	}
	p, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: "Choose a file to sign"})
	if err != nil || p == "" {
		return "", errors.New("cancelled")
	}
	f, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(f)
	sig, err := entry.Device.SignRSA(k, crypto.SHA256, sum[:])
	if err != nil {
		return "", rsaError(err)
	}
	out := p + ".sig"
	if err := os.WriteFile(out, sig, 0o644); err != nil {
		return "", err
	}
	a.logf("info", "Signed %s with RSA key %q (check: openssl dgst -sha256 -verify key.pem -signature %s %s)", filepath.Base(p), k.Label, filepath.Base(out), filepath.Base(p))
	return out, nil
}
