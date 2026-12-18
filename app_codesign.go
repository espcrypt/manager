package main

// Code signing page: Windows programs signed with Authenticode by a key
// with a code-signing certificate on the espvault.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"espcrypt/internal/authenticode"
)

// CodeSigningKey is a key that can sign programs, or why it cannot.
type CodeSigningKey struct {
	ID      int    `json:"id"`
	Label   string `json:"label"`
	AlgName string `json:"algName"`
	Subject string `json:"subject"`
	Issuer  string `json:"issuer"`
	Until   string `json:"until"`
	Self    bool   `json:"selfSigned"`
	Problem string `json:"problem"`
}

// SignedFile is the outcome for one program.
type SignedFile struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	OK          bool   `json:"ok"`
	Message     string `json:"message"`
	Timestamped bool   `json:"timestamped"`
	Replaced    bool   `json:"replaced"`
}

func (a *App) TimestampURL() string { return authenticode.DefaultTimestampURL }

// CodeSigningKeys lists the keys with a certificate, and for each whether
// it can sign Windows programs.
func (a *App) CodeSigningKeys() ([]CodeSigningKey, error) {
	entry, err := a.rsaDevice()
	if err != nil {
		return nil, err
	}
	keys, err := entry.Device.ListRSAKeys()
	if err != nil {
		return nil, rsaError(err)
	}
	out := []CodeSigningKey{}
	for _, k := range keys {
		c := k.Certificate()
		if c == nil {
			continue
		}
		v := CodeSigningKey{ID: k.ID, Label: k.Label, AlgName: k.AlgName(), Subject: c.Subject.CommonName, Issuer: c.Issuer.CommonName,
			Until: c.NotAfter.Local().Format("2006-01-02"), Self: string(c.RawIssuer) == string(c.RawSubject)}
		if !k.Private {
			v.Problem = "only the public key is stored"
		} else if err := authenticode.CheckCertificate(c); err != nil {
			v.Problem = err.Error()
		}
		out = append(out, v)
	}
	return out, nil
}

// SignPrograms lets the user pick Windows programs and signs them in place
// with key id. timestampURL "" signs without a timestamp.
func (a *App) SignPrograms(id int, timestampURL, description string) ([]SignedFile, error) {
	entry, k, err := a.findRSA(id)
	if err != nil {
		return nil, err
	}
	if !k.Private {
		return nil, errors.New("only the public part of this key is stored, so it cannot sign")
	}
	c := k.Certificate()
	if err := authenticode.CheckCertificate(c); err != nil {
		return nil, err
	}
	paths, err := runtime.OpenMultipleFilesDialog(a.ctx, runtime.OpenDialogOptions{Title: "Choose programs to sign",
		Filters: []runtime.FileFilter{{DisplayName: "Windows programs (*.exe, *.dll, *.sys, *.efi, *.ocx, *.scr, *.cpl)", Pattern: "*.exe;*.dll;*.sys;*.efi;*.ocx;*.scr;*.cpl;*.drv;*.mui"}, {DisplayName: "All files", Pattern: "*"}}})
	if err != nil || len(paths) == 0 {
		return nil, errors.New("cancelled")
	}
	keys, err := entry.Device.ListRSAKeys()
	if err != nil {
		return nil, rsaError(err)
	}
	chain := chainFor(c, keys)
	signer := entry.Device.KeySigner(k)
	var out []SignedFile
	for _, p := range paths {
		r := SignedFile{Name: filepath.Base(p), Path: p}
		r.OK, r.Message, r.Timestamped, r.Replaced = a.signProgram(p, func(b []byte) ([]byte, authenticode.Result, error) {
			return authenticode.Sign(b, c, signer, authenticode.Options{Chain: chain, TimestampURL: strings.TrimSpace(timestampURL), Description: strings.TrimSpace(description)})
		})
		if r.OK {
			a.logf("info", "[Code signing] %s signed with %q%s", r.Name, k.Label, map[bool]string{true: " (timestamped)", false: ""}[r.Timestamped])
		} else {
			a.logf("error", "[Code signing] %s: %s", r.Name, r.Message)
		}
		out = append(out, r)
	}
	return out, nil
}

func (a *App) signProgram(p string, sign func([]byte) ([]byte, authenticode.Result, error)) (bool, string, bool, bool) {
	info, err := os.Stat(p)
	if err != nil {
		return false, err.Error(), false, false
	}
	if info.Size() > 1<<30 {
		return false, "larger than 1 GB", false, false
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return false, err.Error(), false, false
	}
	signed, res, err := sign(b)
	if err != nil {
		return false, err.Error(), false, false
	}
	tmp := p + ".signing"
	if err := os.WriteFile(tmp, signed, info.Mode().Perm()); err != nil {
		return false, err.Error(), false, false
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return false, "could not replace the file (is the program running?): " + err.Error(), false, false
	}
	msg := "signed"
	if res.Replaced {
		msg = "signed (the old signature was replaced)"
	}
	return true, msg, res.Timestamped, res.Replaced
}

// CheckProgram says whether a picked program is signed and unchanged since.
func (a *App) CheckProgram() (SignedFile, error) {
	p, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: "Choose a program to check"})
	if err != nil || p == "" {
		return SignedFile{}, errors.New("cancelled")
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return SignedFile{}, err
	}
	r := SignedFile{Name: filepath.Base(p), Path: p}
	signed, err := authenticode.Signed(b)
	switch {
	case err != nil && !signed:
		return r, err
	case err != nil:
		r.Message = "NOT valid: " + err.Error()
	case !signed:
		r.Message = "not signed"
	default:
		r.OK = true
		r.Message = fmt.Sprintf("signed and unchanged since (checked %s); Windows checks who signed it under Properties > Digital Signatures", time.Now().Format("15:04"))
	}
	return r, nil
}
