package app

// ESP32 firmware signed for secure boot by an RSA-3072 key on the espvault.

import (
	"crypto/rsa"
	"errors"
	"os"
	"path/filepath"

	"espcrypt/internal/authenticode"
	"espcrypt/internal/espsign"
	"espcrypt/internal/front"
)

type FirmwareKey struct {
	ID     int    `json:"id"`
	Label  string `json:"label"`
	Digest string `json:"digest"` // what a board with secure boot keeps of this key
}

// FirmwareSigningKeys lists the keys that can sign ESP32 firmware.
func (a *App) FirmwareSigningKeys() ([]FirmwareKey, error) {
	entry, err := a.rsaDevice()
	if err != nil {
		return nil, err
	}
	keys, err := entry.Device.ListRSAKeys()
	if err != nil {
		return nil, rsaError(err)
	}
	out := []FirmwareKey{}
	for _, k := range keys {
		if pub, ok := k.Public.(*rsa.PublicKey); ok && k.Private && espsign.Suitable(pub) {
			out = append(out, FirmwareKey{ID: k.ID, Label: k.Label, Digest: espsign.KeyDigest(pub)})
		}
	}
	return out, nil
}

// SignFirmware lets the user pick firmware files and signs them in place.
func (a *App) SignFirmware(id int) ([]SignedFile, error) {
	entry, k, err := a.findRSA(id)
	if err != nil {
		return nil, err
	}
	pub, ok := k.Public.(*rsa.PublicKey)
	switch {
	case !k.Private:
		return nil, errors.New("only the public part of this key is stored, so it cannot sign")
	case !ok || !espsign.Suitable(pub):
		return nil, espsign.ErrKey
	}
	st, err := entry.Device.Status()
	if err != nil {
		return nil, err
	}
	if !st.PSS {
		return nil, errors.New("the firmware on your espvault cannot sign ESP32 firmware yet; update it first")
	}
	paths, err := front.OpenFiles(front.Files{Title: "Choose ESP32 firmware to sign", InPlace: true,
		Filters: []front.Filter{{Name: "ESP32 firmware (*.bin)", Pattern: "*.bin"}}})
	if err != nil || len(paths) == 0 {
		return nil, errors.New("cancelled")
	}
	var out []SignedFile
	for _, p := range paths {
		r := SignedFile{Name: filepath.Base(p), Path: p}
		if i, err := os.Stat(p); err == nil && i.Size() > espsign.MaxSize {
			r.Message = espsign.ErrNotFirmware.Error()
		} else {
			r.OK, r.Message, _, r.Replaced = a.signProgram(p, func(b []byte) ([]byte, authenticode.Result, error) {
				signed, res, err := espsign.Sign(b, pub, func(digest []byte) ([]byte, error) { return entry.Device.SignPSS(k, digest) })
				return signed, authenticode.Result{Replaced: res.Replaced}, err
			})
		}
		if r.OK {
			a.logf("info", "[Code signing] %s signed with %q", r.Name, k.Label)
		} else {
			a.logf("error", "[Code signing] %s: %s", r.Name, r.Message)
		}
		out = append(out, r)
	}
	return out, nil
}

// checkFirmware tells whether firmware is signed, and with which key here.
func (a *App) checkFirmware(r SignedFile, b []byte) SignedFile {
	pub, err := espsign.Check(b)
	switch {
	case errors.Is(err, espsign.ErrNotSigned):
		r.Message = "not signed"
		return r
	case err != nil:
		r.Message = "NOT valid: " + err.Error()
		return r
	}
	r.OK, r.Message = true, "signed and unchanged since, with a key that is not on your espvault"
	keys, err := a.FirmwareSigningKeys()
	if err != nil {
		r.Message = "signed and unchanged since; unlock your espvault to see whether the key is yours"
	}
	for _, k := range keys {
		if k.Digest == espsign.KeyDigest(pub) {
			r.Message = "signed and unchanged since, with your key " + k.Label
		}
	}
	return r
}
