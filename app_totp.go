package main

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

type totpRecord struct {
	Version     int    `json:"version"`
	Secret      string `json:"secret"`
	Algorithm   string `json:"algorithm"`
	Digits      int    `json:"digits"`
	Period      int    `json:"period"`
	BootPresses int    `json:"bootPresses"`
	BootHoldMS  int    `json:"bootHoldMs"`
}

type TOTPSlot struct {
	ID          int    `json:"id"`
	Label       string `json:"label"`
	Code        string `json:"code"`
	Remaining   int    `json:"remaining"`
	Algorithm   string `json:"algorithm"`
	Digits      int    `json:"digits"`
	Period      int    `json:"period"`
	BootPresses int    `json:"bootPresses"`
	BootHoldMS  int    `json:"bootHoldMs"`
}

type TOTPImportItem struct {
	Label     string `json:"label"`
	Secret    string `json:"secret"`
	Algorithm string `json:"algorithm"`
	Digits    int    `json:"digits"`
	Period    int    `json:"period"`
}

var totpURIExpression = regexp.MustCompile(`(?i)otpauth://totp/[^\s<>"']+`)

func (a *App) SelectTOTPImportFile() ([]TOTPImportItem, error) {
	path, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: "Import TOTP accounts", Filters: []runtime.FileFilter{{DisplayName: "Authenticator exports", Pattern: "*"}}})
	if err != nil || path == "" {
		return nil, errors.New("cancelled")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer wipeBytes(data)
	items, err := parseTOTPImport(data)
	if err != nil {
		return nil, err
	}
	a.logf("info", "Read %d TOTP entries from import file %s", len(items), path)
	return items, nil
}

func parseTOTPImport(data []byte) ([]TOTPImportItem, error) {
	text := strings.ReplaceAll(string(data), `\/`, "/")
	text = strings.ReplaceAll(text, "&amp;", "&")
	matches := totpURIExpression.FindAllString(text, -1)
	items := make([]TOTPImportItem, 0, len(matches))
	seen := make(map[string]bool)
	for _, raw := range matches {
		raw = strings.TrimRight(raw, ".,;)]}")
		u, err := url.Parse(raw)
		if err != nil || !strings.EqualFold(u.Scheme, "otpauth") || !strings.EqualFold(u.Host, "totp") {
			continue
		}
		q := u.Query()
		secret := strings.ToUpper(strings.Join(strings.Fields(q.Get("secret")), ""))
		secretBytes, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(secret, "="))
		if err != nil || len(secretBytes) < 10 || len(secretBytes) > 64 {
			wipeBytes(secretBytes)
			continue
		}
		wipeBytes(secretBytes)
		path, err := url.PathUnescape(u.EscapedPath())
		if err != nil {
			continue
		}
		path = strings.TrimPrefix(path, "/")
		issuer, account, hasIssuer := strings.Cut(path, ":")
		if !hasIssuer {
			account = path
			issuer = q.Get("issuer")
		}
		if queryIssuer := q.Get("issuer"); queryIssuer != "" {
			issuer = queryIssuer
		}
		label := strings.TrimSpace(account)
		if issuer != "" && label != "" {
			label = strings.TrimSpace(issuer) + ": " + label
		} else if label == "" {
			label = strings.TrimSpace(issuer)
		}
		if label == "" {
			continue
		}
		algorithm := strings.ToUpper(q.Get("algorithm"))
		if algorithm == "" {
			algorithm = "SHA1"
		}
		if algorithm != "SHA1" && algorithm != "SHA256" && algorithm != "SHA512" {
			continue
		}
		digits, period := 6, 30
		if q.Get("digits") != "" {
			if _, err := fmt.Sscan(q.Get("digits"), &digits); err != nil || (digits != 6 && digits != 7 && digits != 8) {
				continue
			}
		}
		if q.Get("period") != "" {
			if _, err := fmt.Sscan(q.Get("period"), &period); err != nil || period < 15 || period > 120 {
				continue
			}
		}
		key := strings.ToLower(label) + "\x00" + secret
		if seen[key] {
			continue
		}
		seen[key] = true
		items = append(items, TOTPImportItem{Label: label, Secret: secret, Algorithm: algorithm, Digits: digits, Period: period})
	}
	if len(items) == 0 {
		return nil, errors.New("no valid otpauth TOTP URIs were found in this file")
	}
	return items, nil
}

func totpHash(name string) func() hash.Hash {
	switch name {
	case "SHA256":
		return sha256.New
	case "SHA512":
		return sha512.New
	default:
		return sha1.New
	}
}

func makeTOTP(secret []byte, algorithm string, digits, period int, now time.Time) (string, int) {
	remaining := period - int(now.Unix()%int64(period))
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(now.Unix()/int64(period)))
	mac := hmac.New(totpHash(algorithm), secret)
	_, _ = mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := int(sum[len(sum)-1] & 0x0f)
	n := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff
	modulus := uint32(1)
	for i := 0; i < digits; i++ {
		modulus *= 10
	}
	return fmt.Sprintf("%0*d", digits, n%modulus), remaining
}

func (a *App) ListTOTPSlots() ([]TOTPSlot, error) {
	d, err := a.keyStore()
	if err != nil {
		return nil, err
	}
	objects, err := d.ListDataObjects()
	if err != nil {
		return nil, err
	}
	result := make([]TOTPSlot, 0, 8)
	now := time.Now()
	for _, object := range objects {
		if object.App != "TOTP" {
			continue
		}
		data, err := d.ReadDataObject(byte(object.ID))
		if err != nil {
			return nil, err
		}
		var record totpRecord
		if json.Unmarshal(data, &record) != nil || record.Version != 1 {
			wipeBytes(data)
			continue
		}
		if record.Digits < 6 || record.Digits > 8 || record.Period < 15 || record.Period > 120 || (record.Algorithm != "SHA1" && record.Algorithm != "SHA256" && record.Algorithm != "SHA512") {
			wipeBytes(data)
			continue
		}
		secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(record.Secret)
		wipeBytes(data)
		if err != nil {
			continue
		}
		code, remaining := makeTOTP(secret, record.Algorithm, record.Digits, record.Period, now)
		wipeBytes(secret)
		result = append(result, TOTPSlot{ID: object.ID, Label: object.Label, Code: code, Remaining: remaining, Algorithm: record.Algorithm, Digits: record.Digits, Period: record.Period, BootPresses: record.BootPresses, BootHoldMS: record.BootHoldMS})
	}
	return result, nil
}

func (a *App) AddTOTPSlot(label, secret, algorithm string, digits, period, bootPresses, bootHoldMS int) error {
	label = strings.TrimSpace(label)
	secret = strings.ToUpper(strings.Join(strings.Fields(secret), ""))
	if label == "" || len(label) > 64 {
		return errors.New("slot name must contain 1 to 64 characters")
	}
	if digits != 6 && digits != 7 && digits != 8 {
		return errors.New("TOTP slots must use 6, 7, or 8 digits")
	}
	if period < 15 || period > 120 {
		return errors.New("TOTP period must be 15 to 120 seconds")
	}
	if bootPresses < 1 || bootPresses > 8 || bootHoldMS < 0 || bootHoldMS > 5000 {
		return errors.New("BOOT trigger must use 1 to 8 presses and a 0 to 5000 ms hold")
	}
	algorithm = strings.ToUpper(algorithm)
	if algorithm != "SHA1" && algorithm != "SHA256" && algorithm != "SHA512" {
		return errors.New("choose SHA1, SHA256, or SHA512")
	}
	secretBytes, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(secret, "="))
	if err != nil || len(secretBytes) < 10 || len(secretBytes) > 64 {
		wipeBytes(secretBytes)
		return errors.New("enter a valid Base32 secret of 16 to 103 characters")
	}
	defer wipeBytes(secretBytes)
	d, err := a.keyStore()
	if err != nil {
		return err
	}
	objects, err := d.ListDataObjects()
	if err != nil {
		return err
	}
	count := 0
	for _, object := range objects {
		if object.App == "TOTP" {
			count++
			data, readErr := d.ReadDataObject(byte(object.ID))
			if readErr == nil {
				var existing totpRecord
				if json.Unmarshal(data, &existing) == nil && existing.BootPresses == bootPresses && existing.BootHoldMS == bootHoldMS {
					wipeBytes(data)
					return errors.New("another TOTP slot already uses that BOOT trigger")
				}
				wipeBytes(data)
			}
		}
	}
	if count >= 8 {
		return errors.New("all 8 TOTP slots are in use")
	}
	record := totpRecord{Version: 1, Secret: base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secretBytes), Algorithm: algorithm, Digits: digits, Period: period, BootPresses: bootPresses, BootHoldMS: bootHoldMS}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	defer wipeBytes(data)
	if _, err := d.CreateDataObject(label, "TOTP", true, data); err != nil {
		return err
	}
	a.logf("info", "TOTP slot %q programmed in encrypted device storage", label)
	return nil
}

func (a *App) DeleteTOTPSlot(id int) error {
	d, err := a.keyStore()
	if err != nil {
		return err
	}
	objects, err := d.ListDataObjects()
	if err != nil {
		return err
	}
	for _, object := range objects {
		if object.ID == id && object.App == "TOTP" {
			return d.DeleteDataObject(byte(id))
		}
	}
	return errors.New("TOTP slot not found")
}
