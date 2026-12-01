package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"espcrypt/internal/espcrypt"
	"espcrypt/internal/vault"
)

// Slots live in the encrypted device container as data objects with app "TOTP"
// (the name the firmware looks for). A slot holds either a TOTP secret or a
// static password; on espvault (ESP32-S3) a BOOT press pattern types it.
const (
	slotApp          = "TOTP"
	maxSlots         = 8
	maxPasswordChars = 64
	slotKindTOTP     = "totp"
	slotKindPassword = "password"
)

type totpRecord struct {
	Version     int    `json:"version"`
	Kind        string `json:"kind,omitempty"`
	Secret      string `json:"secret,omitempty"`
	Algorithm   string `json:"algorithm,omitempty"`
	Digits      int    `json:"digits,omitempty"`
	Period      int    `json:"period,omitempty"`
	Password    string `json:"password,omitempty"`
	Enter       bool   `json:"enter,omitempty"`
	BootPresses int    `json:"bootPresses"`
	BootHoldMS  int    `json:"bootHoldMs"`
}

func (r totpRecord) kind() string {
	if r.Kind == slotKindPassword {
		return slotKindPassword
	}
	return slotKindTOTP
}

type TOTPSlot struct {
	ID          int    `json:"id"`
	Label       string `json:"label"`
	Kind        string `json:"kind"`
	Code        string `json:"code"`
	Remaining   int    `json:"remaining"`
	Algorithm   string `json:"algorithm"`
	Digits      int    `json:"digits"`
	Period      int    `json:"period"`
	Length      int    `json:"length"`
	Enter       bool   `json:"enter"`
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

// otpauth links in any text: JSON, CSV (iCloud Keychain, 1Password, Bitwarden,
// Aegis, 2FAS …), HTML or plain lists. The label part may contain spaces (some
// exports do not percent-encode it), the query part never does.
var totpURIExpression = regexp.MustCompile(`(?i)otpauth://[a-z]+/[^?\r\n"<>]*\?[^\s"'<>]*`)

func (a *App) SelectTOTPImportFile() ([]TOTPImportItem, error) {
	path, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: "Import TOTP accounts",
	})
	if err != nil || path == "" {
		return nil, errors.New("cancelled")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer wipeBytes(data)
	items, skipped, err := parseTOTPImport(data)
	for _, s := range skipped {
		a.logf("warn", "TOTP import: skipped %s", s)
	}
	if err != nil {
		return nil, err
	}
	a.logf("info", "Read %d TOTP accounts from %s", len(items), path)
	return items, nil
}

type importCandidate struct {
	uri      string
	fallback string // a name from the surrounding CSV row, used when the link has no label
}

// parseTOTPImport finds every otpauth://totp link in an export file. CSV rows
// are read field by field so a link keeps its full label and the row's title
// can name links without one; everything else is searched as plain text.
func parseTOTPImport(data []byte) ([]TOTPImportItem, []string, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if utf16 := decodeUTF16(data); utf16 != nil {
		data = utf16
	}
	text := string(data)
	for _, r := range []struct{ from, to string }{{`\/`, "/"}, {`&`, "&"}, {`=`, "="}, {`=`, "="}, {"&amp;", "&"}} {
		text = strings.ReplaceAll(text, r.from, r.to)
	}

	candidates := csvCandidates(text)
	if len(candidates) == 0 {
		for _, raw := range totpURIExpression.FindAllString(text, -1) {
			candidates = append(candidates, importCandidate{uri: raw})
		}
	}

	items := make([]TOTPImportItem, 0, len(candidates))
	var skipped []string
	seen := make(map[string]bool)
	found := 0
	for _, c := range candidates {
		item, reason := parseOTPAuth(c.uri, c.fallback)
		key := item.Secret
		if reason != "" {
			key = "\x00" + strings.TrimRight(strings.TrimSpace(c.uri), ".,;)]}")
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		found++
		if reason != "" {
			skipped = append(skipped, reason)
			continue
		}
		items = append(items, item)
	}
	if len(items) == 0 {
		switch {
		case found > 0:
			return nil, skipped, fmt.Errorf("found %d otpauth link(s), but none can be used: %s", found, strings.Join(skipped, "; "))
		case strings.Contains(strings.ToLower(text), "otpauth-migration://"):
			return nil, nil, errors.New("this is a Google Authenticator transfer code; export the accounts as otpauth links or from another app instead")
		default:
			return nil, nil, errors.New("no otpauth:// links were found in this file")
		}
	}
	return items, skipped, nil
}

// csvCandidates returns the otpauth links of a CSV export with a name for each
// row (Title, then URL host, then Username), or nothing when the text is not CSV.
func csvCandidates(text string) []importCandidate {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || strings.ContainsAny(trimmed[:1], "{[<") {
		return nil
	}
	var out []importCandidate
	for _, sep := range []rune{',', ';', '\t'} {
		r := csv.NewReader(strings.NewReader(text))
		r.Comma = sep
		r.FieldsPerRecord = -1
		r.LazyQuotes = true
		header := map[string]int{}
		rows := 0
		var found []importCandidate
		for {
			rec, err := r.Read()
			if err == io.EOF {
				break
			}
			if err != nil {
				found = nil
				break
			}
			rows++
			if rows == 1 {
				for i, h := range rec {
					header[strings.ToLower(strings.TrimSpace(h))] = i
				}
			}
			for _, field := range rec {
				f := strings.TrimSpace(field)
				low := strings.ToLower(f)
				i := strings.Index(low, "otpauth://")
				if i < 0 || strings.HasPrefix(low[i:], "otpauth-migration") {
					continue
				}
				uri := f[i:]
				if j := strings.IndexAny(uri, "\r\n\"<>"); j >= 0 {
					uri = uri[:j]
				}
				found = append(found, importCandidate{uri: uri, fallback: rowName(rec, header)})
			}
		}
		if len(found) > 0 {
			out = append(out, found...)
			break
		}
	}
	return out
}

func rowName(rec []string, header map[string]int) string {
	get := func(names ...string) string {
		for _, n := range names {
			if i, ok := header[n]; ok && i < len(rec) {
				if v := strings.TrimSpace(rec[i]); v != "" && !strings.Contains(strings.ToLower(v), "otpauth://") {
					return v
				}
			}
		}
		return ""
	}
	name := get("title", "name", "issuer", "account", "service")
	if name == "" {
		if u, err := url.Parse(get("url", "website", "login_uri", "uri")); err == nil && u.Host != "" {
			name = strings.TrimPrefix(u.Host, "www.")
		}
	}
	user := get("username", "login_username", "login", "email", "user")
	switch {
	case name != "" && user != "" && !strings.Contains(name, user):
		return name + ": " + user
	case name != "":
		return name
	default:
		return user
	}
}

// parseOTPAuth turns one otpauth link into an import item, or says why not.
func parseOTPAuth(raw, fallback string) (TOTPImportItem, string) {
	raw = strings.TrimRight(strings.TrimSpace(raw), ".,;)]}")
	u, err := url.Parse(strings.ReplaceAll(raw, " ", "%20"))
	if err != nil || !strings.EqualFold(u.Scheme, "otpauth") {
		return TOTPImportItem{}, "a link that is not a valid otpauth URI"
	}
	q := u.Query()
	path, err := url.PathUnescape(u.EscapedPath())
	if err != nil {
		path = u.Path
	}
	path = strings.TrimSpace(strings.TrimPrefix(path, "/"))
	issuer, account, hasIssuer := strings.Cut(path, ":")
	if !hasIssuer {
		account, issuer = path, ""
	}
	if queryIssuer := strings.TrimSpace(q.Get("issuer")); queryIssuer != "" {
		issuer = queryIssuer
	}
	issuer, account = strings.TrimSpace(issuer), strings.TrimSpace(account)
	label := account
	switch {
	case issuer != "" && account != "" && !strings.EqualFold(issuer, account):
		label = issuer + ": " + account
	case label == "":
		label = issuer
	}
	if label == "" {
		label = strings.TrimSpace(fallback)
	}
	if label == "" {
		label = "Imported account"
	}
	if len(label) > 64 {
		label = strings.TrimSpace(label[:64])
	}
	name := label
	if !strings.EqualFold(u.Host, "totp") {
		return TOTPImportItem{}, fmt.Sprintf("%s (%s codes are not supported, only TOTP)", name, strings.ToUpper(u.Host))
	}
	secret, ok := normalizeSecret(q.Get("secret"))
	if !ok {
		return TOTPImportItem{}, name + " (missing or invalid secret)"
	}
	algorithm := strings.ToUpper(strings.ReplaceAll(q.Get("algorithm"), "-", ""))
	if algorithm == "" {
		algorithm = "SHA1"
	}
	if algorithm != "SHA1" && algorithm != "SHA256" && algorithm != "SHA512" {
		return TOTPImportItem{}, fmt.Sprintf("%s (algorithm %s is not supported)", name, algorithm)
	}
	digits, period := 6, 30
	if v := strings.TrimSpace(q.Get("digits")); v != "" {
		if _, err := fmt.Sscan(v, &digits); err != nil || digits < 6 || digits > 8 {
			return TOTPImportItem{}, fmt.Sprintf("%s (%s digits are not supported)", name, v)
		}
	}
	if v := strings.TrimSpace(q.Get("period")); v != "" {
		if _, err := fmt.Sscan(v, &period); err != nil || period < 15 || period > 120 {
			return TOTPImportItem{}, fmt.Sprintf("%s (a %s second period is not supported)", name, v)
		}
	}
	return TOTPImportItem{Label: label, Secret: secret, Algorithm: algorithm, Digits: digits, Period: period}, ""
}

// normalizeSecret accepts Base32 in any case, with spaces, dashes or padding.
func normalizeSecret(secret string) (string, bool) {
	secret = strings.ToUpper(strings.Join(strings.Fields(secret), ""))
	secret = strings.TrimRight(strings.ReplaceAll(secret, "-", ""), "=")
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	ok := err == nil && len(b) >= 5 && len(b) <= 64
	wipeBytes(b)
	return secret, ok
}

func decodeUTF16(b []byte) []byte {
	le := len(b) >= 2 && b[0] == 0xff && b[1] == 0xfe
	be := len(b) >= 2 && b[0] == 0xfe && b[1] == 0xff
	if !le && !be {
		return nil
	}
	var sb strings.Builder
	for i := 2; i+1 < len(b); i += 2 {
		v := uint16(b[i]) | uint16(b[i+1])<<8
		if be {
			v = uint16(b[i])<<8 | uint16(b[i+1])
		}
		if v < 0xd800 || v > 0xdfff {
			sb.WriteRune(rune(v))
		}
	}
	return []byte(sb.String())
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

func validTOTPRecord(r totpRecord) bool {
	return r.Digits >= 6 && r.Digits <= 8 && r.Period >= 15 && r.Period <= 120 &&
		(r.Algorithm == "SHA1" || r.Algorithm == "SHA256" || r.Algorithm == "SHA512")
}

// A slot as the app sees it, from either store.
type slotEntry struct {
	ID     int
	Label  string
	Record totpRecord
}

// slotStore is where the slots of the connected espvault live: the firmware's
// own slot store (espcrypt 0.1.17+, typed without unlocking and without the
// app) or, on older firmware and espcrypt lite, data objects in the vault.
type slotStore interface {
	list() ([]slotEntry, error)
	// write stores a slot; id 0 adds one, another id replaces that slot.
	write(id int, label string, data []byte) error
	remove(id int) error
}

func decodeSlot(data []byte) (totpRecord, error) {
	defer wipeBytes(data)
	var record totpRecord
	if json.Unmarshal(data, &record) != nil || record.Version != 1 {
		return totpRecord{}, errors.New("this slot has an unknown format")
	}
	return record, nil
}

type deviceSlotStore struct{ d *espcrypt.Device }

func (s deviceSlotStore) list() ([]slotEntry, error) {
	entries, err := s.d.ListSlots()
	if err != nil {
		return nil, err
	}
	out := make([]slotEntry, 0, len(entries))
	for _, e := range entries {
		data, err := base64.StdEncoding.DecodeString(e.Data)
		if err != nil {
			continue
		}
		record, err := decodeSlot(data)
		if err != nil {
			continue
		}
		out = append(out, slotEntry{ID: e.ID, Label: e.Label, Record: record})
	}
	return out, nil
}

func (s deviceSlotStore) write(id int, label string, data []byte) error {
	_, err := s.d.WriteSlot(id, label, data)
	return err
}

func (s deviceSlotStore) remove(id int) error { return s.d.DeleteSlot(id) }

type vaultSlotStore struct{ d vault.KeyStore }

func (s vaultSlotStore) list() ([]slotEntry, error) {
	objects, err := s.d.ListDataObjects()
	if err != nil {
		return nil, err
	}
	var out []slotEntry
	for _, object := range objects {
		if object.App != slotApp {
			continue
		}
		data, err := s.d.ReadDataObject(byte(object.ID))
		if err != nil {
			if isDeviceLockedErr(err) || strings.HasPrefix(err.Error(), "VAULT_LOCKED") {
				return nil, err
			}
			continue
		}
		record, err := decodeSlot(data)
		if err != nil {
			continue
		}
		out = append(out, slotEntry{ID: object.ID, Label: object.Label, Record: record})
	}
	return out, nil
}

// The vault has no update command: a rewrite stores the new slot first and then
// deletes the old one, so the old slot stays if storing fails.
func (s vaultSlotStore) write(id int, label string, data []byte) error {
	if _, err := s.d.CreateDataObject(label, slotApp, true, data); err != nil {
		return err
	}
	if id > 0 {
		if err := s.d.DeleteDataObject(byte(id)); err != nil {
			return fmt.Errorf("the changed slot was saved, but the old one could not be removed: %w", err)
		}
	}
	return nil
}

func (s vaultSlotStore) remove(id int) error { return s.d.DeleteDataObject(byte(id)) }

// slots picks the store for the connected espvault. With the firmware slot
// store, slots that an older app version put in the vault are moved over once,
// so they type without unlocking too.
func (a *App) slots() (slotStore, error) {
	d, err := a.keyStore()
	if err != nil {
		return nil, err
	}
	dev, ok := d.(*espcrypt.Device)
	if !ok {
		return vaultSlotStore{d}, nil
	}
	if _, err := dev.ListSlots(); err != nil {
		if errors.Is(err, espcrypt.ErrNoSlotStore) {
			return vaultSlotStore{d}, nil
		}
		return nil, err
	}
	a.moveVaultSlots(dev)
	return deviceSlotStore{dev}, nil
}

func (a *App) moveVaultSlots(dev *espcrypt.Device) {
	objects, err := dev.ListDataObjects()
	if err != nil {
		return
	}
	for _, object := range objects {
		if object.App != slotApp {
			continue
		}
		data, err := dev.ReadDataObject(byte(object.ID))
		if err != nil {
			continue
		}
		_, err = dev.WriteSlot(0, object.Label, data)
		wipeBytes(data)
		if err != nil {
			a.logf("warn", "Could not move slot %q out of the vault: %v", object.Label, err)
			continue
		}
		if err := dev.DeleteDataObject(byte(object.ID)); err != nil {
			a.logf("warn", "Slot %q was copied, but the old copy in the vault could not be removed: %v", object.Label, err)
			continue
		}
		a.logf("info", "Slot %q now works without unlocking the espvault", object.Label)
	}
}

func findSlot(store slotStore, id int) (slotEntry, error) {
	entries, err := store.list()
	if err != nil {
		return slotEntry{}, err
	}
	for _, e := range entries {
		if e.ID == id {
			return e, nil
		}
	}
	return slotEntry{}, errors.New("slot not found")
}

func (a *App) ListTOTPSlots() ([]TOTPSlot, error) {
	store, err := a.slots()
	if err != nil {
		return nil, err
	}
	entries, err := store.list()
	if err != nil {
		return nil, err
	}
	result := make([]TOTPSlot, 0, maxSlots)
	now := time.Now()
	for _, e := range entries {
		record := e.Record
		slot := TOTPSlot{ID: e.ID, Label: e.Label, Kind: record.kind(), Enter: record.Enter, BootPresses: record.BootPresses, BootHoldMS: record.BootHoldMS}
		if slot.Kind == slotKindPassword {
			slot.Length = len(record.Password)
			result = append(result, slot)
			continue
		}
		if !validTOTPRecord(record) {
			continue
		}
		secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(record.Secret)
		if err != nil {
			continue
		}
		slot.Code, slot.Remaining = makeTOTP(secret, record.Algorithm, record.Digits, record.Period, now)
		wipeBytes(secret)
		slot.Algorithm, slot.Digits, slot.Period = record.Algorithm, record.Digits, record.Period
		result = append(result, slot)
	}
	return result, nil
}

func checkSlotLabel(label string) (string, error) {
	label = strings.TrimSpace(label)
	if label == "" || len(label) > 64 {
		return "", errors.New("the slot name must contain 1 to 64 characters")
	}
	return label, nil
}

// storeSlot writes a new slot after checking the slot count and that no other
// slot uses the same BOOT trigger.
func (a *App) storeSlot(label string, record totpRecord) error {
	return a.writeSlot(0, label, record)
}

// writeSlot creates a slot, or with replace > 0 rewrites that slot.
func (a *App) writeSlot(replace int, label string, record totpRecord) error {
	if record.BootPresses < 1 || record.BootPresses > 8 || record.BootHoldMS < 0 || record.BootHoldMS > 5000 {
		return errors.New("the BOOT trigger must use 1 to 8 presses and a 0 to 5000 ms hold")
	}
	store, err := a.slots()
	if err != nil {
		return err
	}
	entries, err := store.list()
	if err != nil {
		return err
	}
	count, found := 0, replace == 0
	for _, e := range entries {
		if e.ID == replace {
			found = true
			continue
		}
		count++
		if e.Record.BootPresses == record.BootPresses && e.Record.BootHoldMS == record.BootHoldMS {
			return fmt.Errorf("slot %q already uses that BOOT pattern", e.Label)
		}
	}
	if !found {
		return errors.New("slot not found")
	}
	if count >= maxSlots {
		return fmt.Errorf("all %d slots are in use; delete one first", maxSlots)
	}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	defer wipeBytes(data)
	return store.write(replace, label, data)
}

// UpdateSlot changes the name, BOOT pattern and, for a password slot, the
// password (kept when empty) and the Enter setting. A TOTP secret cannot be
// changed here; add the account again instead.
func (a *App) UpdateSlot(id int, label, password string, enter bool, bootPresses, bootHoldMS int) error {
	label, err := checkSlotLabel(label)
	if err != nil {
		return err
	}
	store, err := a.slots()
	if err != nil {
		return err
	}
	e, err := findSlot(store, id)
	if err != nil {
		return err
	}
	record := e.Record
	if record.kind() == slotKindPassword {
		if password != "" {
			if err := checkSlotPassword(password); err != nil {
				return err
			}
			record.Password = password
		}
		record.Enter = enter
	}
	record.BootPresses, record.BootHoldMS = bootPresses, bootHoldMS
	err = a.writeSlot(id, label, record)
	if err != nil {
		return err
	}
	a.logf("info", "Slot %q updated", label)
	return nil
}

func checkSlotPassword(password string) error {
	if password == "" || len(password) > maxPasswordChars {
		return fmt.Errorf("the password must contain 1 to %d characters", maxPasswordChars)
	}
	for _, c := range password {
		if c < 0x20 || c > 0x7e {
			return errors.New("the password can only contain letters A–Z, digits, spaces and the symbols on a US keyboard")
		}
	}
	return nil
}

func (a *App) AddTOTPSlot(label, secret, algorithm string, digits, period, bootPresses, bootHoldMS int) error {
	label, err := checkSlotLabel(label)
	if err != nil {
		return err
	}
	if digits != 6 && digits != 7 && digits != 8 {
		return errors.New("TOTP codes must have 6, 7 or 8 digits")
	}
	if period < 15 || period > 120 {
		return errors.New("the TOTP period must be 15 to 120 seconds")
	}
	algorithm = strings.ToUpper(strings.ReplaceAll(algorithm, "-", ""))
	if algorithm != "SHA1" && algorithm != "SHA256" && algorithm != "SHA512" {
		return errors.New("choose SHA1, SHA256 or SHA512")
	}
	secret, ok := normalizeSecret(secret)
	if !ok {
		return errors.New("enter a valid Base32 secret (8 to 103 characters, A–Z and 2–7)")
	}
	record := totpRecord{Version: 1, Secret: secret, Algorithm: algorithm, Digits: digits, Period: period, BootPresses: bootPresses, BootHoldMS: bootHoldMS}
	if err := a.storeSlot(label, record); err != nil {
		return err
	}
	a.logf("info", "TOTP slot %q saved on the espvault", label)
	return nil
}

// AddPasswordSlot stores a static password. espvault types it with the US
// keyboard layout, so only printable ASCII is accepted.
func (a *App) AddPasswordSlot(label, password string, enter bool, bootPresses, bootHoldMS int) error {
	label, err := checkSlotLabel(label)
	if err != nil {
		return err
	}
	if err := checkSlotPassword(password); err != nil {
		return err
	}
	record := totpRecord{Version: 1, Kind: slotKindPassword, Password: password, Enter: enter, BootPresses: bootPresses, BootHoldMS: bootHoldMS}
	if err := a.storeSlot(label, record); err != nil {
		return err
	}
	a.logf("info", "Password slot %q saved on the espvault", label)
	return nil
}

// CopySlot copies the current TOTP code or the password of a slot to the
// clipboard and clears the clipboard again after 30 seconds if it still holds it.
func (a *App) CopySlot(id int) error {
	store, err := a.slots()
	if err != nil {
		return err
	}
	e, err := findSlot(store, id)
	if err != nil {
		return err
	}
	record := e.Record
	value := record.Password
	if record.kind() == slotKindTOTP {
		if !validTOTPRecord(record) {
			return errors.New("this TOTP slot has invalid settings")
		}
		secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(record.Secret)
		if err != nil {
			return errors.New("this TOTP slot has an invalid secret")
		}
		value, _ = makeTOTP(secret, record.Algorithm, record.Digits, record.Period, time.Now())
		wipeBytes(secret)
	}
	if err := runtime.ClipboardSetText(a.ctx, value); err != nil {
		return err
	}
	go func() {
		time.Sleep(30 * time.Second)
		if current, err := runtime.ClipboardGetText(a.ctx); err == nil && current == value {
			_ = runtime.ClipboardSetText(a.ctx, "")
		}
	}()
	return nil
}

func (a *App) DeleteTOTPSlot(id int) error {
	store, err := a.slots()
	if err != nil {
		return err
	}
	e, err := findSlot(store, id)
	if err != nil {
		return err
	}
	if err := store.remove(id); err != nil {
		return err
	}
	a.logf("info", "Slot %q deleted", e.Label)
	return nil
}
