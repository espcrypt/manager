// Package slots is the password and TOTP slots of an espvault, shared by the
// app and the command line. A slot holds either a TOTP secret or a static
// password; a BOOT press pattern on the board types it.
package slots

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
	"regexp"
	"strings"
	"time"

	"espcrypt/internal/espcrypt"
	"espcrypt/internal/vault"
)

// Slots live in the encrypted device container as data objects with app "TOTP"
// (the name the firmware looks for), or in the firmware's own slot store.
const (
	App              = "TOTP"
	Max              = 8
	MaxPasswordChars = 64
	KindTOTP         = "totp"
	KindPassword     = "password"
)

type Record struct {
	Version     int    `json:"version"`
	Type        string `json:"kind,omitempty"`
	Secret      string `json:"secret,omitempty"`
	Algorithm   string `json:"algorithm,omitempty"`
	Digits      int    `json:"digits,omitempty"`
	Period      int    `json:"period,omitempty"`
	Password    string `json:"password,omitempty"`
	Enter       bool   `json:"enter,omitempty"`
	BootPresses int    `json:"bootPresses"`
	BootHoldMS  int    `json:"bootHoldMs"`
}

func (r Record) Kind() string {
	if r.Type == KindPassword {
		return KindPassword
	}
	return KindTOTP
}

type ImportItem struct {
	Label     string `json:"label"`
	Secret    string `json:"secret"`
	Algorithm string `json:"algorithm"`
	Digits    int    `json:"digits"`
	Period    int    `json:"period"`
}

func Wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// otpauth links in any text: JSON, CSV (iCloud Keychain, 1Password, Bitwarden,
// Aegis, 2FAS …), HTML or plain lists. The label part may contain spaces (some
// exports do not percent-encode it), the query part never does.
var totpURIExpression = regexp.MustCompile(`(?i)otpauth://[a-z]+/[^?\r\n"<>]*\?[^\s"'<>]*`)

type importCandidate struct {
	uri      string
	fallback string // a name from the surrounding CSV row, used when the link has no label
}

// ParseImport finds every otpauth://totp link in an export file. CSV rows
// are read field by field so a link keeps its full label and the row's title
// can name links without one; everything else is searched as plain text.
func ParseImport(data []byte) ([]ImportItem, []string, error) {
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

	items := make([]ImportItem, 0, len(candidates))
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
func parseOTPAuth(raw, fallback string) (ImportItem, string) {
	raw = strings.TrimRight(strings.TrimSpace(raw), ".,;)]}")
	u, err := url.Parse(strings.ReplaceAll(raw, " ", "%20"))
	if err != nil || !strings.EqualFold(u.Scheme, "otpauth") {
		return ImportItem{}, "a link that is not a valid otpauth URI"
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
		return ImportItem{}, fmt.Sprintf("%s (%s codes are not supported, only TOTP)", name, strings.ToUpper(u.Host))
	}
	secret, ok := NormalizeSecret(q.Get("secret"))
	if !ok {
		return ImportItem{}, name + " (missing or invalid secret)"
	}
	algorithm := strings.ToUpper(strings.ReplaceAll(q.Get("algorithm"), "-", ""))
	if algorithm == "" {
		algorithm = "SHA1"
	}
	if algorithm != "SHA1" && algorithm != "SHA256" && algorithm != "SHA512" {
		return ImportItem{}, fmt.Sprintf("%s (algorithm %s is not supported)", name, algorithm)
	}
	digits, period := 6, 30
	if v := strings.TrimSpace(q.Get("digits")); v != "" {
		if _, err := fmt.Sscan(v, &digits); err != nil || digits < 6 || digits > 8 {
			return ImportItem{}, fmt.Sprintf("%s (%s digits are not supported)", name, v)
		}
	}
	if v := strings.TrimSpace(q.Get("period")); v != "" {
		if _, err := fmt.Sscan(v, &period); err != nil || period < 15 || period > 120 {
			return ImportItem{}, fmt.Sprintf("%s (a %s second period is not supported)", name, v)
		}
	}
	return ImportItem{Label: label, Secret: secret, Algorithm: algorithm, Digits: digits, Period: period}, ""
}

// NormalizeSecret accepts Base32 in any case, with spaces, dashes or padding.
func NormalizeSecret(secret string) (string, bool) {
	secret = strings.ToUpper(strings.Join(strings.Fields(secret), ""))
	secret = strings.TrimRight(strings.ReplaceAll(secret, "-", ""), "=")
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	ok := err == nil && len(b) >= 5 && len(b) <= 64
	Wipe(b)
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

func MakeTOTP(secret []byte, algorithm string, digits, period int, now time.Time) (string, int) {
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

func ValidTOTP(r Record) bool {
	return r.Digits >= 6 && r.Digits <= 8 && r.Period >= 15 && r.Period <= 120 &&
		(r.Algorithm == "SHA1" || r.Algorithm == "SHA256" || r.Algorithm == "SHA512")
}

// A slot as the app sees it, from either store.
type Entry struct {
	ID     int
	Label  string
	Record Record
}

// Store is where the slots of the connected espvault live: the firmware's
// own slot store (espcrypt 0.1.17+, typed without unlocking and without the
// app) or, on older firmware and espcrypt lite, data objects in the vault.
type Store interface {
	List() ([]Entry, error)
	// write stores a slot; id 0 adds one, another id replaces that slot.
	Write(id int, label string, data []byte) error
	Remove(id int) error
}

func decode(data []byte) (Record, error) {
	defer Wipe(data)
	var record Record
	if json.Unmarshal(data, &record) != nil || record.Version != 1 {
		return Record{}, errors.New("this slot has an unknown format")
	}
	return record, nil
}

type DeviceStore struct{ D *espcrypt.Device }

func (s DeviceStore) List() ([]Entry, error) {
	entries, err := s.D.ListSlots()
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(entries))
	for _, e := range entries {
		data, err := base64.StdEncoding.DecodeString(e.Data)
		if err != nil {
			continue
		}
		record, err := decode(data)
		if err != nil {
			continue
		}
		out = append(out, Entry{ID: e.ID, Label: e.Label, Record: record})
	}
	return out, nil
}

func (s DeviceStore) Write(id int, label string, data []byte) error {
	_, err := s.D.WriteSlot(id, label, data)
	return err
}

func (s DeviceStore) Remove(id int) error { return s.D.DeleteSlot(id) }

type VaultStore struct{ D vault.KeyStore }

func (s VaultStore) List() ([]Entry, error) {
	objects, err := s.D.ListDataObjects()
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, object := range objects {
		if object.App != App {
			continue
		}
		data, err := s.D.ReadDataObject(byte(object.ID))
		if err != nil {
			if strings.HasPrefix(err.Error(), vault.ErrDeviceLocked) || strings.HasPrefix(err.Error(), "VAULT_LOCKED") {
				return nil, err
			}
			continue
		}
		record, err := decode(data)
		if err != nil {
			continue
		}
		out = append(out, Entry{ID: object.ID, Label: object.Label, Record: record})
	}
	return out, nil
}

// The vault has no update command: a rewrite stores the new slot first and then
// deletes the old one, so the old slot stays if storing fails.
func (s VaultStore) Write(id int, label string, data []byte) error {
	if _, err := s.D.CreateDataObject(label, App, true, data); err != nil {
		return err
	}
	if id > 0 {
		if err := s.D.DeleteDataObject(byte(id)); err != nil {
			return fmt.Errorf("the changed slot was saved, but the old one could not be removed: %w", err)
		}
	}
	return nil
}

func (s VaultStore) Remove(id int) error { return s.D.DeleteDataObject(byte(id)) }

// Slot is one slot as a list shows it, with the current code of a TOTP slot.
type Slot struct {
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

// For picks the store of a board. With the firmware slot store, slots that an
// older version put in the vault are moved over once, so they type without
// unlocking too. log may be nil.
func For(d vault.KeyStore, log func(level, format string, args ...any)) (Store, error) {
	dev, ok := d.(*espcrypt.Device)
	if !ok {
		return VaultStore{d}, nil
	}
	if _, err := dev.ListSlots(); err != nil {
		if errors.Is(err, espcrypt.ErrNoSlotStore) {
			return VaultStore{d}, nil
		}
		return nil, err
	}
	moveVaultSlots(dev, log)
	return DeviceStore{dev}, nil
}

func moveVaultSlots(dev *espcrypt.Device, log func(level, format string, args ...any)) {
	if log == nil {
		log = func(string, string, ...any) {}
	}
	objects, err := dev.ListDataObjects()
	if err != nil {
		return
	}
	for _, object := range objects {
		if object.App != App {
			continue
		}
		data, err := dev.ReadDataObject(byte(object.ID))
		if err != nil {
			continue
		}
		_, err = dev.WriteSlot(0, object.Label, data)
		Wipe(data)
		if err != nil {
			log("warn", "Could not move slot %q out of the vault: %v", object.Label, err)
			continue
		}
		if err := dev.DeleteDataObject(byte(object.ID)); err != nil {
			log("warn", "Slot %q was copied, but the old copy in the vault could not be removed: %v", object.Label, err)
			continue
		}
		log("info", "Slot %q now works without unlocking the espvault", object.Label)
	}
}

func Find(store Store, id int) (Entry, error) {
	entries, err := store.List()
	if err != nil {
		return Entry{}, err
	}
	for _, e := range entries {
		if e.ID == id {
			return e, nil
		}
	}
	return Entry{}, errors.New("slot not found")
}

// List returns the slots with the current TOTP codes.
func List(store Store) ([]Slot, error) {
	entries, err := store.List()
	if err != nil {
		return nil, err
	}
	result := make([]Slot, 0, Max)
	now := time.Now()
	for _, e := range entries {
		record := e.Record
		slot := Slot{ID: e.ID, Label: e.Label, Kind: record.Kind(), Enter: record.Enter, BootPresses: record.BootPresses, BootHoldMS: record.BootHoldMS}
		if slot.Kind == KindPassword {
			slot.Length = len(record.Password)
			result = append(result, slot)
			continue
		}
		if !ValidTOTP(record) {
			continue
		}
		secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(record.Secret)
		if err != nil {
			continue
		}
		slot.Code, slot.Remaining = MakeTOTP(secret, record.Algorithm, record.Digits, record.Period, now)
		Wipe(secret)
		slot.Algorithm, slot.Digits, slot.Period = record.Algorithm, record.Digits, record.Period
		result = append(result, slot)
	}
	return result, nil
}

func CheckLabel(label string) (string, error) {
	label = strings.TrimSpace(label)
	if label == "" || len(label) > 64 {
		return "", errors.New("the slot name must contain 1 to 64 characters")
	}
	return label, nil
}

func CheckPassword(password string) error {
	if password == "" || len(password) > MaxPasswordChars {
		return fmt.Errorf("the password must contain 1 to %d characters", MaxPasswordChars)
	}
	for _, c := range password {
		if c < 0x20 || c > 0x7e {
			return errors.New("the password can only contain letters A–Z, digits, spaces and the symbols on a US keyboard")
		}
	}
	return nil
}

// Write creates a slot, or with replace > 0 rewrites that slot, after
// checking the slot count and that no other slot uses the same BOOT trigger.
func Write(store Store, replace int, label string, record Record) error {
	if record.BootPresses < 1 || record.BootPresses > 8 || record.BootHoldMS < 0 || record.BootHoldMS > 5000 {
		return errors.New("the BOOT trigger must use 1 to 8 presses and a 0 to 5000 ms hold")
	}
	entries, err := store.List()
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
	if count >= Max {
		return fmt.Errorf("all %d slots are in use; delete one first", Max)
	}
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	defer Wipe(data)
	return store.Write(replace, label, data)
}

// AddTOTP checks and stores a TOTP account; it returns the cleaned label.
func AddTOTP(store Store, label, secret, algorithm string, digits, period, bootPresses, bootHoldMS int) (string, error) {
	label, err := CheckLabel(label)
	if err != nil {
		return "", err
	}
	if digits != 6 && digits != 7 && digits != 8 {
		return "", errors.New("TOTP codes must have 6, 7 or 8 digits")
	}
	if period < 15 || period > 120 {
		return "", errors.New("the TOTP period must be 15 to 120 seconds")
	}
	algorithm = strings.ToUpper(strings.ReplaceAll(algorithm, "-", ""))
	if algorithm != "SHA1" && algorithm != "SHA256" && algorithm != "SHA512" {
		return "", errors.New("choose SHA1, SHA256 or SHA512")
	}
	secret, ok := NormalizeSecret(secret)
	if !ok {
		return "", errors.New("enter a valid Base32 secret (8 to 103 characters, A–Z and 2–7)")
	}
	record := Record{Version: 1, Secret: secret, Algorithm: algorithm, Digits: digits, Period: period, BootPresses: bootPresses, BootHoldMS: bootHoldMS}
	return label, Write(store, 0, label, record)
}

// AddPassword stores a static password. The board types it with the US
// keyboard layout, so only printable ASCII is accepted.
func AddPassword(store Store, label, password string, enter bool, bootPresses, bootHoldMS int) (string, error) {
	label, err := CheckLabel(label)
	if err != nil {
		return "", err
	}
	if err := CheckPassword(password); err != nil {
		return "", err
	}
	record := Record{Version: 1, Type: KindPassword, Password: password, Enter: enter, BootPresses: bootPresses, BootHoldMS: bootHoldMS}
	return label, Write(store, 0, label, record)
}

// Update changes the name, BOOT pattern and, for a password slot, the
// password (kept when empty) and the Enter setting. A TOTP secret cannot be
// changed; add the account again instead.
func Update(store Store, id int, label, password string, enter bool, bootPresses, bootHoldMS int) (string, error) {
	label, err := CheckLabel(label)
	if err != nil {
		return "", err
	}
	e, err := Find(store, id)
	if err != nil {
		return "", err
	}
	record := e.Record
	if record.Kind() == KindPassword {
		if password != "" {
			if err := CheckPassword(password); err != nil {
				return "", err
			}
			record.Password = password
		}
		record.Enter = enter
	}
	record.BootPresses, record.BootHoldMS = bootPresses, bootHoldMS
	return label, Write(store, id, label, record)
}

// Value is what a slot types: the current TOTP code or the password.
func Value(store Store, id int) (string, error) {
	e, err := Find(store, id)
	if err != nil {
		return "", err
	}
	record := e.Record
	if record.Kind() == KindPassword {
		return record.Password, nil
	}
	if !ValidTOTP(record) {
		return "", errors.New("this TOTP slot has invalid settings")
	}
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(record.Secret)
	if err != nil {
		return "", errors.New("this TOTP slot has an invalid secret")
	}
	defer Wipe(secret)
	code, _ := MakeTOTP(secret, record.Algorithm, record.Digits, record.Period, time.Now())
	return code, nil
}
