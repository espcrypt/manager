package main

import (
	"errors"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"espcrypt/internal/pwdb"
	"espcrypt/internal/pwimport"
	"espcrypt/internal/slots"
)

type AccountView struct {
	ID          int      `json:"id"`
	Title       string   `json:"title"`
	Username    string   `json:"username"`
	Email       string   `json:"email"`
	Folder      string   `json:"folder"`
	URLs        []string `json:"urls"`
	HasPassword bool     `json:"hasPassword"`
	HasNotes    bool     `json:"hasNotes"`
	Fields      int      `json:"fields"`
	HasTOTP     bool     `json:"hasTotp"`
	Code        string   `json:"code"`
	Remaining   int      `json:"remaining"`
	Period      int      `json:"period"`
	Updated     int64    `json:"updated"`
}

type ImportRow struct {
	Index       int    `json:"index"`
	Title       string `json:"title"`
	Username    string `json:"username"`
	Email       string `json:"email"`
	URL         string `json:"url"`
	HasPassword bool   `json:"hasPassword"`
	HasTOTP     bool   `json:"hasTotp"`
	Status      string `json:"status"`
}

type ImportPreview struct {
	Format  string      `json:"format"`
	Rows    []ImportRow `json:"rows"`
	Skipped []string    `json:"skipped"`
}

type ImportSummary struct {
	Added     int `json:"added"`
	Merged    int `json:"merged"`
	Duplicate int `json:"duplicate"`
	Left      int `json:"left"`
}

var passwordState struct {
	sync.Mutex
	db      *pwdb.DB
	device  string
	rev     uint32
	pending *pwimport.Result
}

func (a *App) passwordDevice() (any, string, error) {
	d, err := a.keyStore()
	if err != nil {
		return nil, "", err
	}
	return d, d.Serial(), nil
}

func (a *App) loadPasswords() (*pwdb.DB, any, error) {
	d, serial, err := a.passwordDevice()
	if err != nil {
		return nil, nil, err
	}
	st := a.GetStatus()
	if passwordState.db != nil && passwordState.device == serial && st.Revision != 0 && passwordState.rev == st.Revision {
		return passwordState.db, d, nil
	}
	db, err := pwdb.Load(d)
	if err != nil {
		return nil, nil, err
	}
	passwordState.db, passwordState.device, passwordState.rev = db, serial, st.Revision
	return db, d, nil
}

func (a *App) savePasswords(db *pwdb.DB, d any) error {
	if err := pwdb.Save(d, db); err != nil {
		passwordState.db = nil
		return err
	}
	passwordState.db = nil
	return nil
}

func forgetPasswords() {
	passwordState.Lock()
	passwordState.db, passwordState.pending = nil, nil
	passwordState.Unlock()
}

func viewOf(acc *pwdb.Account, now time.Time) AccountView {
	v := AccountView{ID: acc.ID, Title: acc.Title, Username: acc.Username, Email: acc.Email, Folder: acc.Folder, URLs: acc.URLs,
		HasPassword: acc.Password != "", HasNotes: acc.Notes != "", Fields: len(acc.Fields), Updated: acc.Updated}
	if v.URLs == nil {
		v.URLs = []string{}
	}
	if acc.TOTP != nil {
		v.HasTOTP, v.Period = true, acc.TOTP.Period
		v.Code, v.Remaining = totpCode(acc.TOTP, now)
	}
	return v
}

func totpCode(t *pwdb.TOTP, now time.Time) (string, int) {
	secret, ok := slots.NormalizeSecret(t.Secret)
	if !ok {
		return "", 0
	}
	raw, err := decodeBase32(secret)
	if err != nil {
		return "", 0
	}
	defer slots.Wipe(raw)
	return slots.MakeTOTP(raw, t.Algorithm, t.Digits, t.Period, now)
}

func (a *App) ListAccounts() ([]AccountView, error) {
	passwordState.Lock()
	defer passwordState.Unlock()
	db, _, err := a.loadPasswords()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := make([]AccountView, 0, len(db.Accounts))
	for i := range db.Accounts {
		out = append(out, viewOf(&db.Accounts[i], now))
	}
	sort.SliceStable(out, func(i, j int) bool { return strings.ToLower(out[i].Title) < strings.ToLower(out[j].Title) })
	return out, nil
}

func (a *App) GetAccount(id int) (pwdb.Account, error) {
	passwordState.Lock()
	defer passwordState.Unlock()
	db, _, err := a.loadPasswords()
	if err != nil {
		return pwdb.Account{}, err
	}
	i := db.Find(id)
	if i < 0 {
		return pwdb.Account{}, errors.New("account not found")
	}
	acc := db.Accounts[i]
	if acc.URLs == nil {
		acc.URLs = []string{}
	}
	if acc.Fields == nil {
		acc.Fields = []pwdb.Field{}
	}
	return acc, nil
}

func (a *App) SaveAccount(acc pwdb.Account) (int, error) {
	if strings.TrimSpace(acc.Title) == "" {
		return 0, errors.New("give the account a name")
	}
	passwordState.Lock()
	defer passwordState.Unlock()
	db, d, err := a.loadPasswords()
	if err != nil {
		return 0, err
	}
	now := time.Now().Unix()
	if acc.ID == 0 {
		acc.ID = db.Add(acc, now)
	} else if err := db.Update(acc, now); err != nil {
		return 0, err
	}
	if err := a.savePasswords(db, d); err != nil {
		return 0, err
	}
	a.logf("info", "Account %q saved on the espvault", acc.Title)
	return acc.ID, nil
}

func (a *App) DeleteAccount(id int) error {
	passwordState.Lock()
	defer passwordState.Unlock()
	db, d, err := a.loadPasswords()
	if err != nil {
		return err
	}
	i := db.Find(id)
	if i < 0 {
		return errors.New("account not found")
	}
	title := db.Accounts[i].Title
	_ = db.Delete(id)
	if err := a.savePasswords(db, d); err != nil {
		return err
	}
	a.logf("info", "Account %q deleted", title)
	return nil
}

func (a *App) CopyAccountField(id int, field string) error {
	passwordState.Lock()
	db, _, err := a.loadPasswords()
	if err != nil {
		passwordState.Unlock()
		return err
	}
	i := db.Find(id)
	if i < 0 {
		passwordState.Unlock()
		return errors.New("account not found")
	}
	acc := db.Accounts[i]
	passwordState.Unlock()
	var value string
	switch field {
	case "password":
		value = acc.Password
	case "username":
		value = firstFilled(acc.Username, acc.Email)
	case "email":
		value = firstFilled(acc.Email, acc.Username)
	case "code":
		if acc.TOTP != nil {
			value, _ = totpCode(acc.TOTP, time.Now())
		}
	}
	if value == "" {
		return errors.New("there is nothing to copy")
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

func firstFilled(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func (a *App) SelectPasswordImportFile() (ImportPreview, error) {
	path, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: "Import passwords and codes"})
	if err != nil || path == "" {
		return ImportPreview{}, errors.New("cancelled")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ImportPreview{}, err
	}
	defer wipeBytes(data)
	res, err := pwimport.Parse(data)
	if err != nil {
		return ImportPreview{}, err
	}
	passwordState.Lock()
	defer passwordState.Unlock()
	db, _, err := a.loadPasswords()
	if err != nil {
		return ImportPreview{}, err
	}
	passwordState.pending = res
	preview := ImportPreview{Format: res.Format, Skipped: res.Skipped, Rows: make([]ImportRow, len(res.Accounts))}
	if preview.Skipped == nil {
		preview.Skipped = []string{}
	}
	for i := range res.Accounts {
		acc := &res.Accounts[i]
		row := ImportRow{Index: i, Title: acc.Title, Username: acc.Username, Email: acc.Email, HasPassword: acc.Password != "", HasTOTP: acc.TOTP != nil, Status: "new"}
		if len(acc.URLs) > 0 {
			row.URL = pwimport.Host(acc.URLs[0])
		}
		if j := db.Match(*acc); j >= 0 {
			cur := db.Accounts[j]
			row.Status = "same"
			if (cur.Password == "" && acc.Password != "") || (cur.TOTP == nil && acc.TOTP != nil) {
				row.Status = "adds"
			}
		}
		preview.Rows[i] = row
	}
	a.logf("info", "Read %d accounts (%s) from %s", len(res.Accounts), res.Format, path)
	return preview, nil
}

func (a *App) CommitPasswordImport(indexes []int, passwords, codes bool) (ImportSummary, error) {
	passwordState.Lock()
	defer passwordState.Unlock()
	res := passwordState.pending
	if res == nil {
		return ImportSummary{}, errors.New("choose a file to import first")
	}
	db, d, err := a.loadPasswords()
	if err != nil {
		return ImportSummary{}, err
	}
	now := time.Now().Unix()
	var sum ImportSummary
	for _, i := range indexes {
		if i < 0 || i >= len(res.Accounts) {
			continue
		}
		acc := res.Accounts[i]
		if !passwords {
			acc.Password = ""
		}
		if !codes {
			acc.TOTP = nil
		}
		if acc.Password == "" && acc.TOTP == nil && !(passwords && (acc.Username != "" || acc.Email != "")) {
			continue
		}
		acc.Folder = "" // the app has no folders for accounts
		switch db.Merge(acc, now) {
		case pwdb.Added:
			sum.Added++
		case pwdb.Merged:
			sum.Merged++
		default:
			sum.Duplicate++
		}
	}
	if sum.Added+sum.Merged > 0 {
		if err := a.savePasswords(db, d); err != nil {
			return ImportSummary{}, err
		}
	}
	passwordState.pending = nil
	sum.Left = len(db.Accounts)
	a.logf("info", "Imported %d accounts (%d added, %d merged, %d already there)", sum.Added+sum.Merged, sum.Added, sum.Merged, sum.Duplicate)
	return sum, nil
}

func (a *App) CancelPasswordImport() {
	passwordState.Lock()
	passwordState.pending = nil
	passwordState.Unlock()
}

const passwordCharset = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789-_.!?@#$%&*+="

func (a *App) GeneratePassword(length int) (string, error) {
	if length < 8 || length > 64 {
		length = 24
	}
	d, err := a.keyStore()
	if err != nil {
		return "", err
	}
	limit := 256 - 256%len(passwordCharset)
	out := make([]byte, 0, length)
	for round := 0; round < 8 && len(out) < length; round++ {
		raw, err := d.NewKeyfileBytes(96)
		if err != nil {
			return "", err
		}
		for _, b := range raw {
			if len(out) < length && int(b) < limit {
				out = append(out, passwordCharset[int(b)%len(passwordCharset)])
			}
		}
		slots.Wipe(raw)
	}
	if len(out) < length {
		return "", errors.New("the espvault did not return enough random data")
	}
	return string(out), nil
}
