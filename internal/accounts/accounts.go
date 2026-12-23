// Package accounts is what the app and the command line do with the logins on
// an espvault: show them, take a field out, import them, make a password.
package accounts

import (
	"encoding/base32"
	"errors"
	"sort"
	"strings"
	"time"

	"espcrypt/internal/pwdb"
	"espcrypt/internal/pwimport"
	"espcrypt/internal/slots"
)

// View is an account without its secrets.
type View struct {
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

// List is every account, by title.
func List(db *pwdb.DB, now time.Time) []View {
	out := make([]View, 0, len(db.Accounts))
	for i := range db.Accounts {
		out = append(out, viewOf(&db.Accounts[i], now))
	}
	sort.SliceStable(out, func(i, j int) bool { return strings.ToLower(out[i].Title) < strings.ToLower(out[j].Title) })
	return out
}

func viewOf(acc *pwdb.Account, now time.Time) View {
	v := View{ID: acc.ID, Title: acc.Title, Username: acc.Username, Email: acc.Email, Folder: acc.Folder, URLs: acc.URLs,
		HasPassword: acc.Password != "", HasNotes: acc.Notes != "", Fields: len(acc.Fields), Updated: acc.Updated}
	if v.URLs == nil {
		v.URLs = []string{}
	}
	if acc.TOTP != nil {
		v.HasTOTP, v.Period = true, acc.TOTP.Period
		v.Code, v.Remaining = Code(acc.TOTP, now)
	}
	return v
}

// Code is the 2FA code of now, and for how many seconds it still works.
func Code(t *pwdb.TOTP, now time.Time) (string, int) {
	secret, ok := slots.NormalizeSecret(t.Secret)
	if !ok {
		return "", 0
	}
	raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		return "", 0
	}
	defer slots.Wipe(raw)
	return slots.MakeTOTP(raw, t.Algorithm, t.Digits, t.Period, now)
}

// Get is one account, with its secrets.
func Get(db *pwdb.DB, id int) (pwdb.Account, error) {
	i := db.Find(id)
	if i < 0 {
		return pwdb.Account{}, errors.New("account not found")
	}
	return db.Accounts[i], nil
}

// Put adds an account (ID 0) or changes one, and returns its ID.
func Put(db *pwdb.DB, acc pwdb.Account) (int, error) {
	if strings.TrimSpace(acc.Title) == "" {
		return 0, errors.New("give the account a name")
	}
	now := time.Now().Unix()
	if acc.ID == 0 {
		return db.Add(acc, now), nil
	}
	return acc.ID, db.Update(acc, now)
}

// Field is what to copy: "password", "username", "email" or "code".
func Field(acc pwdb.Account, field string) (string, error) {
	first := func(a, b string) string {
		if a != "" {
			return a
		}
		return b
	}
	value := ""
	switch field {
	case "password":
		value = acc.Password
	case "username":
		value = first(acc.Username, acc.Email)
	case "email":
		value = first(acc.Email, acc.Username)
	case "code":
		if acc.TOTP != nil {
			value, _ = Code(acc.TOTP, time.Now())
		}
	}
	if value == "" {
		return "", errors.New("there is nothing to copy")
	}
	return value, nil
}

// ---- import ----

// ImportRow is one account of a file. Status: "new", "adds" (a password or a
// code to an account that is there) or "same".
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

// Preview tells what importing res would do.
func Preview(db *pwdb.DB, res *pwimport.Result) ImportPreview {
	p := ImportPreview{Format: res.Format, Skipped: res.Skipped, Rows: make([]ImportRow, len(res.Accounts))}
	if p.Skipped == nil {
		p.Skipped = []string{}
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
		p.Rows[i] = row
	}
	return p
}

// Import puts the accounts at indexes into db; the caller saves it.
func Import(db *pwdb.DB, res *pwimport.Result, indexes []int, passwords, codes bool) ImportSummary {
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
		switch db.Merge(acc, now) {
		case pwdb.Added:
			sum.Added++
		case pwdb.Merged:
			sum.Merged++
		default:
			sum.Duplicate++
		}
	}
	sum.Left = len(db.Accounts)
	return sum
}

// ---- a new password ----

const charset = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789-_.!?@#$%&*+="

// Generate makes a password from the random numbers of an espvault. Outside 8
// to 64 characters it is 24 long.
func Generate(random func(size int) ([]byte, error), length int) (string, error) {
	if length < 8 || length > 64 {
		length = 24
	}
	limit := 256 - 256%len(charset)
	out := make([]byte, 0, length)
	for round := 0; round < 8 && len(out) < length; round++ {
		raw, err := random(96)
		if err != nil {
			return "", err
		}
		for _, b := range raw {
			if len(out) < length && int(b) < limit {
				out = append(out, charset[int(b)%len(charset)])
			}
		}
		slots.Wipe(raw)
	}
	if len(out) < length {
		return "", errors.New("the espvault did not return enough random data")
	}
	return string(out), nil
}
