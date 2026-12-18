package pwimport

import (
	"encoding/csv"
	"errors"
	"io"
	"regexp"
	"strings"

	"espcrypt/internal/pwdb"
)

var nonAlnum = regexp.MustCompile(`[^a-z0-9]`)

func norm(s string) string { return nonAlnum.ReplaceAllString(strings.ToLower(s), "") }

var columns = map[string][]string{
	"title":    {"name", "title", "itemname", "account", "accountname", "sitename", "entry", "label", "service", "site"},
	"url":      {"url", "website", "websiteaddress", "weburl", "loginuri", "loginurl", "uri", "hostname", "address", "origin", "webaddress", "domain", "urls", "matchurl", "websites"},
	"username": {"username", "login", "loginusername", "user", "loginname", "userid", "username1", "loginid", "usernameorid"},
	"email":    {"email", "emailaddress", "mail", "loginemail", "emailusername", "email1"},
	"password": {"password", "loginpassword", "pass", "pwd", "passphrase", "password1"},
	"notes":    {"notes", "note", "extra", "comments", "comment", "memo", "description", "remarks"},
	"totp":     {"totp", "otpauth", "otp", "logintotp", "otpsecret", "onetimepassword", "2fa", "totpsecret", "authenticator", "mfa", "otpurl", "totpuri", "twofactor", "authenticatorkey"},
	"folder":   {"folder", "group", "grouping", "category", "vault", "foldername", "path"},
	"type":     {"type", "itemtype", "kind"},
}

var ignored = map[string]bool{
	"favorite": true, "fav": true, "created": true, "createtime": true, "modifytime": true, "modified": true, "updated": true,
	"lastmodified": true, "lastused": true, "timecreated": true, "timelastused": true, "timepasswordchanged": true, "guid": true,
	"httprealm": true, "formactionorigin": true, "reprompt": true, "archived": true, "deleted": true, "datecreated": true,
	"datemodified": true, "timespent": true, "passwordmodified": true, "lastmodifiedtime": true, "creationtime": true, "id": true,
	"uuid": true, "usecount": true, "color": true, "tags": true, "autologin": true, "sharedfolder": true, "icon": true, "customicon": true,
	"modifieddate": true, "createdat": true, "updatedat": true, "state": true, "trashed": true, "shared": true,
}

var skipTypes = map[string]bool{
	"note": true, "securenote": true, "creditcard": true, "card": true, "identity": true, "bankaccount": true, "alias": true,
	"cryptowallet": true, "wifi": true, "document": true, "sshkey": true, "custom": true, "passport": true, "driverlicense": true,
	"softwarelicense": true, "apicredential": true, "server": true, "database": true, "reward": true, "membership": true,
}

func parseCSV(text string) (*Result, error) {
	var rows [][]string
	for _, sep := range []rune{',', ';', '\t'} {
		r := csv.NewReader(strings.NewReader(text))
		r.Comma = sep
		r.FieldsPerRecord = -1
		r.LazyQuotes = true
		var got [][]string
		for {
			rec, err := r.Read()
			if err == io.EOF {
				break
			}
			if err != nil {
				got = nil
				break
			}
			got = append(got, rec)
		}
		if len(got) > 0 && len(got[0]) >= 2 {
			rows = got
			break
		}
	}
	if len(rows) < 2 {
		return nil, errors.New("this file is not a password export that can be recognised")
	}
	header := rows[0]
	index := map[string]int{}
	for i, h := range header {
		n := norm(h)
		if _, dup := index[n]; !dup {
			index[n] = i
		}
	}
	slot := map[string]int{}
	used := map[int]bool{}
	for key, names := range columns {
		slot[key] = -1
		for _, n := range names {
			if i, ok := index[n]; ok && !used[i] {
				slot[key] = i
				used[i] = true
				break
			}
		}
	}
	if slot["password"] < 0 && slot["totp"] < 0 {
		return nil, errors.New("this file has no password or one-time code column")
	}
	res := &Result{Format: guessFormat(index)}
	get := func(row []string, key string) string {
		if i := slot[key]; i >= 0 && i < len(row) {
			return strings.TrimSpace(row[i])
		}
		return ""
	}
	skippedTypes := 0
	for _, row := range rows[1:] {
		if len(row) == 1 && strings.TrimSpace(row[0]) == "" {
			continue
		}
		if t := norm(get(row, "type")); t != "" && skipTypes[t] {
			skippedTypes++
			continue
		}
		a := pwdb.Account{Title: get(row, "title"), Username: get(row, "username"), Email: get(row, "email"), Password: get(row, "password"), Notes: get(row, "notes"), Folder: get(row, "folder")}
		for _, u := range strings.FieldsFunc(get(row, "url"), func(r rune) bool { return r == '\n' || r == ' ' || r == '\r' }) {
			a.URLs = append(a.URLs, u)
		}
		if t, label := ParseTOTP(get(row, "totp")); t != nil {
			a.TOTP = t
			fillFromLabel(&a, label)
		}
		for i, h := range header {
			if used[i] || i >= len(row) || ignored[norm(h)] || strings.TrimSpace(row[i]) == "" || strings.TrimSpace(h) == "" {
				continue
			}
			a.Fields = append(a.Fields, pwdb.Field{Name: strings.TrimSpace(h), Value: strings.TrimSpace(row[i])})
		}
		if a.Password == "" && a.TOTP == nil && a.Username == "" && a.Email == "" {
			continue
		}
		res.Accounts = append(res.Accounts, a)
	}
	if skippedTypes > 0 {
		res.Skipped = append(res.Skipped, plural(skippedTypes, "item")+" that are not logins (notes, cards, identities)")
	}
	return res, nil
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return itoa(n) + " " + word + "s"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func fillFromLabel(a *pwdb.Account, label string) {
	if label == "" {
		return
	}
	parts := strings.SplitN(label, "\x00", 2)
	if a.Title == "" && parts[0] != "" {
		a.Title = parts[0]
	}
	if len(parts) == 2 && a.Username == "" && a.Email == "" && parts[1] != "" {
		if strings.Contains(parts[1], "@") {
			a.Email = parts[1]
		} else {
			a.Username = parts[1]
		}
	}
}

func guessFormat(index map[string]int) string {
	has := func(names ...string) bool {
		for _, n := range names {
			if _, ok := index[n]; !ok {
				return false
			}
		}
		return true
	}
	switch {
	case has("loginuri", "loginpassword"):
		return "Bitwarden"
	case has("otpauth", "title", "url") && has("archived"):
		return "1Password"
	case has("otpauth", "title", "url"):
		return "Apple Passwords"
	case has("createtime", "vault", "email"):
		return "Proton Pass"
	case has("grouping", "fav"):
		return "LastPass"
	case has("httprealm"):
		return "Firefox"
	case has("otpsecret") && has("category"):
		return "Dashlane"
	case has("loginname", "website"):
		return "KeePass"
	case has("websiteaddress", "shared"), has("folder", "title", "login", "websiteaddress"):
		return "Keeper"
	case has("name", "url", "username", "password", "note"):
		return "Chrome, Edge or Brave"
	}
	return "CSV"
}
