package pwimport

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"espcrypt/internal/pwdb"
)

type obj = map[string]any

func str(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		return strings.TrimSpace(fmt.Sprint(x))
	}
	return ""
}

func list(v any) []any {
	l, _ := v.([]any)
	return l
}

func get(o obj, keys ...string) any {
	var cur any = o
	for _, k := range keys {
		m, ok := cur.(obj)
		if !ok {
			return nil
		}
		cur = m[k]
	}
	return cur
}

func parseJSON(data []byte) (*Result, error) {
	var root any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, errors.New("this file is not valid JSON")
	}
	if arr, ok := root.([]any); ok {
		root = obj{"items": arr}
	}
	o, ok := root.(obj)
	if !ok {
		return nil, errors.New("this JSON file is not a password export that can be recognised")
	}
	if enc, _ := o["encrypted"].(bool); enc {
		return nil, errors.New("this export is encrypted; export it again without encryption")
	}
	switch {
	case o["vaults"] != nil && o["accounts"] == nil:
		return parseProton(o), nil
	case o["accounts"] != nil:
		return parseOnePassword(o), nil
	case o["AUTHENTIFIANT"] != nil:
		return parseDashlane(o), nil
	case o["db"] != nil || o["services"] != nil:
		return parseAuthenticators(o), nil
	case o["items"] != nil:
		items := list(o["items"])
		if len(items) > 0 {
			if first, ok := items[0].(obj); ok {
				if first["fields"] != nil && first["login"] == nil {
					return parseEnpass(o), nil
				}
				return parseBitwarden(o), nil
			}
		}
	}
	return nil, errors.New("this JSON file is not a password export that can be recognised")
}

func parseBitwarden(o obj) *Result {
	res := &Result{Format: "Bitwarden"}
	folders := map[string]string{}
	for _, f := range list(o["folders"]) {
		if fo, ok := f.(obj); ok {
			folders[str(fo["id"])] = str(fo["name"])
		}
	}
	other := 0
	for _, it := range list(o["items"]) {
		item, ok := it.(obj)
		if !ok {
			continue
		}
		login, _ := item["login"].(obj)
		if login == nil {
			other++
			continue
		}
		a := pwdb.Account{Title: str(item["name"]), Notes: str(item["notes"]), Folder: folders[str(item["folderId"])], Username: str(login["username"]), Password: str(login["password"])}
		for _, u := range list(login["uris"]) {
			if uo, ok := u.(obj); ok && str(uo["uri"]) != "" {
				a.URLs = append(a.URLs, str(uo["uri"]))
			}
		}
		if t, _ := ParseTOTP(str(login["totp"])); t != nil {
			a.TOTP = t
		}
		for _, f := range list(item["fields"]) {
			if fo, ok := f.(obj); ok && str(fo["name"]) != "" {
				a.Fields = append(a.Fields, pwdb.Field{Name: str(fo["name"]), Value: str(fo["value"])})
			}
		}
		if strings.Contains(a.Username, "@") && a.Email == "" {
			a.Email = a.Username
		}
		res.Accounts = append(res.Accounts, a)
	}
	if other > 0 {
		res.Skipped = append(res.Skipped, plural(other, "item")+" that are not logins (notes, cards, identities)")
	}
	return res
}

func parseProton(o obj) *Result {
	res := &Result{Format: "Proton Pass"}
	vaults, _ := o["vaults"].(obj)
	keys := make([]string, 0, len(vaults))
	for k := range vaults {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	other := 0
	for _, k := range keys {
		vault, _ := vaults[k].(obj)
		folder := str(vault["name"])
		for _, it := range list(vault["items"]) {
			item, ok := it.(obj)
			if !ok {
				continue
			}
			if st, ok := item["state"].(float64); ok && st == 2 {
				continue
			}
			data, _ := item["data"].(obj)
			if str(data["type"]) != "login" {
				other++
				continue
			}
			content, _ := data["content"].(obj)
			a := pwdb.Account{Title: str(get(data, "metadata", "name")), Notes: str(get(data, "metadata", "note")), Folder: folder, Password: str(content["password"]),
				Username: firstNonEmpty(str(content["itemUsername"]), str(content["username"])), Email: str(content["itemEmail"])}
			for _, u := range list(content["urls"]) {
				if s := str(u); s != "" {
					a.URLs = append(a.URLs, s)
				}
			}
			if t, _ := ParseTOTP(str(content["totpUri"])); t != nil {
				a.TOTP = t
			}
			for _, f := range list(data["extraFields"]) {
				if fo, ok := f.(obj); ok && str(fo["fieldName"]) != "" {
					a.Fields = append(a.Fields, pwdb.Field{Name: str(fo["fieldName"]), Value: str(get(fo, "data", "content"))})
				}
			}
			if a.Email == "" && strings.Contains(a.Username, "@") {
				a.Email = a.Username
				a.Username = ""
			}
			res.Accounts = append(res.Accounts, a)
		}
	}
	if other > 0 {
		res.Skipped = append(res.Skipped, plural(other, "item")+" that are not logins (notes, cards, identities, aliases)")
	}
	return res
}

func parseOnePassword(o obj) *Result {
	res := &Result{Format: "1Password"}
	other := 0
	for _, acc := range list(o["accounts"]) {
		ao, _ := acc.(obj)
		for _, v := range list(ao["vaults"]) {
			vo, _ := v.(obj)
			folder := str(get(vo, "attrs", "name"))
			for _, it := range list(vo["items"]) {
				item, _ := it.(obj)
				if str(item["categoryUuid"]) != "001" {
					other++
					continue
				}
				a := pwdb.Account{Title: str(get(item, "overview", "title")), Folder: folder, Notes: str(get(item, "details", "notesPlain"))}
				if u := str(get(item, "overview", "url")); u != "" {
					a.URLs = append(a.URLs, u)
				}
				for _, u := range list(get(item, "overview", "urls")) {
					if uo, ok := u.(obj); ok && str(uo["url"]) != "" && str(uo["url"]) != str(get(item, "overview", "url")) {
						a.URLs = append(a.URLs, str(uo["url"]))
					}
				}
				for _, f := range list(get(item, "details", "loginFields")) {
					fo, _ := f.(obj)
					switch str(fo["designation"]) {
					case "username":
						a.Username = str(fo["value"])
					case "password":
						a.Password = str(fo["value"])
					}
				}
				for _, s := range list(get(item, "details", "sections")) {
					for _, f := range list(get(obj{"s": s}, "s", "fields")) {
						fo, _ := f.(obj)
						value, _ := fo["value"].(obj)
						if t := str(value["totp"]); t != "" {
							if tt, _ := ParseTOTP(t); tt != nil {
								a.TOTP = tt
							}
						} else if text := str(value["string"]); text != "" && str(fo["title"]) != "" {
							a.Fields = append(a.Fields, pwdb.Field{Name: str(fo["title"]), Value: text})
						}
					}
				}
				if strings.Contains(a.Username, "@") {
					a.Email = a.Username
				}
				res.Accounts = append(res.Accounts, a)
			}
		}
	}
	if other > 0 {
		res.Skipped = append(res.Skipped, plural(other, "item")+" that are not logins")
	}
	return res
}

func parseDashlane(o obj) *Result {
	res := &Result{Format: "Dashlane"}
	for _, it := range list(o["AUTHENTIFIANT"]) {
		item, _ := it.(obj)
		a := pwdb.Account{Title: str(item["title"]), Username: firstNonEmpty(str(item["login"]), str(item["secondaryLogin"])), Email: str(item["email"]), Password: str(item["password"]), Notes: str(item["note"])}
		if d := firstNonEmpty(str(item["domain"]), str(item["url"])); d != "" {
			a.URLs = append(a.URLs, d)
		}
		if t, _ := ParseTOTP(str(item["otpSecret"])); t != nil {
			a.TOTP = t
		}
		res.Accounts = append(res.Accounts, a)
	}
	return res
}

func parseEnpass(o obj) *Result {
	res := &Result{Format: "Enpass"}
	other := 0
	for _, it := range list(o["items"]) {
		item, _ := it.(obj)
		if c := str(item["category"]); c != "" && c != "login" && c != "password" {
			other++
			continue
		}
		a := pwdb.Account{Title: str(item["title"]), Notes: str(item["note"])}
		for _, f := range list(item["fields"]) {
			fo, _ := f.(obj)
			value := str(fo["value"])
			if value == "" {
				continue
			}
			switch str(fo["type"]) {
			case "username":
				a.Username = value
			case "email":
				a.Email = value
			case "password":
				a.Password = value
			case "url":
				a.URLs = append(a.URLs, value)
			case "totp":
				if t, _ := ParseTOTP(value); t != nil {
					a.TOTP = t
				}
			default:
				if str(fo["label"]) != "" {
					a.Fields = append(a.Fields, pwdb.Field{Name: str(fo["label"]), Value: value})
				}
			}
		}
		res.Accounts = append(res.Accounts, a)
	}
	if other > 0 {
		res.Skipped = append(res.Skipped, plural(other, "item")+" that are not logins")
	}
	return res
}

func parseAuthenticators(o obj) *Result {
	res := &Result{Format: "Authenticator export"}
	add := func(issuer, name, secret, algo string, digits, period int) {
		if secret == "" {
			return
		}
		a := pwdb.Account{Title: firstNonEmpty(issuer, name), TOTP: &pwdb.TOTP{Secret: secret, Algorithm: algo, Digits: digits, Period: period}}
		if name != "" && name != a.Title {
			if strings.Contains(name, "@") {
				a.Email = name
			} else {
				a.Username = name
			}
		}
		res.Accounts = append(res.Accounts, a)
	}
	num := func(v any, def int) int {
		if f, ok := v.(float64); ok && f > 0 {
			return int(f)
		}
		return def
	}
	for _, e := range list(get(o, "db", "entries")) {
		eo, _ := e.(obj)
		if t := str(eo["type"]); t != "" && t != "totp" {
			continue
		}
		info, _ := eo["info"].(obj)
		add(str(eo["issuer"]), str(eo["name"]), str(info["secret"]), str(info["algo"]), num(info["digits"], 6), num(info["period"], 30))
	}
	for _, s := range list(o["services"]) {
		so, _ := s.(obj)
		otp, _ := so["otp"].(obj)
		add(firstNonEmpty(str(otp["issuer"]), str(so["name"])), str(otp["account"]), str(so["secret"]), str(otp["algorithm"]), num(otp["digits"], 6), num(otp["period"], 30))
	}
	if len(res.Accounts) == 0 && get(o, "db") != nil {
		res.Skipped = append(res.Skipped, "the file is encrypted")
	}
	return res
}
