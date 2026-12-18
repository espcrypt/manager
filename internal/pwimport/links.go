package pwimport

import (
	"strings"

	"espcrypt/internal/pwdb"
	"espcrypt/internal/slots"
)

func parseLinks(text string) *Result {
	items, skipped, err := slots.ParseImport([]byte(text))
	if err != nil || len(items) == 0 {
		return nil
	}
	res := &Result{Format: "One-time code links", Skipped: skipped}
	for _, it := range items {
		a := pwdb.Account{TOTP: &pwdb.TOTP{Secret: it.Secret, Algorithm: it.Algorithm, Digits: it.Digits, Period: it.Period}}
		label := strings.TrimSpace(it.Label)
		if i := strings.Index(label, ":"); i > 0 {
			a.Title = strings.TrimSpace(label[:i])
			user := strings.TrimSpace(label[i+1:])
			if strings.Contains(user, "@") {
				a.Email = user
			} else {
				a.Username = user
			}
		} else {
			a.Title = label
		}
		res.Accounts = append(res.Accounts, a)
	}
	return res
}
