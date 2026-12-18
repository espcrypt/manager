package pwimport

import (
	"net/url"
	"regexp"
	"strings"

	"espcrypt/internal/pwdb"
)

var base32Secret = regexp.MustCompile(`^[A-Za-z2-7 ]{8,}=*$`)

func ParseTOTP(value string) (*pwdb.TOTP, string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, ""
	}
	if strings.HasPrefix(strings.ToLower(value), "otpauth://") {
		u, err := url.Parse(value)
		if err != nil || !strings.EqualFold(u.Host, "totp") {
			return nil, ""
		}
		q := u.Query()
		secret := q.Get("secret")
		if secret == "" {
			return nil, ""
		}
		label := strings.TrimPrefix(u.Path, "/")
		if un, err := url.PathUnescape(label); err == nil {
			label = un
		}
		t := &pwdb.TOTP{Secret: secret, Algorithm: strings.ToUpper(q.Get("algorithm")), Digits: clampInt(q.Get("digits"), 6), Period: clampInt(q.Get("period"), 30)}
		name := label
		if issuer := q.Get("issuer"); issuer != "" {
			if i := strings.Index(label, ":"); i >= 0 {
				name = strings.TrimSpace(label[i+1:])
			}
			return t, issuer + "\x00" + name
		}
		if i := strings.Index(label, ":"); i >= 0 {
			return t, strings.TrimSpace(label[:i]) + "\x00" + strings.TrimSpace(label[i+1:])
		}
		return t, "\x00" + name
	}
	if base32Secret.MatchString(value) {
		return &pwdb.TOTP{Secret: value, Algorithm: "SHA1", Digits: 6, Period: 30}, ""
	}
	return nil, ""
}
