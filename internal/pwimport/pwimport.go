package pwimport

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"

	"espcrypt/internal/pwdb"
)

type Result struct {
	Format   string         `json:"format"`
	Accounts []pwdb.Account `json:"accounts"`
	Skipped  []string       `json:"skipped"`
}

func Parse(data []byte) (*Result, error) {
	data = decodeText(data)
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, errors.New("this file is empty")
	}
	var res *Result
	var err error
	switch {
	case bytes.HasPrefix(data, []byte("PK\x03\x04")):
		res, err = parseZip(data)
	case trimmed[0] == '{' || trimmed[0] == '[':
		res, err = parseJSON(trimmed)
	case trimmed[0] == '<':
		res, err = parseXML(trimmed)
	default:
		res, err = parseCSV(string(data))
	}
	if err != nil {
		if r := parseLinks(string(data)); r != nil {
			return finish(r), nil
		}
		return nil, err
	}
	if len(res.Accounts) == 0 {
		if r := parseLinks(string(data)); r != nil {
			return finish(r), nil
		}
		if len(res.Skipped) > 0 {
			return nil, fmt.Errorf("no logins were found in this %s file (%s)", res.Format, res.Skipped[0])
		}
		return nil, errors.New("no logins or one-time codes were found in this file")
	}
	return finish(res), nil
}

func finish(r *Result) *Result {
	r.Accounts = combine(r.Accounts)
	for i := range r.Accounts {
		r.Accounts[i].ID = i + 1
		r.Accounts[i].Updated = 0
	}
	return r
}

func decodeText(data []byte) []byte {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if len(data) >= 2 && ((data[0] == 0xff && data[1] == 0xfe) || (data[0] == 0xfe && data[1] == 0xff)) {
		big := data[0] == 0xfe
		var units []uint16
		for i := 2; i+1 < len(data); i += 2 {
			if big {
				units = append(units, uint16(data[i])<<8|uint16(data[i+1]))
			} else {
				units = append(units, uint16(data[i+1])<<8|uint16(data[i]))
			}
		}
		return []byte(string(utf16.Decode(units)))
	}
	return data
}

func parseZip(data []byte) (*Result, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, errors.New("this archive cannot be opened")
	}
	read := func(f *zip.File) []byte {
		rc, err := f.Open()
		if err != nil {
			return nil
		}
		defer rc.Close()
		b, _ := io.ReadAll(io.LimitReader(rc, 64<<20))
		return b
	}
	var best *Result
	files := append([]*zip.File{}, zr.File...)
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	for _, f := range files {
		name := strings.ToLower(f.Name)
		if f.FileInfo().IsDir() || strings.Contains(name, "__macosx") {
			continue
		}
		if !(strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".csv") || strings.HasSuffix(name, ".data") || strings.HasSuffix(name, ".xml")) {
			continue
		}
		res, err := Parse(read(f))
		if err != nil {
			continue
		}
		if best == nil {
			best = res
			continue
		}
		best.Accounts = append(best.Accounts, res.Accounts...)
		best.Skipped = append(best.Skipped, res.Skipped...)
	}
	if best == nil {
		return nil, errors.New("no logins were found in this archive")
	}
	return best, nil
}

func Host(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	h := strings.ToLower(u.Hostname())
	return strings.TrimPrefix(h, "www.")
}

func titleFor(a *pwdb.Account) string {
	for _, u := range a.URLs {
		if h := Host(u); h != "" {
			return h
		}
	}
	if a.Username != "" {
		return a.Username
	}
	return a.Email
}

func clampInt(s string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return def
	}
	return n
}

func combine(list []pwdb.Account) []pwdb.Account {
	out := make([]pwdb.Account, 0, len(list))
	seen := map[string]int{}
	for _, a := range list {
		if a.Title == "" {
			a.Title = titleFor(&a)
		}
		key := strings.ToLower(a.Title) + "\x00" + strings.ToLower(firstNonEmpty(a.Username, a.Email))
		if a.Password == "" && a.TOTP != nil {
			if i, ok := seen[key]; ok && out[i].TOTP == nil {
				out[i].TOTP = a.TOTP
				continue
			}
			for i := range out {
				if out[i].TOTP == nil && strings.EqualFold(out[i].Title, a.Title) {
					out[i].TOTP = a.TOTP
					goto next
				}
			}
		}
		if i, ok := seen[key]; ok && out[i].Password == a.Password {
			if out[i].TOTP == nil {
				out[i].TOTP = a.TOTP
			}
			continue
		}
		seen[key] = len(out)
		out = append(out, a)
	next:
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
