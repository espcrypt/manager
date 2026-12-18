package pwimport

import (
	"encoding/xml"
	"errors"
	"strings"

	"espcrypt/internal/pwdb"
)

type kpString struct {
	Key   string `xml:"Key"`
	Value string `xml:"Value"`
}

type kpEntry struct {
	Strings []kpString `xml:"String"`
}

type kpGroup struct {
	Name    string    `xml:"Name"`
	Entries []kpEntry `xml:"Entry"`
	Groups  []kpGroup `xml:"Group"`
}

type kpFile struct {
	Root struct {
		Groups []kpGroup `xml:"Group"`
	} `xml:"Root"`
}

func parseXML(data []byte) (*Result, error) {
	var f kpFile
	if err := xml.Unmarshal(data, &f); err != nil || len(f.Root.Groups) == 0 {
		return nil, errors.New("this XML file is not a KeePass export")
	}
	res := &Result{Format: "KeePass"}
	var walk func(g kpGroup, path string)
	walk = func(g kpGroup, path string) {
		if strings.EqualFold(g.Name, "recycle bin") {
			return
		}
		for _, e := range g.Entries {
			a := pwdb.Account{Folder: path}
			for _, s := range e.Strings {
				v := strings.TrimSpace(s.Value)
				if v == "" {
					continue
				}
				switch s.Key {
				case "Title":
					a.Title = v
				case "UserName":
					a.Username = v
				case "Password":
					a.Password = v
				case "URL":
					a.URLs = append(a.URLs, v)
				case "Notes":
					a.Notes = v
				case "otp", "TimeOtp-Secret-Base32", "TOTP Seed":
					if t, _ := ParseTOTP(v); t != nil {
						a.TOTP = t
					}
				default:
					a.Fields = append(a.Fields, pwdb.Field{Name: s.Key, Value: v})
				}
			}
			if strings.Contains(a.Username, "@") {
				a.Email = a.Username
			}
			if a.Password != "" || a.TOTP != nil || a.Username != "" {
				res.Accounts = append(res.Accounts, a)
			}
		}
		for _, sub := range g.Groups {
			p := sub.Name
			if path != "" {
				p = path + " / " + sub.Name
			}
			walk(sub, p)
		}
	}
	for _, g := range f.Root.Groups {
		walk(g, "")
	}
	return res, nil
}
