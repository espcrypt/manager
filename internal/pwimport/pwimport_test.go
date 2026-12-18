package pwimport

import (
	"archive/zip"
	"bytes"
	"testing"
)

func one(t *testing.T, name, data string) *Result {
	t.Helper()
	res, err := Parse([]byte(data))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return res
}

func TestFormats(t *testing.T) {
	cases := []struct {
		name, data, format string
		count              int
		check              func(*testing.T, *Result)
	}{
		{"chrome", "name,url,username,password,note\nGitHub,https://github.com/login,jeff,pw1,hello\nBank,https://bank.nl,me@x.nl,pw2,\n", "Chrome, Edge or Brave", 2, func(t *testing.T, r *Result) {
			if r.Accounts[0].Password != "pw1" || r.Accounts[0].Notes != "hello" || r.Accounts[1].Username != "me@x.nl" {
				t.Fatal(r.Accounts)
			}
		}},
		{"apple", "Title,URL,Username,Password,Notes,OTPAuth\nExample (me@x.nl),https://example.com,me@x.nl,pw,,otpauth://totp/Example:me@x.nl?secret=JBSWY3DPEHPK3PXP&issuer=Example\n", "Apple Passwords", 1, func(t *testing.T, r *Result) {
			if r.Accounts[0].TOTP == nil || r.Accounts[0].TOTP.Secret != "JBSWY3DPEHPK3PXP" {
				t.Fatal(r.Accounts[0])
			}
		}},
		{"bitwarden csv", "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nWork,1,login,Slack,,,0,https://slack.com,me,pw,JBSWY3DPEHPK3PXP\n,,note,A note,secret text,,0,,,,\n", "Bitwarden", 1, func(t *testing.T, r *Result) {
			if r.Accounts[0].Folder != "Work" || r.Accounts[0].TOTP == nil || len(r.Skipped) != 1 {
				t.Fatal(r.Accounts[0], r.Skipped)
			}
		}},
		{"proton csv", "type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\nlogin,Proton,https://proton.me,me@proton.me,meuser,pw,,otpauth://totp/Proton?secret=JBSWY3DPEHPK3PXP,1,2,Personal\nalias,An alias,,x@y.z,,,,,1,2,Personal\n", "Proton Pass", 1, func(t *testing.T, r *Result) {
			a := r.Accounts[0]
			if a.Email != "me@proton.me" || a.Username != "meuser" || a.Folder != "Personal" || a.TOTP == nil {
				t.Fatal(a)
			}
		}},
		{"firefox", "url,username,password,httpRealm,formActionOrigin,guid,timeCreated\nhttps://www.example.com,u,p,,,{abc},1\n", "Firefox", 1, func(t *testing.T, r *Result) {
			if r.Accounts[0].Title != "example.com" {
				t.Fatal(r.Accounts[0].Title)
			}
		}},
		{"lastpass", "url,username,password,totp,extra,name,grouping,fav\nhttps://a.com,u,p,,note,A,Group,0\n", "LastPass", 1, nil},
		{"semicolon", "name;url;username;password\nA;https://a.com;u;p\n", "CSV", 1, nil},
		{"bitwarden json", `{"encrypted":false,"folders":[{"id":"f1","name":"Work"}],"items":[{"type":1,"name":"Slack","folderId":"f1","login":{"username":"me@x.nl","password":"pw","totp":"JBSWY3DPEHPK3PXP","uris":[{"uri":"https://slack.com"}]}},{"type":2,"name":"note"}]}`, "Bitwarden", 1, func(t *testing.T, r *Result) {
			if r.Accounts[0].Folder != "Work" || r.Accounts[0].Email != "me@x.nl" {
				t.Fatal(r.Accounts[0])
			}
		}},
		{"proton json", `{"version":"1.0","encrypted":false,"vaults":{"s1":{"name":"Personal","items":[{"state":1,"data":{"type":"login","metadata":{"name":"Proton","note":"n"},"content":{"itemEmail":"me@proton.me","itemUsername":"me","password":"pw","urls":["https://proton.me"],"totpUri":"otpauth://totp/P?secret=JBSWY3DPEHPK3PXP"}}},{"state":1,"data":{"type":"note","metadata":{"name":"x"},"content":{}}}]}}}`, "Proton Pass", 1, func(t *testing.T, r *Result) {
			a := r.Accounts[0]
			if a.Email != "me@proton.me" || a.Username != "me" || a.TOTP == nil || a.Folder != "Personal" {
				t.Fatal(a)
			}
		}},
		{"dashlane json", `{"AUTHENTIFIANT":[{"title":"D","domain":"d.com","login":"u","email":"e@x.nl","password":"p","otpSecret":"JBSWY3DPEHPK3PXP"}]}`, "Dashlane", 1, nil},
		{"enpass json", `{"items":[{"title":"E","category":"login","fields":[{"label":"Username","type":"username","value":"u"},{"label":"Password","type":"password","value":"p"},{"label":"Website","type":"url","value":"https://e.com"}]}]}`, "Enpass", 1, nil},
		{"aegis", `{"version":1,"header":{},"db":{"entries":[{"type":"totp","name":"me@x.nl","issuer":"GitHub","info":{"secret":"JBSWY3DPEHPK3PXP","algo":"SHA1","digits":6,"period":30}}]}}`, "Authenticator export", 1, func(t *testing.T, r *Result) {
			if r.Accounts[0].Title != "GitHub" || r.Accounts[0].Email != "me@x.nl" {
				t.Fatal(r.Accounts[0])
			}
		}},
		{"keepass", `<?xml version="1.0"?><KeePassFile><Root><Group><Name>Database</Name><Entry><String><Key>Title</Key><Value>KP</Value></String><String><Key>UserName</Key><Value>u</Value></String><String><Key>Password</Key><Value>p</Value></String><String><Key>URL</Key><Value>https://kp.com</Value></String></Entry><Group><Name>Sub</Name><Entry><String><Key>Title</Key><Value>Deep</Value></String><String><Key>Password</Key><Value>q</Value></String></Entry></Group></Group></Root></KeePassFile>`, "KeePass", 2, func(t *testing.T, r *Result) {
			if r.Accounts[1].Folder != "Sub" {
				t.Fatal(r.Accounts[1])
			}
		}},
		{"links", "otpauth://totp/GitHub:jeff?secret=JBSWY3DPEHPK3PXP&issuer=GitHub\notpauth://totp/Google:me@x.nl?secret=GEZDGNBVGY3TQOJQ&issuer=Google\n", "One-time code links", 2, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := one(t, c.name, c.data)
			if r.Format != c.format || len(r.Accounts) != c.count {
				t.Fatalf("got %q with %d accounts: %+v", r.Format, len(r.Accounts), r.Accounts)
			}
			if c.check != nil {
				c.check(t, r)
			}
		})
	}
}

func TestOnePasswordArchive(t *testing.T) {
	data := `{"accounts":[{"vaults":[{"attrs":{"name":"Private"},"items":[{"categoryUuid":"001","overview":{"title":"Netflix","url":"https://netflix.com"},"details":{"loginFields":[{"designation":"username","value":"me@x.nl"},{"designation":"password","value":"pw"}],"sections":[{"fields":[{"title":"one-time password","value":{"totp":"otpauth://totp/N?secret=JBSWY3DPEHPK3PXP"}}]}]}},{"categoryUuid":"003","overview":{"title":"note"},"details":{}}]}]}]}`
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("export.data")
	w.Write([]byte(data))
	zw.Close()
	r, err := Parse(buf.Bytes())
	if err != nil || len(r.Accounts) != 1 || r.Accounts[0].TOTP == nil || r.Accounts[0].Folder != "Private" {
		t.Fatal(err, r)
	}
}

func TestCombinesCodeWithPassword(t *testing.T) {
	csv := "name,url,username,password,totp\nGitHub,https://github.com,jeff,pw,\nGitHub,,jeff,,otpauth://totp/GitHub:jeff?secret=JBSWY3DPEHPK3PXP&issuer=GitHub\n"
	r := one(t, "combine", csv)
	if len(r.Accounts) != 1 || r.Accounts[0].TOTP == nil || r.Accounts[0].Password != "pw" {
		t.Fatalf("%+v", r.Accounts)
	}
}

func TestEncryptedAndGarbage(t *testing.T) {
	if _, err := Parse([]byte(`{"encrypted":true,"items":[]}`)); err == nil {
		t.Fatal("encrypted export accepted")
	}
	if _, err := Parse([]byte("hello world")); err == nil {
		t.Fatal("garbage accepted")
	}
	if _, err := Parse(nil); err == nil {
		t.Fatal("empty accepted")
	}
}
