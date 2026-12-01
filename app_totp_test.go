package main

import (
	"strings"
	"testing"
)

func TestParseTOTPImportICloudCSV(t *testing.T) {
	csv := string([]byte{0xef, 0xbb, 0xbf}) + "Title,URL,Username,Password,Notes,OTPAuth\r\n" +
		"github.com (jan),https://github.com/,jan,hunter2,,otpauth://totp/GitHub:jan?secret=JBSWY3DPEHPK3PXP&algorithm=SHA1&digits=6&period=30\r\n" +
		"\"Bank, private\",https://www.mybank.nl/login,jan@example.com,pw,\"a note, with comma\",otpauth://totp/My Bank:jan@example.com?secret=gezdgnbvgy3tqojq&issuer=My%20Bank\r\n" +
		"nolabel.example,https://www.nolabel.example/,me,pw,,otpauth://totp/?secret=MFRGGZDFMZTWQ2LK\r\n" +
		"site without 2fa,https://plain.example/,me,pw,,\r\n" +
		"counter,https://hotp.example/,me,pw,,otpauth://hotp/Counter:me?secret=JBSWY3DPEHPK3PXQ&counter=1\r\n"
	items, skipped, err := parseTOTPImport([]byte(csv))
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 3 {
		t.Fatalf("got %d items: %+v", len(items), items)
	}
	want := []string{"GitHub: jan", "My Bank: jan@example.com", "nolabel.example: me"}
	for i, w := range want {
		if items[i].Label != w {
			t.Errorf("item %d label %q, want %q", i, items[i].Label, w)
		}
	}
	if items[1].Secret != "GEZDGNBVGY3TQOJQ" {
		t.Errorf("secret not normalized: %q", items[1].Secret)
	}
	if len(skipped) != 1 || !strings.Contains(skipped[0], "HOTP") {
		t.Errorf("skipped = %v", skipped)
	}
}

func TestParseTOTPImportPlainAndJSON(t *testing.T) {
	text := `{"entries":[{"uri":"otpauth:\/\/totp\/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=8"}]}`
	items, _, err := parseTOTPImport([]byte(text))
	if err != nil || len(items) != 1 || items[0].Digits != 8 || items[0].Label != "Example: alice" {
		t.Fatalf("items=%+v err=%v", items, err)
	}
	lines := "otpauth://totp/One?secret=JBSWY3DPEHPK3PXP\notpauth://totp/Two?secret=MFRGGZDFMZTWQ2LK&period=60\n"
	items, _, err = parseTOTPImport([]byte(lines))
	if err != nil || len(items) != 2 || items[1].Period != 60 {
		t.Fatalf("items=%+v err=%v", items, err)
	}
	if _, _, err := parseTOTPImport([]byte("Title,URL\nx,y\n")); err == nil || !strings.Contains(err.Error(), "no otpauth") {
		t.Fatalf("err = %v", err)
	}
}
