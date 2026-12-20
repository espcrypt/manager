package pwdb

import (
	"bytes"
	"fmt"
	"math/rand"
	"reflect"
	"testing"
)

func sample() *DB {
	db := &DB{}
	db.Add(Account{Title: "GitHub", Username: "jeff", Email: "jeff@example.com", Password: "Sup3r-secret!", URLs: []string{"https://github.com/login"}, TOTP: &TOTP{Secret: "JBSWY3DPEHPK3PXP", Algorithm: "SHA1", Digits: 6, Period: 30}}, 1800000000)
	db.Add(Account{Title: "GitLab", Username: "jeff", Email: "jeff@example.com", Password: "Sup3r-secret!", URLs: []string{"https://gitlab.com", "https://gitlab.example.org"}, Notes: "work account", Folder: "Dev"}, 1800000100)
	db.Add(Account{Title: "Bank", Email: "jeff@example.com", Password: "ünïcödé 密码 🔐", Fields: []Field{{"PIN", "1234"}, {"Customer number", "99887766"}}, TOTP: &TOTP{Secret: "GEZDGNBVGY3TQOJQ", Algorithm: "SHA512", Digits: 8, Period: 60}}, 1800000200)
	return db
}

func TestRoundTrip(t *testing.T) {
	db := sample()
	data, err := Encode(db)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(data)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(db, got) {
		t.Fatalf("round trip differs:\n%+v\n%+v", db, got)
	}
	again, _ := Encode(got)
	if !bytes.Equal(data, again) {
		t.Fatal("encoding is not stable")
	}
}

func TestEmpty(t *testing.T) {
	data, err := Encode(&DB{})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(data)
	if err != nil || len(got.Accounts) != 0 {
		t.Fatal(err, got)
	}
	if got, err := Decode(nil); err != nil || len(got.Accounts) != 0 {
		t.Fatal(err)
	}
}

func TestSingleSymbol(t *testing.T) {
	db := &DB{}
	db.Add(Account{Title: "a"}, 1800000000)
	data, err := Encode(db)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(data)
	if err != nil || got.Accounts[0].Title != "a" {
		t.Fatal(err, got)
	}
}

func TestSharedStringsAreStoredOnce(t *testing.T) {
	one := &DB{}
	many := &DB{}
	for i := 0; i < 40; i++ {
		a := Account{Title: fmt.Sprintf("Site %d", i), Email: "someone@example.com", Password: "the-same-password-everywhere"}
		many.Add(a, 1800000000)
		if i == 0 {
			one.Add(a, 1800000000)
		}
	}
	a, _ := Encode(one)
	b, _ := Encode(many)
	extra := (len(b) - len(a)) / 39
	if extra > 16 {
		t.Fatalf("every extra account with shared values costs %d bytes", extra)
	}
}

func TestSmallerThanPlainText(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	words := []string{"mail", "shop", "bank", "cloud", "social", "video", "games", "travel", "news", "work"}
	db := &DB{}
	plain := 0
	for i := 0; i < 200; i++ {
		a := Account{Title: words[rng.Intn(10)] + fmt.Sprint(rng.Intn(500)), Email: fmt.Sprintf("user%d@mail.example.com", rng.Intn(4)), Username: fmt.Sprintf("user%d", rng.Intn(4)), URLs: []string{"https://www." + words[rng.Intn(10)] + fmt.Sprint(rng.Intn(500)) + ".com/login"}, Password: fmt.Sprintf("pw-%08x", rng.Uint32())}
		plain += len(a.Title) + len(a.Email) + len(a.Username) + len(a.URLs[0]) + len(a.Password)
		db.Add(a, 1800000000)
	}
	data, err := Encode(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("200 accounts: %d bytes of text became %d bytes", plain, len(data))
	if len(data)*10 > plain*7 {
		t.Fatalf("not compressed enough: %d of %d", len(data), plain)
	}
	if got, err := Decode(data); err != nil || len(got.Accounts) != 200 {
		t.Fatal(err)
	}
}

func TestRandomBytesDoNotCrash(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	good, _ := Encode(sample())
	for i := 0; i < 12000; i++ {
		b := append([]byte{}, good...)
		for k := 0; k < 1+rng.Intn(4); k++ {
			b[rng.Intn(len(b))] = byte(rng.Intn(256))
		}
		if rng.Intn(4) == 0 {
			b = b[:rng.Intn(len(b))]
		}
		_, _ = Decode(b)
	}
}

func TestTooLarge(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	db := &DB{}
	for i := 0; i < 12000; i++ {
		db.Add(Account{Title: fmt.Sprint(rng.Uint64()), Password: fmt.Sprint(rng.Uint64(), rng.Uint64())}, 1800000000)
	}
	if _, err := Encode(db); err == nil {
		t.Fatal("expected the size limit to be enforced")
	}
}

func TestVectorForExtension(t *testing.T) {
	data, _ := Encode(sample())
	t.Logf("hex: %x", data)
}

func TestMerge(t *testing.T) {
	db := &DB{}
	if db.Merge(Account{Title: "GitHub", Username: "jeff", Password: "pw"}, 1800000000) != Added {
		t.Fatal("not added")
	}
	if db.Merge(Account{Title: "github", Username: "JEFF", Password: "pw"}, 1800000001) != Duplicate {
		t.Fatal("not a duplicate")
	}
	if db.Merge(Account{Title: "GitHub", Username: "jeff", TOTP: &TOTP{Secret: "JBSWY3DPEHPK3PXP"}}, 1800000002) != Merged || db.Accounts[0].TOTP == nil {
		t.Fatal("code not merged")
	}
	if len(db.Accounts) != 1 {
		t.Fatal(len(db.Accounts))
	}
}
