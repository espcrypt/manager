package pwdb

import (
	"errors"
	"sort"
	"strings"
)

const (
	MaxBytes     = 160 * 1024
	epoch        = 1735689600
	maxStringLen = 4096
)

var magic = []byte{'E', 'P', 'W', 1}

type TOTP struct {
	Secret    string `json:"secret"`
	Algorithm string `json:"algorithm"`
	Digits    int    `json:"digits"`
	Period    int    `json:"period"`
}

type Field struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Account struct {
	ID       int      `json:"id"`
	Title    string   `json:"title"`
	Username string   `json:"username"`
	Email    string   `json:"email"`
	Password string   `json:"password"`
	Notes    string   `json:"notes"`
	Folder   string   `json:"folder"`
	URLs     []string `json:"urls"`
	TOTP     *TOTP    `json:"totp"`
	Fields   []Field  `json:"fields"`
	Updated  int64    `json:"updated"`
}

type DB struct {
	NextID   int       `json:"nextId"`
	Accounts []Account `json:"accounts"`
}

const (
	hasTitle = 1 << iota
	hasUsername
	hasEmail
	hasPassword
	hasNotes
	hasFolder
	hasURLs
	hasTOTP
	hasFields
)

var algorithms = []string{"SHA1", "SHA256", "SHA512"}

func clean(s string) string {
	s = strings.ReplaceAll(s, "\x00", " ")
	if len(s) > maxStringLen {
		end := maxStringLen
		for end > 0 && s[end]&0xC0 == 0x80 {
			end--
		}
		s = s[:end]
	}
	return s
}

func (a *Account) normalize() {
	a.Title, a.Username, a.Email = clean(a.Title), clean(a.Username), clean(a.Email)
	a.Password, a.Notes, a.Folder = clean(a.Password), clean(a.Notes), clean(a.Folder)
	urls := a.URLs[:0:0]
	for _, u := range a.URLs {
		if u = clean(strings.TrimSpace(u)); u != "" {
			urls = append(urls, u)
		}
	}
	a.URLs = urls
	fields := a.Fields[:0:0]
	for _, f := range a.Fields {
		f.Name, f.Value = clean(f.Name), clean(f.Value)
		if f.Name != "" || f.Value != "" {
			fields = append(fields, f)
		}
	}
	a.Fields = fields
	if a.TOTP != nil {
		t := *a.TOTP
		t.Secret = clean(strings.ReplaceAll(strings.ToUpper(strings.TrimSpace(t.Secret)), " ", ""))
		if t.Secret == "" {
			a.TOTP = nil
		} else {
			if t.Algorithm = strings.ToUpper(t.Algorithm); indexOf(algorithms, t.Algorithm) < 0 {
				t.Algorithm = "SHA1"
			}
			if t.Digits < 6 || t.Digits > 8 {
				t.Digits = 6
			}
			if t.Period <= 0 || t.Period > 3600 {
				t.Period = 30
			}
			a.TOTP = &t
		}
	}
}

func indexOf(list []string, v string) int {
	for i, s := range list {
		if s == v {
			return i
		}
	}
	return -1
}

func (db *DB) Add(a Account, now int64) int {
	a.normalize()
	db.NextID++
	a.ID = db.NextID
	a.Updated = now
	db.Accounts = append(db.Accounts, a)
	return a.ID
}

func (db *DB) Find(id int) int {
	for i := range db.Accounts {
		if db.Accounts[i].ID == id {
			return i
		}
	}
	return -1
}

func (db *DB) Update(a Account, now int64) error {
	i := db.Find(a.ID)
	if i < 0 {
		return errors.New("account not found")
	}
	a.normalize()
	a.Updated = now
	db.Accounts[i] = a
	return nil
}

func (db *DB) Delete(id int) error {
	i := db.Find(id)
	if i < 0 {
		return errors.New("account not found")
	}
	db.Accounts = append(db.Accounts[:i], db.Accounts[i+1:]...)
	return nil
}

type stringTable struct {
	index map[string]int
	list  []string
}

func buildTable(db *DB) *stringTable {
	count := map[string]int{}
	first := map[string]int{}
	order := 0
	see := func(s string) {
		if _, ok := first[s]; !ok {
			first[s] = order
			order++
		}
		count[s]++
	}
	for i := range db.Accounts {
		a := &db.Accounts[i]
		for _, s := range []string{a.Title, a.Username, a.Email, a.Password, a.Notes, a.Folder} {
			if s != "" {
				see(s)
			}
		}
		for _, u := range a.URLs {
			see(u)
		}
		if a.TOTP != nil {
			see(a.TOTP.Secret)
		}
		for _, f := range a.Fields {
			// Also when it is empty: a field has no flag that says so.
			see(f.Name)
			see(f.Value)
		}
	}
	list := make([]string, 0, len(count))
	for s := range count {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool {
		if count[list[i]] != count[list[j]] {
			return count[list[i]] > count[list[j]]
		}
		return first[list[i]] < first[list[j]]
	})
	t := &stringTable{index: make(map[string]int, len(list)), list: list}
	for i, s := range list {
		t.index[s] = i
	}
	return t
}

func putVarint(out []byte, v uint64) []byte {
	for v >= 0x80 {
		out = append(out, byte(v)|0x80)
		v >>= 7
	}
	return append(out, byte(v))
}

func Encode(db *DB) ([]byte, error) {
	for i := range db.Accounts {
		db.Accounts[i].normalize()
	}
	table := buildTable(db)
	out := append([]byte{}, magic...)
	out = putVarint(out, uint64(db.NextID))
	out = putVarint(out, uint64(len(table.list)))
	if len(table.list) > 0 {
		stream := make([]byte, 0, 1024)
		for _, s := range table.list {
			stream = append(stream, s...)
			stream = append(stream, 0)
		}
		var freq [256]int
		for _, b := range stream {
			freq[b]++
		}
		lengths := huffmanLengths(freq)
		codes := canonicalCodes(lengths)
		used := 0
		for _, l := range lengths {
			if l > 0 {
				used++
			}
		}
		out = putVarint(out, uint64(used))
		for sym, l := range lengths {
			if l > 0 {
				out = append(out, byte(sym), byte(l))
			}
		}
		w := bitWriter{}
		for _, b := range stream {
			w.write(codes[b], int(lengths[b]))
		}
		payload := w.bytes()
		out = putVarint(out, uint64(len(payload)))
		out = append(out, payload...)
	}
	out = putVarint(out, uint64(len(db.Accounts)))
	for i := range db.Accounts {
		a := &db.Accounts[i]
		out = putVarint(out, uint64(a.ID))
		updated := a.Updated - epoch
		if updated < 0 {
			updated = 0
		}
		out = putVarint(out, uint64(updated))
		flags := 0
		for _, f := range []struct {
			on   bool
			flag int
		}{{a.Title != "", hasTitle}, {a.Username != "", hasUsername}, {a.Email != "", hasEmail}, {a.Password != "", hasPassword}, {a.Notes != "", hasNotes}, {a.Folder != "", hasFolder}, {len(a.URLs) > 0, hasURLs}, {a.TOTP != nil, hasTOTP}, {len(a.Fields) > 0, hasFields}} {
			if f.on {
				flags |= f.flag
			}
		}
		out = putVarint(out, uint64(flags))
		for _, f := range []struct {
			flag  int
			value string
		}{{hasTitle, a.Title}, {hasUsername, a.Username}, {hasEmail, a.Email}, {hasPassword, a.Password}, {hasNotes, a.Notes}, {hasFolder, a.Folder}} {
			if flags&f.flag != 0 {
				out = putVarint(out, uint64(table.index[f.value]))
			}
		}
		if flags&hasURLs != 0 {
			out = putVarint(out, uint64(len(a.URLs)))
			for _, u := range a.URLs {
				out = putVarint(out, uint64(table.index[u]))
			}
		}
		if flags&hasTOTP != 0 {
			out = putVarint(out, uint64(table.index[a.TOTP.Secret]))
			out = append(out, byte(indexOf(algorithms, a.TOTP.Algorithm))|byte(a.TOTP.Digits-6)<<2)
			out = putVarint(out, uint64(a.TOTP.Period))
		}
		if flags&hasFields != 0 {
			out = putVarint(out, uint64(len(a.Fields)))
			for _, f := range a.Fields {
				out = putVarint(out, uint64(table.index[f.Name]))
				out = putVarint(out, uint64(table.index[f.Value]))
			}
		}
	}
	if len(out) > MaxBytes {
		return nil, errors.New("the password store is too large for the encrypted storage of the espvault")
	}
	return out, nil
}

func sameLogin(a, b *Account) bool {
	return strings.EqualFold(a.Title, b.Title) && strings.EqualFold(firstNonEmpty(a.Username, a.Email), firstNonEmpty(b.Username, b.Email))
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

const (
	Added     = "added"
	Merged    = "merged"
	Duplicate = "duplicate"
)

func (db *DB) Match(a Account) int {
	a.normalize()
	for i := range db.Accounts {
		if sameLogin(&db.Accounts[i], &a) {
			return i
		}
	}
	return -1
}

func (db *DB) Merge(a Account, now int64) string {
	a.normalize()
	i := db.Match(a)
	if i < 0 {
		db.Add(a, now)
		return Added
	}
	cur := &db.Accounts[i]
	changed := false
	if cur.Password == "" && a.Password != "" {
		cur.Password, changed = a.Password, true
	}
	if cur.TOTP == nil && a.TOTP != nil {
		cur.TOTP, changed = a.TOTP, true
	}
	if cur.Email == "" && a.Email != "" {
		cur.Email, changed = a.Email, true
	}
	if cur.Username == "" && a.Username != "" {
		cur.Username, changed = a.Username, true
	}
	if cur.Notes == "" && a.Notes != "" {
		cur.Notes, changed = a.Notes, true
	}
	for _, u := range a.URLs {
		if indexOf(cur.URLs, u) < 0 {
			cur.URLs, changed = append(cur.URLs, u), true
		}
	}
	if !changed {
		return Duplicate
	}
	cur.Updated = now
	return Merged
}
