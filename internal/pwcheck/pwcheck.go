// Package pwcheck looks for weak, reused, old and leaked passwords.
package pwcheck

import (
	"math"
	"sort"
	"strings"
	"unicode"

	"espcrypt/internal/pwdb"
)

const (
	// weakBits is how many bits of guessing a password needs to be good enough:
	// about ten random letters and digits.
	weakBits = 50
	// OldDays is after how many days without a change an account is old.
	OldDays = 365
)

// Row is what is wrong with the password of one account.
type Row struct {
	ID       int    `json:"id"`
	Title    string `json:"title"`
	Username string `json:"username"`
	// Weak is why the password is easy to guess, or empty.
	Weak string `json:"weak"`
	// Same are the other accounts with this password.
	Same []string `json:"same"`
	Old  bool     `json:"old"`
	// Updated is the last change of the account, which need not be its password.
	Updated int64 `json:"updated"`
}

type Report struct {
	Checked int   `json:"checked"`
	Rows    []Row `json:"rows"`
}

// Check looks at every account with a password, without the network.
func Check(accounts []pwdb.Account, now int64) Report {
	same := map[string][]int{}
	for i, a := range accounts {
		if a.Password != "" {
			same[a.Password] = append(same[a.Password], i)
		}
	}
	r := Report{Rows: []Row{}}
	for i, a := range accounts {
		if a.Password == "" {
			continue
		}
		r.Checked++
		row := Row{ID: a.ID, Title: a.Title, Username: a.Username, Same: []string{}, Updated: a.Updated,
			Weak: Weak(a.Password, a.Title, a.Username, a.Email), Old: a.Updated > 0 && now-a.Updated > OldDays*86400}
		if row.Username == "" {
			row.Username = a.Email
		}
		for _, j := range same[a.Password] {
			if j != i {
				row.Same = append(row.Same, accounts[j].Title)
			}
		}
		r.Rows = append(r.Rows, row)
	}
	sort.SliceStable(r.Rows, func(i, j int) bool { return strings.ToLower(r.Rows[i].Title) < strings.ToLower(r.Rows[j].Title) })
	return r
}

// Weak tells why a password is easy to guess, or "" when it is not. known are
// words an attacker tries first, such as the name of the site.
func Weak(password string, known ...string) string {
	bits, why := estimate(password, known)
	if bits >= weakBits {
		return ""
	}
	if why == "" {
		why = "too short"
		if n := len([]rune(password)); n >= 12 {
			why = "too simple"
		}
	}
	return why
}

// estimate counts the bits it takes to guess a password. Pieces that everybody
// uses (common words, 1234, qwerty, a year, aaaa) count for little.
func estimate(password string, known []string) (bits float64, why string) {
	lower := []rune(strings.ToLower(password))
	raw := []rune(password)
	if len(lower) != len(raw) {
		lower = raw
	}
	plain := unleet(lower)
	words := names(known)
	note := func(s string) {
		if why == "" {
			why = s
		}
	}
	for i := 0; i < len(raw); {
		if n := longest(plain[i:], words); n > 0 {
			note("has the name of the site or account in it")
			bits, i = bits+4, i+n
			continue
		}
		if n := longest(plain[i:], common); n > 0 {
			note("has a common word in it")
			bits, i = bits+9, i+n
			continue
		}
		if n := run(lower[i:]); n >= 3 {
			note("has a row like 1234, aaaa or qwerty in it")
			bits, i = bits+5, i+n
			continue
		}
		if year(raw[i:]) {
			bits, i = bits+6, i+4
			continue
		}
		// Letters up to the next thing that is not one: a word, or random.
		n := 0
		for i+n < len(raw) && unicode.IsLetter(raw[i+n]) && (n == 0 || longest(plain[i+n:], common) == 0) {
			n++
		}
		if n >= 4 && wordLike(raw[i:i+n]) {
			bits, i = bits+2.5*float64(n), i+n
			continue
		}
		n = max(n, 1)
		bits, i = bits+float64(n)*perRune(raw), i+n
	}
	return bits, why
}

// perRune is how much one random character of this password adds.
func perRune(password []rune) float64 {
	var small, large, digit, other bool
	for _, r := range password {
		switch {
		case r >= 'a' && r <= 'z':
			small = true
		case r >= 'A' && r <= 'Z':
			large = true
		case r >= '0' && r <= '9':
			digit = true
		default:
			other = true
		}
	}
	size := 0.0
	for _, c := range []struct {
		on bool
		n  float64
	}{{small, 26}, {large, 26}, {digit, 10}, {other, 20}} {
		if c.on {
			size += c.n
		}
	}
	return math.Log2(size)
}

// wordLike tells a word or a name from random letters: capitals only at the
// start or everywhere, and vowels spread through it.
func wordLike(letters []rune) bool {
	large, vowels, row := 0, 0, 0
	for i, r := range letters {
		if unicode.IsUpper(r) && i > 0 {
			large++
		}
		if strings.ContainsRune("aeiouy", unicode.ToLower(r)) {
			vowels, row = vowels+1, 0
		} else if row++; row > 4 {
			return false
		}
	}
	if large != 0 && large != len(letters)-1 {
		return false
	}
	return r(vowels, len(letters)) >= 0.2 && r(vowels, len(letters)) <= 0.75
}

func r(part, all int) float64 { return float64(part) / float64(all) }

func year(s []rune) bool {
	if len(s) < 4 || !(s[0] == '1' && s[1] == '9' || s[0] == '2' && s[1] == '0') {
		return false
	}
	return unicode.IsDigit(s[2]) && unicode.IsDigit(s[3])
}

var rows = []string{"abcdefghijklmnopqrstuvwxyz", "01234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm", "azertyuiop", "qwertz", "!@#$%^&*()"}

// run is how many characters at the start are one row: 1234, 4321, aaaa, qwerty.
func run(s []rune) int {
	n := 1
	for n < len(s) && s[n] == s[0] {
		n++
	}
	best := n
	for _, line := range rows {
		keys := []rune(line)
		for _, step := range []int{1, -1} {
			for at := range keys {
				n := 0
				for p := at; n < len(s) && p >= 0 && p < len(keys) && keys[p] == s[n]; p += step {
					n++
				}
				best = max(best, n)
			}
		}
	}
	return best
}

func unleet(s []rune) []rune {
	out := make([]rune, len(s))
	for i, r := range s {
		if at := strings.IndexRune("@4301$5!7", r); at >= 0 {
			r = rune("aaeoissit"[at])
		}
		out[i] = r
	}
	return out
}

// names splits what the account is called into words of four letters or more.
func names(known []string) map[string]bool {
	out := map[string]bool{}
	for _, s := range known {
		for _, w := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
			if len([]rune(w)) >= 4 {
				out[string(unleet([]rune(w)))] = true
			}
		}
	}
	return out
}

func longest(s []rune, words map[string]bool) int {
	for n := min(len(s), 24); n >= 4; n-- {
		if words[string(s[:n])] {
			return n
		}
	}
	return 0
}

// common are the words that lists of stolen passwords are full of.
var common = func() map[string]bool {
	out := map[string]bool{}
	for w := range strings.FieldsSeq(`password passwort wachtwoord motdepasse passe welcome welkom willkommen bienvenue
		admin administrator root user guest login letmein master secret geheim hello hallo bonjour iloveyou
		love liefde sunshine princess princesse prinses dragon monkey shadow football voetbal fussball soccer
		baseball basketball hockey superman batman spiderman pokemon starwars naruto minecraft fortnite roblox
		computer internet google facebook instagram twitter microsoft windows apple samsung android iphone
		summer winter spring autumn zomer herfst lente sommer printemps monday friday january february march
		april june july august september october november december januari februari maart juni juli augustus
		oktober qwerty azerty qwertz access freedom whatever trustno1 changeme default test tester testing
		demo temp temporary killer hunter ranger buster tigger ginger pepper cookie banana chocolate cheese
		flower butterfly angel jordan michael michelle jessica jennifer daniel thomas robert andrew charlie
		george matthew joshua ashley nicole hannah maggie bailey harley mustang ferrari porsche mercedes
		corvette yamaha arsenal chelsea liverpool barcelona juventus ajax feyenoord amsterdam rotterdam
		nederland holland belgie deutschland berlin france london america family familie mother father
		schatje lieverd poes hond kitty puppy tiger lion eagle phoenix diamond silver golden orange purple
		yellow black white green blue matrix ninja samurai wizard magic music guitar pass`) {
		out[string(unleet([]rune(w)))] = true
	}
	return out
}()
