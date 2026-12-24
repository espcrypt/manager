// Package i18n puts what the app says in the language of the user. The app
// itself, its log and its commands are in English; texts are translated where
// somebody reads them: here for menus, notifications and dialogs, in
// frontend/src/lib/i18n.js for the pages.
package i18n

import (
	"embed"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

//go:embed *.json
var files embed.FS

// Languages are the ones the app has; the first is that of the code.
var Languages = []string{"en", "nl", "de", "fr"}

type pattern struct {
	key   string
	order []int
	rule  *regexp.Regexp
}

var (
	mu       sync.Mutex
	now      = "en"
	words    map[string]string
	patterns []pattern
)

// Use sets the language: one of Languages, or "" for that of the system. It
// returns the language it became.
func Use(language string) string {
	if !slices.Contains(Languages, language) {
		language = System()
	}
	mu.Lock()
	defer mu.Unlock()
	if language != now {
		now, words, patterns = language, nil, nil
	}
	return now
}

// Language is the one in use.
func Language() string {
	mu.Lock()
	defer mu.Unlock()
	return now
}

// System is the first language of the system that the app has.
func System() string {
	for _, l := range system() {
		l, _, _ = strings.Cut(strings.ToLower(l), "-")
		l, _, _ = strings.Cut(l, "_")
		if slices.Contains(Languages, l) {
			return l
		}
	}
	return "en"
}

var place = regexp.MustCompile(`\{(\d+)([#!])?\}`)

// load reads the texts the first time they are needed.
func load() {
	if words != nil || now == "en" {
		return
	}
	words = map[string]string{}
	b, err := files.ReadFile(now + ".json")
	if err != nil || json.Unmarshal(b, &words) != nil {
		return
	}
	for key := range words {
		spots := place.FindAllStringSubmatchIndex(key, -1)
		if spots == nil {
			continue
		}
		p := pattern{key: key}
		rule, at := "(?s)^", 0
		for _, s := range spots {
			n, _ := strconv.Atoi(key[s[2]:s[3]])
			p.order = append(p.order, n)
			rule += regexp.QuoteMeta(key[at:s[0]])
			// {0#} is a number, {0} any words.
			if s[4] >= 0 {
				rule += `([\d.,]+)`
			} else {
				rule += `(.+?)`
			}
			at = s[1]
		}
		p.rule = regexp.MustCompile(rule + regexp.QuoteMeta(key[at:]) + "$")
		patterns = append(patterns, p)
	}
	// The text with the most words of its own first.
	size := func(p pattern) int { return len(place.ReplaceAllString(p.key, "")) }
	slices.SortFunc(patterns, func(a, b pattern) int {
		if d := size(b) - size(a); d != 0 {
			return d
		}
		return strings.Compare(a.key, b.key)
	})
}

// Text is a text of the app in the language of the user, or that text itself
// when it is not known.
func Text(s string) string {
	mu.Lock()
	defer mu.Unlock()
	load()
	return text(s)
}

// Half a sentence in English is not a name to put in a translated one.
var phrase = regexp.MustCompile(`^(the|this|that|a|an|its|your|no) `)

func text(s string) string {
	if len(words) == 0 || s == "" {
		return s
	}
	if t, ok := words[s]; ok {
		return t
	}
next:
	for _, p := range patterns {
		found := p.rule.FindStringSubmatch(s)
		if found == nil {
			continue
		}
		args := map[string]string{}
		for i, n := range p.order {
			arg, name := found[i+1], strconv.Itoa(n)
			if phrase.MatchString(arg) && !strings.Contains(words[p.key], "{"+name+"!}") {
				continue next
			}
			args[name] = arg
		}
		return place.ReplaceAllStringFunc(words[p.key], func(m string) string {
			n := place.FindStringSubmatch(m)
			// {0!} is a text of the app too, such as the cause of an error.
			if n[2] == "!" {
				return text(args[n[1]])
			}
			return args[n[1]]
		})
	}
	// A few texts after each other, or an error with its cause.
	for _, between := range []string{" · ", ". ", ": ", "; "} {
		at := strings.Index(s, between)
		if at < 1 {
			continue
		}
		// The dot belongs to the sentence before it.
		cut := at
		if between == ". " {
			cut++
		}
		first, rest := s[:cut], s[at+len(between):]
		if a, b := text(first), text(rest); a != first || b != rest {
			return a + between[cut-at:] + b
		}
	}
	return s
}
