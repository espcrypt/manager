package main

// Flags, questions and output of the commands.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"
)

type flagSet struct {
	args []string
	val  map[string]string
}

func (f *flagSet) has(name string) bool          { _, ok := f.val[name]; return ok }
func (f *flagSet) get(name, other string) string { return or(f.val[name], other) }

func or(s, other string) string {
	if s == "" {
		return other
	}
	return s
}

// number reads a whole-number flag, or gives other when it is not set.
func (f *flagSet) number(name string, other int) (int, error) {
	if !f.has(name) {
		return other, nil
	}
	n, err := strconv.Atoi(f.val[name])
	if err != nil {
		return 0, fmt.Errorf("--%s needs a whole number", name)
	}
	return n, nil
}

// parseFlags splits arguments from flags. values take a value (--size 1GB or
// --size=1GB), switches do not; anything else that looks like a flag is refused.
func parseFlags(a []string, values, switches string) (*flagSet, error) {
	in := func(list, name string) bool {
		for _, v := range strings.Fields(list) {
			if v == name {
				return true
			}
		}
		return false
	}
	f := &flagSet{val: map[string]string{}}
	for i := 0; i < len(a); i++ {
		if !strings.HasPrefix(a[i], "--") || a[i] == "--" {
			f.args = append(f.args, a[i])
			continue
		}
		name, value, given := strings.Cut(a[i][2:], "=")
		switch {
		case in(values, name):
			if !given {
				if i+1 >= len(a) {
					return nil, fmt.Errorf("--%s needs a value", name)
				}
				i++
				value = a[i]
			}
			f.val[name] = value
		case in(switches, name) && !given:
			f.val[name] = "yes"
		default:
			return nil, fmt.Errorf("unknown flag --%s (espcrypt help)", name)
		}
	}
	return f, nil
}

func onOff(s string) (bool, error) {
	switch strings.ToLower(s) {
	case "on", "yes", "true", "1":
		return true, nil
	case "off", "no", "false", "0":
		return false, nil
	}
	return false, fmt.Errorf("say on or off, not %q", s)
}

func interactive() bool { return term.IsTerminal(int(os.Stdin.Fd())) }

var stdin = bufio.NewReader(os.Stdin)

func readLine() (string, error) {
	s, err := stdin.ReadString('\n')
	if err != nil && (s == "" || !errors.Is(err, io.EOF)) {
		return "", errors.New("no answer")
	}
	return strings.TrimRight(s, "\r\n"), nil
}

// secret asks for something that must not show on the screen. Without a
// terminal it is the next line of the input, so it can be piped in.
func secret(prompt string) (string, error) {
	if !interactive() {
		return readLine()
	}
	fmt.Fprint(os.Stderr, prompt)
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	return string(b), err
}

// newSecret asks twice, unless the value is in env or piped in.
func newSecret(prompt, env string) (string, error) {
	if env != "" && os.Getenv(env) != "" {
		return os.Getenv(env), nil
	}
	s, err := secret(prompt)
	if err != nil || !interactive() {
		return s, err
	}
	again, err := secret("Again: ")
	if err == nil && again != s {
		err = errors.New("the two are not the same")
	}
	return s, err
}

// sureOn lets an erase, an export or a replace go on. On a board whose
// firmware has it, BOOT is pressed and then held for 2 seconds on the board
// itself; otherwise (or with b nil) it asks yes or no. --yes skips the
// question, never the board.
func sureOn(b *board, message string) error {
	if b != nil && b.st.DangerConfirm {
		fmt.Fprintf(os.Stderr, "%s\nTo go on: press BOOT on the board, then hold BOOT for 2 seconds (30 seconds; Ctrl+C stops)…\n", message)
		if err := b.dev.DangerConfirm(); err != nil {
			return errors.New("stopped; nothing was changed (" + err.Error() + ")")
		}
		return nil
	}
	if assumeYes {
		return nil
	}
	if !interactive() {
		return errors.New(message + " Add --yes to go on")
	}
	fmt.Fprintf(os.Stderr, "%s\nGo on? [y/N] ", message)
	if s, err := readLine(); err != nil || !strings.EqualFold(strings.TrimSpace(s), "y") && !strings.EqualFold(strings.TrimSpace(s), "yes") {
		return errors.New("stopped; nothing was changed")
	}
	return nil
}

// table prints rows under a header, with tabs between the columns.
func table(header string, rows []string) error {
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, header)
	for _, r := range rows {
		fmt.Fprintln(w, r)
	}
	return w.Flush()
}

// findNamed finds one item by its name, its number or the start of its name.
func findNamed[T any](list []T, name, what string, label func(T) string, id func(T) int) (T, error) {
	var none T
	if strings.TrimSpace(name) == "" {
		return none, fmt.Errorf("name the %s", what)
	}
	var exact, starts []T
	for _, x := range list {
		if strings.EqualFold(label(x), name) {
			exact = append(exact, x)
		} else if strings.HasPrefix(strings.ToLower(label(x)), strings.ToLower(name)) {
			starts = append(starts, x)
		}
	}
	if len(exact) == 0 {
		for _, x := range list {
			if strconv.Itoa(id(x)) == name {
				return x, nil
			}
		}
		exact = starts
	}
	switch len(exact) {
	case 1:
		return exact[0], nil
	case 0:
		return none, fmt.Errorf("no %s %q", what, name)
	}
	return none, fmt.Errorf("%q fits %d %ss: use the number", name, len(exact), what)
}

// copyOut puts a secret on the clipboard and takes it off again after 30
// seconds, like the app.
func copyOut(value, what string) error {
	if err := copyToClipboard(value); err != nil {
		return fmt.Errorf("could not copy: %w", err)
	}
	fmt.Fprintf(os.Stderr, "%s copied; it is cleared from the clipboard in 30 s\n", what)
	time.Sleep(30 * time.Second)
	if cur, err := readClipboard(); err == nil && cur == value {
		return copyToClipboard("")
	}
	return nil
}

var lastReport struct {
	text string
	pct  int
	open bool
}

// report shows how far a long task is: in the terminal UI, or on one line of
// the error output of a command.
func report(text string, done, total int) {
	if program != nil && !onTerminal.Load() {
		program.Send(progressMsg{Text: text, Done: done, Total: total})
		return
	}
	r, pct := &lastReport, 0
	if total > 0 {
		pct = done * 100 / total
	}
	if text == r.text && pct == r.pct {
		return
	}
	tty := term.IsTerminal(int(os.Stderr.Fd()))
	if text != r.text {
		endReport()
		if !tty || total <= 0 {
			fmt.Fprintln(os.Stderr, text)
		}
	}
	if tty && total > 0 {
		fmt.Fprintf(os.Stderr, "\r%s %3d%%", text, pct)
		r.open = true
	}
	r.text, r.pct = text, pct
}

func endReport() {
	if lastReport.open {
		fmt.Fprintln(os.Stderr)
	}
	lastReport.open = false
}
