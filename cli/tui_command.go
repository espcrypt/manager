package main

// Commands inside the terminal UI: with : every command of `espcrypt` works on
// the boards that are open here. The pages use it for what takes a while or
// asks things, such as servers and machines.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync/atomic"

	tea "github.com/charmbracelet/bubbletea"
)

// onTerminal: a command has the terminal, and the UI waits.
var onTerminal atomic.Bool

type innerCommand struct {
	s    *session
	line string
	// words, when they are not just line: with a password that must not show.
	words []string
}

func (c *innerCommand) SetStdin(io.Reader)  {}
func (c *innerCommand) SetStdout(io.Writer) {}
func (c *innerCommand) SetStderr(io.Writer) {}

func (c *innerCommand) Run() error {
	onTerminal.Store(true)
	defer onTerminal.Store(false)
	fmt.Println("$ espcrypt " + c.line)
	if err := c.do(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
	}
	endReport()
	fmt.Print("\nPress Enter to go back ")
	_, _ = readLine()
	return nil
}

func (c *innerCommand) do() error {
	words, err := c.words, error(nil)
	if words == nil {
		words, err = splitWords(c.line)
	}
	if err != nil {
		return err
	}
	host, sel, sure := wifiHost, boardSel, assumeYes
	defer func() {
		wifiHost, boardSel, assumeYes = host, sel, sure
		for _, b := range extra {
			b.dev.Close()
		}
		extra = nil
	}()
	a := takeFlags(words)
	if len(a) == 0 {
		return nil
	}
	if page := ownPage(a); page != "" {
		return errors.New("this terminal UI does that itself: " + page)
	}
	if done, err := runAlone(a[0], a[1:]); done {
		return err
	}
	do := boardCommand(a[0])
	if do == nil {
		return fmt.Errorf("unknown command %q (help shows them all)", a[0])
	}
	return do(a[1:], c.s.list())
}

// ownPage names the page for what cannot run next to the UI, which has the
// boards and keeps them unlocked or locked.
func ownPage(a []string) string {
	switch a[0] {
	case "--web", "web":
		return "quit it first, then run espcrypt --web"
	case "agent":
		if w := arg(a, 1); w != "status" && w != "env" {
			return "see SSH keys"
		}
	case "install", "flash", "chip":
		return "see Firmware"
	case "update", "lock", "unlock", "setup", "passphrase", "confirm":
		return "see Boards"
	case "restore":
		return "see Backup"
	case "mirror", "sync":
		return "see Mirror"
	case "self-update":
		return "see Settings"
	}
	return ""
}

// splitWords splits a line like a shell does: "two words" and 'two words' are
// one word. A backslash is just a character, for Windows paths.
func splitWords(line string) ([]string, error) {
	var out []string
	var word strings.Builder
	var quote rune
	started := false
	for _, r := range line {
		switch {
		case quote != 0 && r == quote:
			quote = 0
		case quote != 0:
			word.WriteRune(r)
		case r == '"' || r == '\'':
			quote, started = r, true
		case r == ' ' || r == '\t':
			if started {
				out = append(out, word.String())
			}
			word.Reset()
			started = false
		default:
			word.WriteRune(r)
			started = true
		}
	}
	if quote != 0 {
		return nil, errors.New("a quote is not closed")
	}
	if started {
		out = append(out, word.String())
	}
	return out, nil
}

// quoted makes a name one word of a command line.
func quoted(s string) string {
	if strings.Contains(s, `"`) {
		return "'" + s + "'"
	}
	return `"` + s + `"`
}

// runLine runs a command right away.
func (m *model) runLine(line string) tea.Cmd {
	return tea.Exec(&innerCommand{s: m.s, line: line}, func(error) tea.Msg { return doneMsg{Refresh: true} })
}

// askLine lets the user finish a command first. The | in line is where the
// typing goes on.
func (m *model) askLine(line string) tea.Cmd {
	before, after, _ := strings.Cut(line, "|")
	f := &form{title: "Command", note: "Any command of espcrypt; help shows them all. The boards that are open here are used.",
		fields: []field{{label: "espcrypt", input: newInput("help", false)}},
		submit: func(m *model, v []string) tea.Cmd {
			if v[0] = strings.TrimSpace(v[0]); v[0] == "" {
				return nil
			}
			return m.runLine(strings.TrimPrefix(v[0], "espcrypt "))
		}}
	f.fields[0].input.Width = 66
	f.fields[0].input.CharLimit = 0
	f.fields[0].input.SetValue(before + after)
	cmd := m.openForm(f)
	f.fields[0].input.SetCursor(len([]rune(before)))
	return cmd
}

func (m *model) askCommand() tea.Cmd { return m.askLine("") }

func line(s string) func(m *model) tea.Cmd { return func(m *model) tea.Cmd { return m.runLine(s) } }
func ask(s string) func(m *model) tea.Cmd  { return func(m *model) tea.Cmd { return m.askLine(s) } }
