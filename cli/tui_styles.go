package main

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
)

var (
	cAccent  = lipgloss.Color("#34d399")
	cAccent2 = lipgloss.Color("#a3e635")
	cText    = lipgloss.Color("#e5e5e5")
	cMuted   = lipgloss.Color("#8a8a8a")
	cDim     = lipgloss.Color("#5a5a5a")
	cPanel   = lipgloss.Color("#262626")
	cBorder  = lipgloss.Color("#3f3f3f")
	cWarn    = lipgloss.Color("#fbbf24")
	cErr     = lipgloss.Color("#fb7185")

	sTitle    = lipgloss.NewStyle().Bold(true).Foreground(cText)
	sMuted    = lipgloss.NewStyle().Foreground(cMuted)
	sDim      = lipgloss.NewStyle().Foreground(cDim)
	sAccent   = lipgloss.NewStyle().Foreground(cAccent).Bold(true)
	sWarn     = lipgloss.NewStyle().Foreground(cWarn)
	sErr      = lipgloss.NewStyle().Foreground(cErr)
	sOK       = lipgloss.NewStyle().Foreground(cAccent)
	sKey      = lipgloss.NewStyle().Foreground(cText).Background(cPanel).Padding(0, 1)
	sSelected = lipgloss.NewStyle().Foreground(lipgloss.Color("#0a0a0a")).Background(cAccent).Bold(true).Padding(0, 1)
	sItem     = lipgloss.NewStyle().Foreground(cText).Padding(0, 1)
	sPanel    = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(cBorder).Padding(1, 2)
	sFocus    = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(cAccent).Padding(1, 2)
	sModal    = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(cAccent).Padding(1, 3)
)

func pill(ok bool, yes, no string) string {
	if ok {
		return lipgloss.NewStyle().Foreground(lipgloss.Color("#0a0a0a")).Background(cAccent).Padding(0, 1).Render(yes)
	}
	return lipgloss.NewStyle().Foreground(cText).Background(lipgloss.Color("#404040")).Padding(0, 1).Render(no)
}

func warnPill(s string) string {
	return lipgloss.NewStyle().Foreground(lipgloss.Color("#0a0a0a")).Background(cWarn).Padding(0, 1).Render(s)
}

func gradient(s string, phase int) string {
	stops := []string{"#10b981", "#34d399", "#6ee7b7", "#a3e635", "#d9f99d", "#a3e635", "#6ee7b7", "#34d399"}
	var b strings.Builder
	i := 0
	for _, r := range s {
		if r == ' ' {
			b.WriteRune(r)
			continue
		}
		c := stops[(i+phase)%len(stops)]
		b.WriteString(lipgloss.NewStyle().Foreground(lipgloss.Color(c)).Bold(true).Render(string(r)))
		i++
	}
	return b.String()
}

func kv(k, v string) string {
	return sMuted.Width(18).Render(k) + v
}

func helpLine(pairs ...string) string {
	var parts []string
	for i := 0; i+1 < len(pairs); i += 2 {
		parts = append(parts, sKey.Render(pairs[i])+" "+sMuted.Render(pairs[i+1]))
	}
	return strings.Join(parts, "  ")
}
