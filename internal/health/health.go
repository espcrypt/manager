// Package health is the overview of a board: storage that fills up, flash wear,
// the connection and the age of the last backup, each with a level.
package health

import (
	"fmt"
	"math"
	"strings"
	"time"

	"espcrypt/internal/espcrypt"
)

// Item is one line of the overview. Level: "ok", "warn", "bad" or
// "unknown".
type Item struct {
	Key    string `json:"key"`
	Title  string `json:"title"`
	Value  string `json:"value"`
	Detail string `json:"detail"`
	Level  string `json:"level"`
	// Percent: how full or worn (0-100), -1 when it has no bar.
	Percent int `json:"percent"`
	// Action: what the app offers to fix it ("backup", "update", ...).
	Action string `json:"action"`
}

type View struct {
	Label string `json:"label"`
	Level string `json:"level"`
	Items []Item `json:"items"`
}

// BackupMaxDays: a backup older than this is flagged.
const BackupMaxDays = 30

func levelFor(pct, warn, bad int) string {
	switch {
	case pct >= bad:
		return "bad"
	case pct >= warn:
		return "warn"
	}
	return "ok"
}

func pct(used, total int) int {
	if total <= 0 {
		return 0
	}
	return min(100, used*100/total)
}

// Link is how the board is connected and how well it answers.
type Link struct {
	Transport    string // "usb" or "wifi"
	Avg, Worst   time.Duration
	Fails, Calls int
}

// LastBackup picks the newest of the last backup file (RFC 3339) and, for a
// board that is in the mirror, the last sync.
func LastBackup(file string, inMirror bool, sync string) (time.Time, string) {
	var best time.Time
	via := ""
	if t, err := time.Parse(time.RFC3339, file); err == nil {
		best, via = t, "backup file"
	}
	if inMirror && sync != "" {
		if t, err := time.ParseInLocation("2006-01-02 15:04:05", sync, time.Local); err == nil && t.After(best) {
			best, via = t, "mirror board"
		}
	}
	return best, via
}

func ago(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < time.Hour:
		return "just now"
	case d < 2*time.Hour:
		return "1 hour ago"
	case d < 24*time.Hour:
		return fmt.Sprintf("%d hours ago", int(d.Hours()))
	case d < 48*time.Hour:
		return "yesterday"
	}
	return fmt.Sprintf("%d days ago", int(d.Hours()/24))
}

// Of is the overview of one board.
func Of(label string, st espcrypt.DeviceStatus, link Link, when time.Time, how string) View {
	v := View{Label: label}
	s := st.Storage

	// Storage: one encrypted flash for keys, keyfiles, passwords, passkeys
	// and settings.
	if s.TotalEntries > 0 || s.MaxContainerBytes > 0 {
		used, total := s.UsedEntries*32, s.TotalEntries*32
		if total == 0 {
			used, total = s.ContainerBytes, s.MaxContainerBytes
		}
		full := pct(used, total)
		item := Item{Key: "storage", Title: "Storage", Percent: full, Level: levelFor(full, 80, 92),
			Value:  fmt.Sprintf("%d%% full", full),
			Detail: fmt.Sprintf("%d of %d KB used · keys, keyfiles, passwords and passkeys together", (used+512)/1024, total/1024)}
		// Keys and keyfiles stop at a limit of their own, also with room left.
		if own := max(pct(s.ContainerBytes, s.MaxContainerBytes), pct(s.Objects, s.MaxObjects)); own >= 85 {
			if level := levelFor(own, 85, 95); level != "ok" && item.Level == "ok" {
				item.Level = level
			}
			item.Detail += fmt.Sprintf(" · keys and keyfiles are at %d%% of what a board can hold of them", own)
		}
		if item.Level != "ok" {
			item.Detail += " · delete what you no longer use"
		}
		v.Items = append(v.Items, item)
	} else {
		v.Items = append(v.Items, Item{Key: "storage", Title: "Storage", Value: "unknown", Detail: "Unlock the espvault to see it", Level: "unknown", Percent: -1})
	}

	// Flash wear: NVS takes pages into use in turn, so the pages used
	// divided by the pages there are is about the erases of each sector.
	if s.PageBytes > 0 && s.PartitionBytes > 0 && s.EraseCycles > 0 {
		pages := max(1, s.PartitionBytes/s.PageBytes)
		cycles := float64(s.PagesUsed) / float64(pages)
		wornF := cycles / float64(s.EraseCycles) * 100
		worn := int(math.Ceil(wornF))
		item := Item{Key: "wear", Title: "Flash wear", Percent: worn, Level: levelFor(int(wornF), 50, 80),
			Value:  fmt.Sprintf("%.3f%% worn", wornF),
			Detail: fmt.Sprintf("each sector erased about %.1f of %d times · %d page erases so far", cycles, s.EraseCycles, s.PagesUsed)}
		if wornF < 0.001 {
			item.Value = "like new"
		}
		if item.Level != "ok" {
			item.Detail += " · move your data to a new board before long"
		}
		v.Items = append(v.Items, item)
	} else {
		v.Items = append(v.Items, Item{Key: "wear", Title: "Flash wear", Value: "unknown", Detail: "Update the firmware to see it", Level: "unknown", Percent: -1, Action: "update"})
	}

	// Connection: round trips of the status calls the app makes anyway.
	avg, worst, fails, calls := link.Avg, link.Worst, link.Fails, link.Calls
	via := map[string]string{"usb": "USB", "wifi": "Wi-Fi", "ble": "Bluetooth"}[link.Transport]
	if via == "" {
		via = strings.ToUpper(link.Transport)
	}
	conn := Item{Key: "link", Title: "Connection", Percent: -1, Level: "unknown", Value: via, Detail: "measuring…"}
	if avg > 0 {
		limits := map[string][2]time.Duration{"usb": {300 * time.Millisecond, time.Second}, "wifi": {800 * time.Millisecond, 2500 * time.Millisecond}}
		lim, known := limits[link.Transport]
		if !known {
			lim = [2]time.Duration{1500 * time.Millisecond, 4 * time.Second}
		}
		failRate := pct(fails, calls)
		conn.Level = "ok"
		quality := "good"
		if avg > lim[0] || failRate >= 10 {
			conn.Level, quality = "warn", "slow"
		}
		if avg > lim[1] || failRate >= 30 {
			conn.Level, quality = "bad", "poor"
		}
		conn.Value = via + " · " + quality
		conn.Detail = fmt.Sprintf("%d ms on average, slowest %d ms", avg.Milliseconds(), worst.Milliseconds())
		if fails > 0 {
			conn.Detail += fmt.Sprintf(" · %d of %d checks failed", fails, calls)
		}
		if conn.Level != "ok" && link.Transport == "wifi" {
			conn.Detail += " · move the board closer to the router, or use USB"
		}
	}
	v.Items = append(v.Items, conn)

	// Last backup.
	backupItem := Item{Key: "backup", Title: "Last backup", Percent: -1, Action: "backup"}
	if when.IsZero() {
		backupItem.Value, backupItem.Level = "never", "bad"
		backupItem.Detail = "Make a backup file, or set up a mirror board"
	} else {
		days := int(time.Since(when).Hours() / 24)
		backupItem.Value = ago(when)
		backupItem.Detail = when.Format("2006-01-02") + " · " + how
		backupItem.Level = "ok"
		if days > BackupMaxDays {
			backupItem.Level = "warn"
			backupItem.Detail += fmt.Sprintf(" · older than %d days, make a new one", BackupMaxDays)
		}
		if days > 3*BackupMaxDays {
			backupItem.Level = "bad"
		}
		if backupItem.Level == "ok" {
			backupItem.Action = ""
		}
	}
	v.Items = append(v.Items, backupItem)

	v.Level = "ok"
	for _, it := range v.Items {
		if it.Level == "bad" {
			v.Level = "bad"
			break
		}
		if it.Level == "warn" {
			v.Level = "warn"
		}
	}
	return v
}
