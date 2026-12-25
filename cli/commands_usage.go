package main

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"espcrypt/internal/espcrypt"
	"espcrypt/internal/pamu2f"
	"espcrypt/internal/passkey"
	"espcrypt/internal/slots"
	"espcrypt/internal/statickeys"
	"espcrypt/internal/vault"
)

// ago is "3 h ago" for a Unix time, "-" for none.
func ago(unix int64) string {
	if unix <= 0 {
		return "-"
	}
	d := time.Since(time.Unix(unix, 0))
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	case d < 60*24*time.Hour:
		return fmt.Sprintf("%d days ago", int(d.Hours()/24))
	}
	return time.Unix(unix, 0).Format("2006-01-02")
}

func viaName(v string) string {
	switch v {
	case "wifi":
		return "Wi-Fi"
	case "usb":
		return "USB"
	}
	return "-"
}

// usageCmd: espcrypt usage — every key, keyfile, SSH key and passkey with how
// often and when it was last used.
func usageCmd(a []string, bs []*board) error {
	b, err := unlockedBoard(bs, boardSel)
	if err != nil {
		return err
	}
	if !b.st.Usage {
		return fmt.Errorf("the board runs firmware %s, which keeps no usage log yet; update it first (espcrypt update)", b.st.Version)
	}
	type row struct {
		kind, name string
		u          espcrypt.Usage
	}
	var rows []row
	objs, err := b.dev.ListDataObjects()
	if err != nil {
		return err
	}
	for _, o := range objs {
		switch {
		case o.App == slots.App:
			continue
		case o.App == statickeys.App:
			rows = append(rows, row{"static key", o.Label, o.Usage})
		case o.App == vault.ServerApp:
			rows = append(rows, row{"server", o.Label, o.Usage})
		case o.App == vault.FilesApp, o.App == vault.SendApp:
			rows = append(rows, row{"files", o.Label, o.Usage})
		default:
			rows = append(rows, row{"keyfile", o.Label, o.Usage})
		}
	}
	if b.st.SSH {
		if keys, err := b.dev.ListSSHKeys(); err == nil {
			for _, k := range keys {
				rows = append(rows, row{"SSH key", k.Label, k.Usage})
			}
		}
	}
	if b.st.RSAKeys {
		if keys, err := b.dev.ListRSAKeys(); err == nil {
			for _, k := range keys {
				rows = append(rows, row{k.AlgName() + " key", k.Label, k.Usage})
			}
		}
	}
	if b.st.Passkey {
		d := &passkey.Device{Port: b.port, Via: b.dev.Command}
		if creds, err := d.List(); err == nil {
			for _, c := range creds {
				rows = append(rows, row{"passkey", c.RPID + " (" + or(c.UserName, or(c.DisplayName, "account")) + ")", espcrypt.Usage{Uses: c.Uses, LastUsed: c.LastUsed, LastVia: c.LastVia}})
			}
		}
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].u.LastUsed > rows[j].u.LastUsed })
	var lines []string
	for _, r := range rows {
		uses := "never"
		if r.u.Uses > 0 {
			uses = fmt.Sprint(r.u.Uses)
		}
		lines = append(lines, strings.Join([]string{r.kind, r.name, uses, ago(r.u.LastUsed), viaName(r.u.LastVia)}, "\t"))
	}
	if len(lines) == 0 {
		fmt.Println("Nothing on the board yet.")
		return nil
	}
	return table("TYPE\tNAME\tUSES\tLAST USED\tVIA", lines)
}

func renamePasskey(d *passkey.Device, key pkView, site, name, who string) error {
	if site == "" || strings.TrimSpace(name) == "" {
		return errors.New("usage: espcrypt passkeys rename <site> <new name> [account]")
	}
	var hits []passkey.Credential
	for _, c := range key.Creds {
		if strings.EqualFold(c.RPID, site) && (who == "" || strings.EqualFold(c.UserName, who) || strings.EqualFold(c.DisplayName, who)) {
			hits = append(hits, c)
		}
	}
	switch {
	case len(hits) == 0:
		return errors.New("no such passkey: espcrypt passkeys rename <site> <new name> [account]")
	case len(hits) > 1:
		return fmt.Errorf("%d passkeys for %s: name the account too", len(hits), site)
	}
	if !key.Status.Rename {
		return errors.New("this board's firmware cannot rename passkeys yet; update it first")
	}
	if err := d.Rename(hits[0].ID, strings.TrimSpace(name)); err != nil {
		return err
	}
	fmt.Println("Passkey renamed")
	return nil
}

// pamCmd: espcrypt pam [register] — sign in to sudo with the board.
func pamCmd(a []string) error {
	st := pamu2f.GetStatus()
	if cmd, _ := sub(a, "register"); cmd == "register" {
		if !st.Supported {
			return errors.New(st.Note)
		}
		fmt.Fprintln(os.Stderr, "Plug the board in over USB. Press BOOT when it blinks (and type the passkey PIN if it asks).")
		n, err := pamu2f.RegisterInteractive()
		if err != nil {
			return err
		}
		fmt.Printf("Added. %s now has %d key(s) in %s\n", st.User, n, st.KeysFile)
		fmt.Printf("\nLast step (as root), add this line to %s:\n  %s\n", st.PamFile, st.PamLine)
		if st.Note != "" {
			fmt.Println(st.Note)
		}
		fmt.Println("Keep a root terminal open while you try `sudo -k; sudo true`, so a typo cannot lock you out.")
		return nil
	}
	if !st.Supported {
		fmt.Println(st.Note)
		return nil
	}
	fmt.Println("Sign in to sudo with the board (pam-u2f), step by step:")
	step := func(n int, done bool, text string) {
		mark := " "
		if done {
			mark = "✓"
		}
		fmt.Printf("%s %d. %s\n", mark, n, text)
	}
	step(1, st.Tool, "Install pam-u2f:  "+st.Install)
	step(2, st.Registered > 0, fmt.Sprintf("Add the board:    espcrypt pam register   (%d key(s) in %s now)", st.Registered, st.KeysFile))
	step(3, false, fmt.Sprintf("As root, add to %s:\n       %s", st.PamFile, st.PamLine))
	if st.Note != "" {
		fmt.Println("\n" + st.Note)
	}
	if st.LoginFile != "" {
		fmt.Println("The login screen: the same line in " + st.LoginFile + ".")
	}
	fmt.Println("\"sufficient\" means your password still works when the board is not plugged in.")
	return nil
}
