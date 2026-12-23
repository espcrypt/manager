package main

// Options and health of a board, and daily backups.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"espcrypt/internal/backup"
	"espcrypt/internal/espcrypt"
	"espcrypt/internal/health"
	"espcrypt/internal/quickunlock"
)

// ---- passphrase and BOOT confirmation ----

func optionsReady(b *board) error {
	if !b.st.BoardOptions {
		return fmt.Errorf("firmware %s cannot do this yet (espcrypt update)", b.st.Version)
	}
	if remote(b) {
		return errors.New("connect the board with USB for this")
	}
	return nil
}

const bootAsk = "Press BOOT on the board, then hold BOOT for 2 seconds…"

// passphraseOff: the board works without a passphrase from now on.
func passphraseOff(b *board, pin string) error {
	if err := optionsReady(b); err != nil {
		return err
	}
	if err := b.dev.SetPassphrase(false, pin, ""); err != nil {
		return err
	}
	if quickunlock.Name != "" {
		quickunlock.Forget(b.st.DeviceID)
	}
	return nil
}

func passphraseOn(b *board, pin string) error {
	if err := optionsReady(b); err != nil {
		return err
	}
	return b.dev.SetPassphrase(true, "", pin)
}

func passphraseSwitch(on bool, b *board) error {
	if err := optionsReady(b); err != nil {
		return err
	}
	if on {
		if !b.st.NoPassphrase {
			return errors.New(b.label() + " has a passphrase already")
		}
		pin, err := askNewPassphrase()
		if err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, bootAsk)
		if err := passphraseOn(b, pin); err != nil {
			return err
		}
		fmt.Println(b.label(), "has a passphrase again")
		return nil
	}
	if b.st.NoPassphrase {
		return errors.New(b.label() + " has no passphrase already")
	}
	pin := ""
	if b.st.Initialized {
		var err error
		if pin, err = passphrase("Current passphrase for " + b.label() + ": "); err != nil {
			return err
		}
	}
	fmt.Fprintln(os.Stderr, "Without a passphrase, everybody who has the board can use what is on it.")
	fmt.Fprintln(os.Stderr, bootAsk)
	if err := passphraseOff(b, pin); err != nil {
		return err
	}
	fmt.Println(b.label(), "works without a passphrase now")
	return nil
}

func confirmCmd(a []string, bs []*board) error {
	want := ""
	if len(a) > 0 {
		if _, err := onOff(a[0]); err == nil {
			want, a = a[0], a[1:]
		}
	}
	b, err := unlockedBoard(bs, arg(a, 0))
	if err != nil {
		return err
	}
	if want != "" {
		on, _ := onOff(want)
		if err := optionsReady(b); err != nil {
			return err
		}
		if !on {
			fmt.Fprintln(os.Stderr, bootAsk)
		}
		if err := b.dev.SetBoardConfirm(on); err != nil {
			return err
		}
		b.st.SkipConfirm = !on
	}
	fmt.Println(b.label()+", BOOT before dangerous steps:", onWord(!b.st.SkipConfirm))
	return nil
}

// ---- health ----

func boardHealth(b *board) (health.View, error) {
	// A few calls, so that there is a connection to say something about.
	for range 3 {
		st, err := b.dev.Status()
		if err != nil {
			return health.View{}, err
		}
		b.st = st
	}
	backups := map[string]string{}
	_ = json.Unmarshal(loadRawSettings()["backups"], &backups)
	mirror := currentMirror()
	in := strings.EqualFold(serialOf(mirror.Main), b.st.DeviceID) || strings.EqualFold(serialOf(mirror.Backup), b.st.DeviceID)
	when, how := health.LastBackup(backups[strings.ToUpper(serialKey(b.st))], in, mirror.LastSync)
	link := health.Link{Transport: "usb"}
	if remote(b) {
		link.Transport = "wifi"
	}
	link.Avg, link.Worst, link.Fails, link.Calls = b.dev.LinkQuality()
	return health.Of(b.label(), b.st, link, when, how), nil
}

func healthCmd(a []string, bs []*board) error {
	b, err := pick(bs, arg(a, 0))
	if err != nil {
		return err
	}
	v, err := boardHealth(b)
	if err != nil {
		return err
	}
	var rows []string
	for _, it := range v.Items {
		rows = append(rows, strings.Join([]string{it.Title, it.Level, it.Value, it.Detail}, "\t"))
	}
	fmt.Println(v.Label)
	return table("WHAT\tSTATE\tNOW\tDETAILS", rows)
}

// ---- daily backups ----

// backupSettings is the folder and how many backups of a board stay.
func backupSettings(all map[string]json.RawMessage) (folder string, keep int) {
	_ = json.Unmarshal(all["backupFolder"], &folder)
	_ = json.Unmarshal(all["backupKeep"], &keep)
	if folder == "" {
		folder = backup.DailyFolder()
	}
	if keep < 1 {
		keep = backup.DailyKeep
	}
	return folder, keep
}

func setBackupKeep(s string) error {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 365 {
		return errors.New("a number of backups, from 1 to 365")
	}
	return setAppSetting("backupKeep", n)
}

func setBackupFolder(p string) error {
	if p != "" {
		if err := os.MkdirAll(p, 0o700); err != nil {
			return fmt.Errorf("this folder cannot be used: %w", err)
		}
	}
	return setAppSetting("backupFolder", p)
}

// noteBackup remembers when a board was saved, for its health and for the next
// daily backup. The app keeps its own list while it runs.
func noteBackup(b *board) {
	if appRunning() {
		return
	}
	backups := map[string]string{}
	_ = json.Unmarshal(loadRawSettings()["backups"], &backups)
	backups[strings.ToUpper(serialKey(b.st))] = time.Now().Format(time.RFC3339)
	_ = setAppSetting("backups", backups)
}

func dailyBackup(b *board) (string, error) {
	folder, keep := backupSettings(loadRawSettings())
	path, note, err := backup.Daily(b.dev, serialKey(b.st), folder, keep)
	if err != nil {
		return "", err
	}
	noteBackup(b)
	return path + note, nil
}

// backupDue: daily backups are on and the last one of this board is old.
func backupDue(all map[string]json.RawMessage, st espcrypt.DeviceStatus) bool {
	on := false
	if _ = json.Unmarshal(all["autoBackup"], &on); !on {
		return false
	}
	backups := map[string]string{}
	_ = json.Unmarshal(all["backups"], &backups)
	last, err := time.Parse(time.RFC3339, backups[strings.ToUpper(serialKey(st))])
	return err != nil || time.Since(last) >= backup.DailyEvery
}

func backupDailyCmd(bs []*board) error {
	b, err := unlockedBoard(bs, "")
	if err != nil {
		return err
	}
	path, err := dailyBackup(b)
	if err != nil {
		return err
	}
	fmt.Println("Saved", path)
	return nil
}
