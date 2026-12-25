package main

// Loose files that are encrypted without a vault (internal/sealfile).

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"espcrypt/internal/sealfile"
	"espcrypt/internal/server"
	"espcrypt/internal/vault"
)

func filesBar(text string) sealfile.Progress {
	if !interactive() {
		return nil
	}
	return func(done, total int64) {
		if total > 0 {
			fmt.Fprintf(os.Stderr, "\r%s %3d%%", text, done*100/total)
		}
	}
}

func clearBar() {
	if interactive() {
		fmt.Fprint(os.Stderr, "\r\033[K")
	}
}

func encryptCmd(a []string, bs []*board) error {
	f, err := parseFlags(a, "board", "remove pause")
	if err != nil {
		return err
	}
	if len(f.args) == 0 {
		return errors.New("usage: espcrypt encrypt <file or folder>... [--remove]")
	}
	b, err := unlockedBoard(bs, f.val["board"])
	if err != nil {
		return err
	}
	k, err := sealfile.KeyToEncrypt(b.dev)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var failed error
	for _, name := range f.args {
		path := cleanPath(name)
		done, err := sealfile.Encrypt(ctx, k, path, filesBar("Encrypting "+filepath.Base(path)))
		clearBar()
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
			failed = errors.New("not everything was encrypted")
			continue
		}
		fmt.Println(done.Path)
		if f.has("remove") {
			if err := done.RemoveSource(); err != nil {
				fmt.Fprintf(os.Stderr, "%s is still there: %v\n", name, err)
				failed = errors.New("not every original was deleted")
			}
		}
	}
	return failed
}

// keyForFile finds the board that a file needs, and unlocks it when needed.
func keyForFile(path string, bs []*board) (sealfile.Key, error) {
	sent, err := sealfile.SentTo(path)
	if err != nil {
		return sealfile.Key{}, err
	}
	if ws, _ := wirelessBoards(bs, ""); len(ws) > 0 {
		bs = append(append([]*board{}, bs...), ws...)
	}
	if len(bs) == 0 {
		return sealfile.Key{}, errors.New("connect your espvault first")
	}
	// Boards that are unlocked first, so that no passphrase is asked for nothing.
	last := sealfile.ErrOther
	for _, locked := range []bool{false, true} {
		for _, b := range bs {
			if b.st.Unlocked == locked {
				continue
			}
			if err := ensureUnlocked(b); err != nil {
				last = err
				continue
			}
			if sent != "" {
				k, err := sealfile.ReceivedKey(b.dev, path)
				if err == nil {
					return k, nil
				}
				last = err
				continue
			}
			keys, err := sealfile.Keys(b.dev)
			if err != nil {
				last = err
				continue
			}
			if k, err := sealfile.KeyFor(path, keys); err == nil {
				return k, nil
			}
		}
	}
	return sealfile.Key{}, last
}

func decryptCmd(a []string, bs []*board) error {
	f, err := parseFlags(a, "to", "remove pause")
	if err != nil {
		return err
	}
	if len(f.args) == 0 {
		return errors.New("usage: espcrypt decrypt <file" + sealfile.Ext + ">... [--to <folder>] [--remove]")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var failed error
	for _, name := range f.args {
		path := cleanPath(name)
		dir := filepath.Dir(path)
		if f.val["to"] != "" {
			dir = cleanPath(f.val["to"])
		}
		k, err := keyForFile(path, bs)
		out := ""
		if err == nil {
			out, err = sealfile.Decrypt(ctx, k, path, dir, filesBar("Decrypting "+filepath.Base(path)))
			clearBar()
		}
		if err == nil && f.has("remove") {
			err = os.Remove(path)
		}
		if out != "" {
			fmt.Println(out)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", name, err)
			failed = errors.New("not everything was decrypted")
		}
	}
	return failed
}

// openSealed opens an encrypted file in its own program until Enter. Every
// change is saved encrypted meanwhile.
func openSealed(path string, bs []*board) error {
	k, err := keyForFile(path, bs)
	if err != nil {
		return err
	}
	about, err := k.Read(path)
	if err != nil {
		return err
	}
	if about.Folder {
		return errors.New("this is a folder: espcrypt decrypt " + filepath.Base(path))
	}
	if !interactive() {
		return errors.New("opening a file needs a terminal; use espcrypt decrypt")
	}
	d := &sealfile.Desk{Dir: filepath.Join(vault.ConfigDir(), "open-files"), OnChange: func(o sealfile.Opened) {
		switch {
		case o.Message != "":
			fmt.Fprintln(os.Stderr, o.Message)
		case o.State == sealfile.Saved:
			fmt.Fprintln(os.Stderr, time.Now().Format("15:04:05"), "saved, encrypted")
		}
	}}
	if keys, err := fileKeys(bs); err == nil {
		d.Recover(keys, server.ProcessAlive)
	}
	o, err := d.Open(context.Background(), k, path, filesBar("Opening "+filepath.Base(path)))
	clearBar()
	if err != nil {
		return err
	}
	openPath(o.Local)
	fmt.Println(o.Name, "is open:", o.Local)
	fmt.Fprintln(os.Stderr, "Every change is saved encrypted. Press Enter when you are done; then the readable copy is removed.")
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	enter := make(chan struct{}, 1)
	for {
		go func() { _, _ = readLine(); enter <- struct{}{} }()
		select {
		case <-stop:
		case <-enter:
		}
		if err := d.Close(o.ID); err == nil {
			fmt.Println("Closed")
			return nil
		} else {
			fmt.Fprintln(os.Stderr, strings.ToUpper(err.Error()[:1])+err.Error()[1:]+". Press Enter to try again.")
		}
	}
}

func fileKeys(bs []*board) ([]sealfile.Key, error) {
	var out []sealfile.Key
	for _, b := range bs {
		if !b.dev.PinVerified() {
			continue
		}
		keys, err := sealfile.Keys(b.dev)
		if err != nil {
			return out, err
		}
		out = append(out, keys...)
	}
	return out, nil
}
