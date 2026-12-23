package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"espcrypt/internal/server"
	"espcrypt/internal/vault"
	"espcrypt/internal/veracrypt"
)

// newContainer makes a VeraCrypt vault on a server.
func (l *link) newContainer(ctx context.Context, s server.View, name string, f *flagSet) error {
	mb, err1 := parseSize(f.val["size"])
	pim, err2 := f.number("pim", 0)
	keyfile, err3 := keyfileLength(f)
	if err := errors.Join(err1, err2, err3); err != nil {
		return err
	}
	if !veracrypt.Detect().Installed {
		return errors.New("vaults need VeraCrypt: run `espcrypt veracrypt install`")
	}
	r := vault.CreateRequest{Name: name, SizeMB: mb, Encryption: f.val["encryption"], Hash: f.val["hash"], Filesystem: f.val["filesystem"],
		PIM: pim, FullFormat: f.has("full"), KeyfileSize: keyfile, Password: f.val["password"]}
	if f.has("password") && r.Password == "" {
		var err error
		if r.Password, err = newSecret("Password for the vault: ", "ESPCRYPT_VAULT_PASSWORD"); err != nil {
			return err
		}
	}
	_, err := l.drives.Create(ctx, s.ID, r)
	endReport()
	if err != nil {
		return err
	}
	fmt.Printf("%s is ready; open it with: espcrypt server vault open %q %q\n", name, s.Name, name)
	return nil
}

func (l *link) containerPassword(ctx context.Context, s server.View, name string) error {
	v, err := l.fileVault(ctx, s, name)
	if err != nil {
		return err
	}
	old := ""
	if v.HasPassword {
		if old, err = vaultPassword("Current password of " + v.Name + ": "); err != nil {
			return err
		}
	}
	pw, err := newSecret("New password (empty: keyfile only): ", "")
	if err != nil {
		return err
	}
	err = l.drives.ChangePassword(ctx, s.ID, v.ID, old, pw)
	endReport()
	if err != nil {
		return err
	}
	fmt.Println("Password changed")
	return nil
}

// edit opens a file of a server: in $VISUAL or $EDITOR, or else in the program
// this computer uses for it. Every save goes back to the server.
func (l *link) edit(ctx context.Context, place, path string) error {
	f, err := l.OpenForEdit(ctx, place, path, reporter("Opening "+path))
	endReport()
	if err != nil {
		return err
	}
	if editor := or(os.Getenv("VISUAL"), os.Getenv("EDITOR")); editor != "" && interactive() {
		c := exec.Command(editor, f.Local)
		c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := c.Run(); err != nil {
			fmt.Fprintln(os.Stderr, editor+":", err)
		}
	} else {
		openPath(f.Local)
		fmt.Println("Open at", f.Local)
		fmt.Println("Every save goes back to the server. Close the file, then press Ctrl+C here.")
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
		<-stop
		signal.Stop(stop)
	}
	if err := l.CloseFile(ctx, f.ID, false); err != nil {
		return fmt.Errorf("%w (your copy stays at %s)", err, f.Local)
	}
	fmt.Println(f.Name, "is saved on the server")
	return nil
}
