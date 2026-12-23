package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"espcrypt/internal/espcrypt"
	"espcrypt/internal/gitsign"
	"espcrypt/internal/server"
	"espcrypt/internal/sshcert"
)

// sshTypes maps --type to a key type and size.
var sshTypes = map[string]struct {
	alg  string
	bits int
}{
	"ed25519": {espcrypt.AlgEd25519, 0}, "ed": {espcrypt.AlgEd25519, 0},
	"p256": {espcrypt.AlgP256, 0}, "ecdsa": {espcrypt.AlgP256, 0}, "p-256": {espcrypt.AlgP256, 0},
	"p384": {espcrypt.AlgP384, 0}, "p-384": {espcrypt.AlgP384, 0},
	"rsa": {espcrypt.AlgRSA, 3072}, "rsa2048": {espcrypt.AlgRSA, 2048}, "rsa3072": {espcrypt.AlgRSA, 3072}, "rsa4096": {espcrypt.AlgRSA, 4096},
}

func sshCmd(a []string, bs []*board) error {
	cmd, rest := sub(a, "list new import add use unuse rename delete cert git-sign git-unsign git-status")
	f, err := parseFlags(rest, "type name passphrase principals days id email key fingerprint", "host")
	if err != nil {
		return err
	}
	switch cmd {
	case "new":
		return sshNew(bs, strings.Join(f.args, " "), "", f.val["type"])
	case "git-status":
		st := gitsign.GetStatus()
		if !st.Sign || st.Format != "ssh" {
			fmt.Println("Git does not sign commits with a key of your espvault (espcrypt ssh git-sign <key>)")
			return nil
		}
		fmt.Println("Git signs commits and tags as", st.Email)
		if !st.EnvSet {
			fmt.Println("Signing reaches the espcrypt agent through SSH_AUTH_SOCK; run once:")
			fmt.Println("  " + st.EnvLine)
		}
		return nil
	case "git-unsign":
		if err := gitsign.Stop(); err != nil {
			return err
		}
		fmt.Println("Git no longer signs commits")
		return nil
	}
	sel := ""
	if cmd == "" || cmd == "list" {
		sel = arg(f.args, 0)
	}
	b, err := unlockedBoard(bs, sel)
	if err != nil {
		return err
	}
	if cmd == "import" {
		return sshImport(b, f)
	}
	keys, err := b.dev.ListSSHKeys()
	if err != nil {
		return err
	}
	if cmd == "" || cmd == "list" {
		for _, k := range keys {
			line, _, err := publicKeyLine(k)
			if err != nil {
				return err
			}
			fmt.Println(line)
			fmt.Fprintf(os.Stderr, "  %s\n", k.Type())
		}
		return nil
	}
	if cmd == "add" {
		return sshAdd(b, keys, f)
	}
	if cmd == "use" || cmd == "unuse" {
		return sshUse(b, arg(f.args, 0), cmd == "use")
	}
	k, err := findNamed(keys, arg(f.args, 0), "SSH key", func(k espcrypt.SSHKey) string { return k.Label }, func(k espcrypt.SSHKey) int { return k.ID })
	if err != nil {
		return err
	}
	switch cmd {
	case "rename":
		return renameObject(b, k.ID, f.args)
	case "cert":
		return sshCert(b, k, f)
	case "git-sign":
		line, _, err := publicKeyLine(k)
		if err != nil {
			return err
		}
		email := f.val["email"]
		if email == "" {
			email = gitsign.GetStatus().Email
		}
		if email == "" {
			return errors.New("give the e-mail of your commits with --email")
		}
		if err := gitsign.Setup(line, email); err != nil {
			return err
		}
		fmt.Printf("Git now signs commits and tags with %q (%s)\n", k.Label, email)
		if st := gitsign.GetStatus(); !st.EnvSet {
			fmt.Println("Signing reaches the espcrypt agent through SSH_AUTH_SOCK; run once:")
			fmt.Println("  " + st.EnvLine)
		}
		fmt.Println("Keep the agent running (espcrypt agent) while you commit.")
		return nil
	}
	if k.Key != nil {
		fmt.Println("This key is in Keys & certificates; 'espcrypt ssh unuse' keeps it there and stops SSH use.")
	}
	if err := sureOn(b, "SSH key "+k.Label+" is erased from "+b.label()+". It exists nowhere else: servers that only trust it no longer let you in."); err != nil {
		return err
	}
	if err := b.dev.DeleteDataObject(k.ID); err != nil {
		return err
	}
	fmt.Println("SSH key", k.Label, "deleted")
	return nil
}

func sshNew(bs []*board, label, sel, kind string) error {
	if label = strings.TrimSpace(label); label == "" {
		return errors.New("usage: espcrypt ssh new <name> [--type ed25519|p256|p384|rsa2048|rsa3072|rsa4096]")
	}
	b, err := unlockedBoard(bs, sel)
	if err != nil {
		return err
	}
	alg, bits := "", 0
	if kind != "" {
		t, ok := sshTypes[strings.ToLower(kind)]
		if !ok {
			return errors.New("--type is ed25519, p256, p384, rsa2048, rsa3072 or rsa4096")
		}
		alg, bits = t.alg, t.bits
	} else if len(b.st.SSHKeyTypes) > 0 {
		alg = espcrypt.AlgEd25519
	}
	switch {
	case alg == espcrypt.AlgRSA:
		fmt.Fprintf(os.Stderr, "Making an RSA-%d SSH key with the chip's RSA accelerator…\n", bits)
	case alg != "":
		fmt.Fprintf(os.Stderr, "Making an %s SSH key on the board…\n", espcrypt.AlgName(alg, 0))
	}
	k, err := b.dev.NewSSHKey(label, alg, bits)
	if err != nil {
		return err
	}
	line, _, err := publicKeyLine(k)
	if err != nil {
		return err
	}
	fmt.Println(line)
	return nil
}

func sshImport(b *board, f *flagSet) error {
	if len(b.st.SSHKeyTypes) == 0 {
		return fmt.Errorf("%s runs firmware %s, which cannot store SSH keys from files yet (espcrypt update)", b.label(), b.st.Version)
	}
	path := arg(f.args, 0)
	if path == "" {
		return errors.New("usage: espcrypt ssh import <file|-> [--name <name>] [--passphrase <p>]")
	}
	var data []byte
	var err error
	if path == "-" {
		data, err = io.ReadAll(os.Stdin)
	} else {
		data, err = os.ReadFile(cleanPath(path))
	}
	if err != nil {
		return err
	}
	defer func() {
		for i := range data {
			data[i] = 0
		}
	}()
	name := f.val["name"]
	if name == "" && path != "-" {
		name = strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
	}
	if strings.TrimSpace(name) == "" {
		return errors.New("give the key a name with --name")
	}
	pass := f.val["passphrase"]
	parsed, err := espcrypt.ParseRSAKey(data, pass)
	if errors.Is(err, espcrypt.ErrPassphraseNeeded) && path != "-" {
		if pass, err = secret("Passphrase of the key file: "); err != nil {
			return err
		}
		parsed, err = espcrypt.ParseRSAKey(data, pass)
	}
	if err != nil {
		return err
	}
	defer parsed.Wipe()
	if !parsed.Private {
		return errors.New("that file holds only a public key; an SSH key needs its private key")
	}
	k, err := b.dev.ImportRSAKey(name, parsed.DER)
	if err != nil {
		return err
	}
	k.Private = true
	if err := b.dev.SetKeySSH(k, true); err != nil {
		return err
	}
	line, _, err := publicKeyLine(espcrypt.SSHKey{ID: k.ID, Label: k.Label, Public: k.Public})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "%s SSH key %q stored on %s; delete the file if you no longer need it\n", k.AlgName(), name, b.label())
	fmt.Println(line)
	return nil
}

// sshAdd puts a key on a server: one of espcrypt by its name, or user@host.
func sshAdd(b *board, keys []espcrypt.SSHKey, f *flagSet) error {
	name, to := arg(f.args, 0), arg(f.args, 1)
	if name == "" || to == "" {
		return errors.New("usage: espcrypt ssh add <key> <server | user@host[:port]> [--key <file>] [--fingerprint SHA256:...]")
	}
	q := server.AddKeyRequest{}
	k, err := findNamed(keys, name, "SSH key", func(k espcrypt.SSHKey) string { return k.Label }, func(k espcrypt.SSHKey) int { return k.ID })
	if err == nil {
		q.Name = k.Label
		if q.Key, _, err = publicKeyLine(k); err != nil {
			return err
		}
	} else {
		// One of Keys & certificates; ssh offers it from now on.
		all, lerr := b.dev.ListRSAKeys()
		if lerr != nil {
			return err
		}
		o, ferr := findNamed(all, name, "key", func(k espcrypt.RSAKey) string { return k.Label }, func(k espcrypt.RSAKey) int { return k.ID })
		if ferr != nil {
			return err
		}
		if o.Private && len(b.st.SSHKeyTypes) > 0 {
			if err := sshUse(b, name, true); err != nil {
				return err
			}
		}
		pub, err := ssh.NewPublicKey(o.Public)
		if err != nil {
			return err
		}
		q.Name, q.Key = o.Label, string(ssh.MarshalAuthorizedKey(pub))
	}
	ctx := context.Background()
	l := servers([]*board{b})
	defer l.CloseAll()
	if strings.Contains(to, "@") {
		if q.Setup, err = signInOnce(ctx, to, f); err != nil {
			return err
		}
	} else {
		r, err := l.Records.Get(to)
		if err != nil {
			return err
		}
		q.ServerID = r.ID
	}
	done, err := l.AddKey(ctx, q)
	if err != nil {
		return err
	}
	if done.Already {
		fmt.Printf("%s knew %q already", done.Server, q.Name)
	} else {
		fmt.Printf("%q is on %s now", q.Name, done.Server)
	}
	if done.Works {
		fmt.Print("; signing in with it works")
	}
	fmt.Println()
	if done.Note != "" {
		fmt.Fprintln(os.Stderr, done.Note)
	}
	return nil
}

func sshUse(b *board, name string, on bool) error {
	if len(b.st.SSHKeyTypes) == 0 {
		return fmt.Errorf("%s runs firmware %s, which cannot use these keys for SSH yet (espcrypt update)", b.label(), b.st.Version)
	}
	keys, err := b.dev.ListRSAKeys()
	if err != nil {
		return err
	}
	k, err := findNamed(keys, name, "key", func(k espcrypt.RSAKey) string { return k.Label }, func(k espcrypt.RSAKey) int { return k.ID })
	if err != nil {
		return err
	}
	if on && !k.Private {
		return errors.New("only a key with its private key can sign in")
	}
	if err := b.dev.SetKeySSH(k, on); err != nil {
		return err
	}
	if on {
		fmt.Printf("%q (%s) is now an SSH key\n", k.Label, k.AlgName())
	} else {
		fmt.Printf("%q is no longer offered for SSH (it stays in Keys & certificates)\n", k.Label)
	}
	return nil
}

func sshCert(b *board, ca espcrypt.SSHKey, f *flagSet) error {
	pubPath := arg(f.args, 1)
	if pubPath == "" {
		return errors.New("usage: espcrypt ssh cert <ca key> <key.pub|-> --principals jeff,root [--host] [--days 30] [--id name]")
	}
	var pub []byte
	var err error
	if pubPath == "-" {
		pub, err = io.ReadAll(os.Stdin)
	} else {
		pub, err = os.ReadFile(cleanPath(pubPath))
	}
	if err != nil {
		return err
	}
	days, err := f.number("days", 30)
	if err != nil {
		return err
	}
	req := sshcert.Request{PublicKey: string(pub), Host: f.has("host"), Principals: []string{f.val["principals"]}, Days: days, KeyID: f.val["id"]}
	fmt.Fprintln(os.Stderr, "Signing on the board (press BOOT if it asks)…")
	cert, line, err := sshcert.Sign(b.dev.Signer(ca), req)
	if err != nil {
		return err
	}
	if pubPath != "-" && strings.HasSuffix(pubPath, ".pub") {
		out := strings.TrimSuffix(cleanPath(pubPath), ".pub") + "-cert.pub"
		if err := os.WriteFile(out, []byte(line+"\n"), 0o644); err != nil {
			return err
		}
		fmt.Fprintln(os.Stderr, "Saved", out)
	}
	fmt.Println(line)
	fmt.Fprintf(os.Stderr, "Valid for %s, %d days\n", strings.Join(cert.ValidPrincipals, ", "), days)
	return nil
}
