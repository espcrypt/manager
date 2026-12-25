package main

import (
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"software.sslmate.com/src/go-pkcs12"

	"espcrypt/internal/authenticode"
	"espcrypt/internal/certs"
	"espcrypt/internal/espcrypt"
	"espcrypt/internal/espsign"
)

// certCmd: certificates for keys on the board (espcrypt cert ...).
func certCmd(a []string, bs []*board) error {
	cmd, rest := sub(a, "list show csr self-sign ca issue sign-csr import export remove p12 verify")
	f, err := parseFlags(rest, "cn org unit country dns ip email days usage by out password", "ca der chain")
	if err != nil {
		return err
	}
	b, err := unlockedBoard(bs, "")
	if err != nil {
		return err
	}
	if st, err := b.dev.CachedStatus(10 * time.Second); err == nil && st.Version != "" && !st.Certificates {
		return fmt.Errorf("%s runs firmware %s, which keeps no certificates yet (espcrypt update)", b.label(), st.Version)
	}
	keys, err := b.dev.ListRSAKeys()
	if err != nil {
		return err
	}
	find := func(name string) (espcrypt.RSAKey, error) {
		return findNamed(keys, name, "key", func(k espcrypt.RSAKey) string { return k.Label }, func(k espcrypt.RSAKey) int { return k.ID })
	}
	pool := func() []*x509.Certificate {
		var out []*x509.Certificate
		for _, k := range keys {
			if c := k.Certificate(); c != nil {
				out = append(out, c)
			}
		}
		return out
	}
	days, err := f.number("days", 0)
	if err != nil {
		return err
	}
	req := certs.Request{
		CommonName: f.val["cn"], Organization: f.val["org"], Unit: f.val["unit"], Country: f.val["country"],
		DNS: f.val["dns"], IPs: f.val["ip"], Emails: f.val["email"], Days: days, CA: f.val["ca"] != "", Usage: f.val["usage"],
	}
	write := func(data []byte, name string, mode os.FileMode) error {
		out := or(f.val["out"], name)
		if out == "-" {
			_, err := os.Stdout.Write(data)
			return err
		}
		if err := os.WriteFile(cleanPath(out), data, mode); err != nil {
			return err
		}
		fmt.Println("Saved as", out)
		return nil
	}
	switch cmd {
	case "", "list":
		n := 0
		for _, k := range keys {
			c := k.Certificate()
			if c == nil {
				continue
			}
			n++
			v := certs.ViewOf(c)
			state := fmt.Sprintf("%d days left", v.DaysLeft)
			if v.Expired {
				state = "EXPIRED"
			}
			kind := "issued by " + c.Issuer.CommonName
			if v.SelfSigned {
				kind = "self-signed"
			}
			if v.IsCA {
				kind += ", CA"
			}
			fmt.Printf("%-24s %-28s %-28s %s\n", k.Label, v.CommonName, kind, state)
		}
		if n == 0 {
			fmt.Println("No certificates (espcrypt cert self-sign <key> --cn <name>, espcrypt cert csr <key> --cn <name>)")
		}
		return nil
	case "verify":
		path := arg(f.args, 0)
		if path == "" {
			return errors.New("usage: espcrypt cert verify <certificate file>")
		}
		data, err := os.ReadFile(cleanPath(path))
		if err != nil {
			return err
		}
		all, err := certs.ParseAll(data)
		if err != nil {
			return err
		}
		res := certs.Verify(all, pool())
		if !res.Valid {
			return fmt.Errorf("NOT valid: %s", res.Problem)
		}
		fmt.Println("Valid:", res.Subject)
		for i, s := range res.Chain {
			fmt.Printf("  %d. %s\n", i+1, s)
		}
		return nil
	}
	k, err := find(arg(f.args, 0))
	if err != nil {
		return err
	}
	needPrivate := func() error {
		if !k.Private {
			return errors.New("only the public part of " + k.Label + " is stored, so it cannot sign")
		}
		return nil
	}
	if req.CommonName == "" {
		req.CommonName = k.Label
	}
	attach := func(der []byte, what string) error {
		if err := b.dev.SetCertificate(k, der); err != nil {
			return err
		}
		c, _ := x509.ParseCertificate(der)
		fmt.Printf("%s for %q attached to %s (valid until %s)\n", what, c.Subject.CommonName, k.Label, c.NotAfter.Format("2006-01-02"))
		return nil
	}
	switch cmd {
	case "show":
		c := k.Certificate()
		if c == nil {
			return errors.New(k.Label + " has no certificate")
		}
		v := certs.ViewOf(c)
		fmt.Printf("Subject:   %s\nIssuer:    %s\nValid:     %s to %s\nNames:     %s\nUse:       %s\nSignature: %s\nSerial:    %s\nSHA-256:   %s\n",
			v.Subject, v.Issuer, v.NotBefore, v.NotAfter, strings.Join(v.Names, ", "), strings.Join(v.Usage, ", "), v.SigAlg, v.Serial, v.Fingerprint)
		return nil
	case "csr":
		if err := needPrivate(); err != nil {
			return err
		}
		der, err := certs.CSR(b.dev.KeySigner(k), req)
		if err != nil {
			return err
		}
		return write([]byte(certs.PEM("CERTIFICATE REQUEST", der)), safeFileName(req.CommonName)+".csr", 0o644)
	case "self-sign", "ca":
		if err := needPrivate(); err != nil {
			return err
		}
		if cmd == "ca" {
			req.CA = true
			if days == 0 {
				req.Days = 3650
			}
		}
		der, err := certs.SelfSigned(b.dev.KeySigner(k), req)
		if err != nil {
			return err
		}
		return attach(der, map[bool]string{true: "CA certificate", false: "Self-signed certificate"}[req.CA])
	case "issue":
		ca, err := find(f.val["by"])
		if err != nil {
			return errors.New("name the CA key with --by <key>")
		}
		if !ca.Private {
			return errors.New("only the public part of " + ca.Label + " is stored, so it cannot sign")
		}
		der, err := certs.Issue(ca.Certificate(), b.dev.KeySigner(ca), k.Public, req)
		if err != nil {
			return err
		}
		return attach(der, "Certificate signed by "+ca.Label)
	case "sign-csr":
		if err := needPrivate(); err != nil {
			return err
		}
		path := arg(f.args, 1)
		if path == "" {
			return errors.New("usage: espcrypt cert sign-csr <CA key> <request.csr> [--days N] [--usage server|client|code|email] [--ca] [--out file.crt]")
		}
		data, err := os.ReadFile(cleanPath(path))
		if err != nil {
			return err
		}
		der, csr, err := certs.SignCSR(k.Certificate(), b.dev.KeySigner(k), data, req)
		if err != nil {
			return err
		}
		out := certs.PEM("CERTIFICATE", der) + certs.PEM("CERTIFICATE", k.Certificate().Raw)
		return write([]byte(out), safeFileName(or(csr.Subject.CommonName, "certificate"))+".crt", 0o644)
	case "import":
		path := arg(f.args, 1)
		if path == "" {
			return errors.New("usage: espcrypt cert import <key> <certificate file|->")
		}
		data, err := readInput(path)
		if err != nil {
			return err
		}
		all, err := certs.ParseAll(data)
		if err != nil {
			return err
		}
		c := certs.FindFor(all, k.Public)
		if c == nil {
			return errors.New("none of the certificates in the file belongs to " + k.Label)
		}
		return attach(c.Raw, "Certificate")
	case "export":
		c := k.Certificate()
		if c == nil {
			return errors.New(k.Label + " has no certificate")
		}
		if f.val["der"] != "" {
			return write(c.Raw, safeFileName(k.Label)+".cer", 0o644)
		}
		out := certs.PEM("CERTIFICATE", c.Raw)
		if f.val["chain"] != "" {
			for range 8 {
				if string(c.RawIssuer) == string(c.RawSubject) {
					break
				}
				var next *x509.Certificate
				for _, p := range pool() {
					if p.IsCA && c.CheckSignatureFrom(p) == nil {
						next = p
						break
					}
				}
				if next == nil {
					break
				}
				out += certs.PEM("CERTIFICATE", next.Raw)
				c = next
			}
		}
		if f.val["out"] == "" {
			fmt.Print(out)
			return nil
		}
		return write([]byte(out), "", 0o644)
	case "remove":
		if k.Certificate() == nil {
			return errors.New(k.Label + " has no certificate")
		}
		if err := sureOn(b, "The certificate of "+k.Label+" is taken off the board; the key stays."); err != nil {
			return err
		}
		if err := b.dev.SetCertificate(k, nil); err != nil {
			return err
		}
		fmt.Println("Certificate removed from", k.Label)
		return nil
	case "p12":
		c := k.Certificate()
		if c == nil {
			return errors.New("a .p12 needs a certificate; make or import one first")
		}
		if !k.Private {
			return errors.New("only the public part of " + k.Label + " is stored")
		}
		pass := f.val["password"]
		if pass == "" {
			if pass, err = newSecret("Password for the .p12 file (at least 8 characters): ", ""); err != nil {
				return err
			}
		}
		if len(pass) < 8 {
			return errors.New("use a password of at least 8 characters")
		}
		var chain []*x509.Certificate
		for cur := c; string(cur.RawIssuer) != string(cur.RawSubject) && len(chain) < 8; {
			var next *x509.Certificate
			for _, p := range pool() {
				if p.IsCA && cur.CheckSignatureFrom(p) == nil {
					next = p
					break
				}
			}
			if next == nil {
				break
			}
			chain = append(chain, next)
			cur = next
		}
		fmt.Fprintln(os.Stderr, bootHint(b))
		der, err := b.dev.ExportRSAPrivateKey(k)
		if err != nil {
			return err
		}
		defer clear(der)
		priv, err := x509.ParsePKCS8PrivateKey(der)
		if err != nil {
			return err
		}
		data, err := pkcs12.Modern.Encode(priv, c, chain, pass)
		if err != nil {
			return err
		}
		defer clear(data)
		return write(data, safeFileName(k.Label)+".p12", 0o600)
	}
	return nil
}

// signsFirmware tells whether these are ESP32 firmware files and not programs.
func signsFirmware(files []string) (bool, error) {
	n := 0
	for _, p := range files {
		f, err := os.Open(cleanPath(p))
		if err != nil {
			return false, err
		}
		head, err := io.ReadAll(io.LimitReader(f, 0x9000))
		f.Close()
		if err != nil {
			return false, err
		}
		if espsign.Is(head) {
			n++
		}
	}
	if n > 0 && n < len(files) {
		return false, errors.New("sign ESP32 firmware and programs apart from each other")
	}
	return n > 0, nil
}

func signFirmware(b *board, k espcrypt.RSAKey, files []string) error {
	pub, ok := k.Public.(*rsa.PublicKey)
	if !ok || !espsign.Suitable(pub) {
		return espsign.ErrKey
	}
	if !b.st.PSS {
		return fmt.Errorf("the board runs firmware %s, which cannot sign ESP32 firmware yet; update it first (espcrypt update)", b.st.Version)
	}
	failed := 0
	for _, p := range files {
		p = cleanPath(p)
		note, err := func() (string, error) {
			info, err := os.Stat(p)
			if err != nil {
				return "", err
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return "", err
			}
			signed, res, err := espsign.Sign(data, pub, func(digest []byte) ([]byte, error) { return b.dev.SignPSS(k, digest) })
			if err != nil {
				return "", err
			}
			if err := os.WriteFile(p+".signing", signed, info.Mode().Perm()); err != nil {
				return "", err
			}
			if err := os.Rename(p+".signing", p); err != nil {
				os.Remove(p + ".signing")
				return "", err
			}
			if res.Replaced {
				return ", old signature replaced", nil
			}
			return "", nil
		}()
		if err != nil {
			failed++
			fmt.Fprintf(os.Stderr, "%s: %v\n", p, err)
			continue
		}
		fmt.Printf("%s: signed with %s%s\n", p, k.Label, note)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d files not signed", failed, len(files))
	}
	return nil
}

// codesignCmd signs Windows programs with Authenticode (espcrypt codesign).
func codesignCmd(a []string, bs []*board) error {
	f, err := parseFlags(a, "tsa desc", "no-timestamp check")
	if err != nil {
		return err
	}
	if f.val["check"] != "" || arg(f.args, 0) == "check" {
		files := f.args
		if arg(files, 0) == "check" {
			files = files[1:]
		}
		if len(files) == 0 {
			return errors.New("usage: espcrypt codesign check <program>")
		}
		for _, p := range files {
			data, err := os.ReadFile(cleanPath(p))
			if err != nil {
				return err
			}
			if espsign.Is(data) {
				pub, err := espsign.Check(data)
				if errors.Is(err, espsign.ErrNotSigned) {
					fmt.Printf("%s: not signed\n", p)
				} else if err != nil {
					fmt.Printf("%s: NOT valid: %v\n", p, err)
				} else {
					fmt.Printf("%s: signed, unchanged since; key digest %s\n", p, espsign.KeyDigest(pub))
				}
				continue
			}
			signed, err := authenticode.Signed(data)
			switch {
			case err != nil:
				fmt.Printf("%s: NOT valid: %v\n", p, err)
			case !signed:
				fmt.Printf("%s: not signed\n", p)
			default:
				fmt.Printf("%s: signed, unchanged since\n", p)
			}
		}
		return nil
	}
	if len(f.args) < 2 {
		return errors.New("usage: espcrypt codesign <key> <program>... [--no-timestamp] [--tsa <url>] [--desc <text>]")
	}
	b, err := unlockedBoard(bs, "")
	if err != nil {
		return err
	}
	keys, err := b.dev.ListRSAKeys()
	if err != nil {
		return err
	}
	k, err := findNamed(keys, f.args[0], "key", func(k espcrypt.RSAKey) string { return k.Label }, func(k espcrypt.RSAKey) int { return k.ID })
	if err != nil {
		return err
	}
	if !k.Private {
		return errors.New("only the public part of " + k.Label + " is stored")
	}
	if firmware, err := signsFirmware(f.args[1:]); err != nil {
		return err
	} else if firmware {
		return signFirmware(b, k, f.args[1:])
	}
	c := k.Certificate()
	if err := authenticode.CheckCertificate(c); err != nil {
		return err
	}
	var chain []*x509.Certificate
	for cur := c; string(cur.RawIssuer) != string(cur.RawSubject) && len(chain) < 8; {
		var next *x509.Certificate
		for _, o := range keys {
			if p := o.Certificate(); p != nil && p.IsCA && cur.CheckSignatureFrom(p) == nil {
				next = p
				break
			}
		}
		if next == nil {
			break
		}
		chain = append(chain, next)
		cur = next
	}
	tsa := or(f.val["tsa"], authenticode.DefaultTimestampURL)
	if f.val["no-timestamp"] != "" {
		tsa = ""
	}
	failed := 0
	for _, p := range f.args[1:] {
		p = cleanPath(p)
		info, err := os.Stat(p)
		if err == nil {
			var data, signed []byte
			var res authenticode.Result
			if data, err = os.ReadFile(p); err == nil {
				if signed, res, err = authenticode.Sign(data, c, b.dev.KeySigner(k), authenticode.Options{Chain: chain, TimestampURL: tsa, Description: f.val["desc"]}); err == nil {
					if err = os.WriteFile(p+".signing", signed, info.Mode().Perm()); err == nil {
						if err = os.Rename(p+".signing", p); err != nil {
							os.Remove(p + ".signing")
						}
					}
				}
			}
			if err == nil {
				note := ""
				if res.Timestamped {
					note = ", timestamped"
				}
				if res.Replaced {
					note += ", old signature replaced"
				}
				fmt.Printf("%s: signed with %s%s\n", p, k.Label, note)
				continue
			}
		}
		failed++
		fmt.Fprintf(os.Stderr, "%s: %v\n", p, err)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d programs not signed", failed, len(f.args)-1)
	}
	return nil
}
