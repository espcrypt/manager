package espcrypt

// Keys kept in the encrypted storage of a board: RSA (made by the chip's RSA
// accelerator), Ed25519, ECDSA P-256 and P-384, each optionally with an
// X.509 certificate attached. The private key stays on the board unless it
// is exported with a BOOT confirmation.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Key types as the board names them.
const (
	AlgRSA     = "rsa"
	AlgEd25519 = "ed25519"
	AlgP256    = "p256"
	AlgP384    = "p384"
)

// RSAKey is a key on the board (the name is historic: it is any type).
type RSAKey struct {
	ID      int
	Label   string
	Alg     string
	Bits    int
	Private bool
	Origin  string
	Public  crypto.PublicKey
	// Cert is the attached certificate (DER), if any.
	Cert  []byte
	Usage Usage
	// SSH: the SSH agent offers this key (firmware 0.1.59+).
	SSH bool
}

// AlgName is the type for people: "RSA-2048", "Ed25519", "ECDSA P-256".
func (k RSAKey) AlgName() string { return AlgName(k.Alg, k.Bits) }

func AlgName(alg string, bits int) string {
	switch alg {
	case AlgEd25519:
		return "Ed25519"
	case AlgP256:
		return "ECDSA P-256"
	case AlgP384:
		return "ECDSA P-384"
	}
	return fmt.Sprintf("RSA-%d", bits)
}

// Certificate is the parsed attached certificate, or nil.
func (k RSAKey) Certificate() *x509.Certificate {
	if len(k.Cert) == 0 {
		return nil
	}
	c, err := x509.ParseCertificate(k.Cert)
	if err != nil {
		return nil
	}
	return c
}

type rsaKeyWire struct {
	ID      int    `json:"id"`
	Label   string `json:"label"`
	Alg     string `json:"alg"`
	Bits    int    `json:"bits"`
	Pub     string `json:"pub"`
	Cert    string `json:"cert"`
	Private bool   `json:"private"`
	Origin  string `json:"origin"`
	SSH     bool   `json:"ssh"`
	Usage
}

// RSAKeySizes are the RSA sizes a board makes.
var RSAKeySizes = []int{2048, 3072, 4096}

// KeyAlgs are the types a board makes and keeps.
var KeyAlgs = []string{AlgRSA, AlgEd25519, AlgP256, AlgP384}

func parseKeyPublic(b64 string) (crypto.PublicKey, string, int, error) {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, "", 0, err
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, "", 0, fmt.Errorf("invalid public key from the board: %w", err)
	}
	alg, bits, err := describePublic(key)
	return key, alg, bits, err
}

func describePublic(key crypto.PublicKey) (string, int, error) {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return AlgRSA, k.N.BitLen(), nil
	case ed25519.PublicKey:
		return AlgEd25519, 256, nil
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return AlgP256, 256, nil
		case elliptic.P384():
			return AlgP384, 384, nil
		}
	}
	return "", 0, errors.New("only RSA, Ed25519, ECDSA P-256 and P-384 keys are supported")
}

func (w rsaKeyWire) key() (RSAKey, error) {
	pub, alg, bits, err := parseKeyPublic(w.Pub)
	if err != nil {
		return RSAKey{}, err
	}
	k := RSAKey{ID: w.ID, Label: w.Label, Alg: alg, Bits: bits, Private: w.Private, Origin: w.Origin, Public: pub, Usage: w.Usage, SSH: w.SSH}
	if w.Cert != "" {
		k.Cert, _ = base64.StdEncoding.DecodeString(w.Cert)
	}
	return k, nil
}

func (d *Device) listKeys(command string) ([]rsaKeyWire, error) {
	var keys []rsaKeyWire
	err := d.listAll(command, func(raw json.RawMessage) error {
		var out struct {
			Keys []rsaKeyWire `json:"keys"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			return err
		}
		keys = append(keys, out.Keys...)
		return nil
	})
	return keys, err
}

func (d *Device) ListRSAKeys() ([]RSAKey, error) {
	wires, err := d.listKeys("rsa_list")
	if err != nil {
		return nil, err
	}
	keys := make([]RSAKey, 0, len(wires))
	for _, w := range wires {
		k, err := w.key()
		if err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, nil
}

// GenerateRSAKey makes an RSA key on the board with its RSA accelerator.
func (d *Device) GenerateRSAKey(label string, bits int) (RSAKey, int, error) {
	return d.GenerateKey(label, AlgRSA, bits)
}

// GenerateKey makes a key of type alg on the board; bits only for RSA. It
// returns the key and how long the board took.
func (d *Device) GenerateKey(label, alg string, bits int) (RSAKey, int, error) {
	var out struct {
		ID     int    `json:"id"`
		Pub    string `json:"pub"`
		Millis int    `json:"millis"`
	}
	req := request{Command: "rsa_generate", Label: label, Size: bits}
	if alg != AlgRSA {
		req = request{Command: "rsa_generate", Label: label, App: alg}
	}
	if err := d.call(req, &out); err != nil {
		return RSAKey{}, 0, err
	}
	pub, gotAlg, gotBits, err := parseKeyPublic(out.Pub)
	if err != nil {
		return RSAKey{}, 0, err
	}
	if gotAlg != alg {
		return RSAKey{}, 0, fmt.Errorf("asked for a %s key, the board made %s (update its firmware)", AlgName(alg, bits), AlgName(gotAlg, gotBits))
	}
	return RSAKey{ID: out.ID, Label: label, Alg: gotAlg, Bits: gotBits, Private: true, Origin: "generated", Public: pub}, out.Millis, nil
}

// ImportRSAKey stores a key given as DER (PKCS#8 private key or
// SubjectPublicKeyInfo, PKCS#1 for RSA), see ParseRSAKey.
func (d *Device) ImportRSAKey(label string, der []byte) (RSAKey, error) {
	var out struct {
		ID  int    `json:"id"`
		Pub string `json:"pub"`
	}
	data := base64.StdEncoding.EncodeToString(der)
	if err := d.call(request{Command: "rsa_import", Label: label, Data: data}, &out); err != nil {
		return RSAKey{}, err
	}
	pub, alg, bits, err := parseKeyPublic(out.Pub)
	if err != nil {
		return RSAKey{}, err
	}
	return RSAKey{ID: out.ID, Label: label, Alg: alg, Bits: bits, Origin: "imported", Public: pub}, nil
}

// SetKeySSH lets the SSH agent offer a key (on) or not (off). Only keys
// with their private key can be SSH keys.
func (d *Device) SetKeySSH(key RSAKey, on bool) error {
	mode := "off"
	if on {
		mode = "on"
	}
	return d.call(request{Command: "key_set_ssh", IDValue: key.ID, Label: mode}, nil)
}

// SetCertificate attaches a certificate (DER) to a key, or removes it (nil).
// It must hold this key's public key.
func (d *Device) SetCertificate(key RSAKey, der []byte) error {
	data := ""
	if der != nil {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("not a certificate: %w", err)
		}
		if !SamePublic(c.PublicKey, key.Public) {
			return errors.New("this certificate belongs to another key")
		}
		if len(der) > 4096 {
			return errors.New("the certificate is larger than 4 KB")
		}
		data = base64.StdEncoding.EncodeToString(der)
	}
	return d.call(request{Command: "key_set_cert", IDValue: key.ID, Data: data}, nil)
}

// SamePublic reports whether two public keys are the same key.
func SamePublic(a, b crypto.PublicKey) bool {
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(b)
}

// SignRSA signs a SHA-256, SHA-384 or SHA-512 digest on the board (RSA:
// PKCS#1 v1.5, ECDSA: DER) and checks it with the public key.
func (d *Device) SignRSA(key RSAKey, hash crypto.Hash, digest []byte) ([]byte, error) {
	if key.Alg == AlgEd25519 {
		return nil, errors.New("an Ed25519 key signs the message itself, not a digest")
	}
	if len(digest) != hash.Size() {
		return nil, errors.New("the digest does not match the hash")
	}
	sig, err := d.signRaw(key, digest, "")
	if err != nil {
		return nil, err
	}
	ok := false
	switch pub := key.Public.(type) {
	case *rsa.PublicKey:
		ok = rsa.VerifyPKCS1v15(pub, hash, digest, sig) == nil
	case *ecdsa.PublicKey:
		ok = ecdsa.VerifyASN1(pub, digest, sig)
	}
	if !ok {
		return nil, errors.New("the board's signature does not verify")
	}
	return sig, nil
}

// SignMessage signs a message with an Ed25519 key on the board (at most 8 KB).
func (d *Device) SignMessage(key RSAKey, message []byte) ([]byte, error) {
	pub, ok := key.Public.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("only Ed25519 keys sign whole messages")
	}
	sig, err := d.signRaw(key, message, "")
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(pub, message, sig) {
		return nil, errors.New("the board's signature does not verify")
	}
	return sig, nil
}

// SignPSS signs a SHA-256 digest with RSA-PSS and a salt of 32 bytes, for the
// secure boot of ESP32 firmware (firmware 0.1.77+).
func (d *Device) SignPSS(key RSAKey, digest []byte) ([]byte, error) {
	pub, ok := key.Public.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("only an RSA key can sign this")
	}
	sig, err := d.signRaw(key, digest, "pss")
	if err != nil {
		return nil, err
	}
	if rsa.VerifyPSS(pub, crypto.SHA256, digest, sig, &rsa.PSSOptions{SaltLength: 32}) != nil {
		return nil, errors.New("the board's signature does not verify")
	}
	return sig, nil
}

func (d *Device) signRaw(key RSAKey, data []byte, way string) ([]byte, error) {
	var out struct {
		Signature string `json:"signature"`
	}
	if err := d.call(request{Command: "rsa_sign", IDValue: key.ID, App: way, Data: base64.StdEncoding.EncodeToString(data)}, &out); err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Signature)
}

// KeySigner is a crypto.Signer for a key on the board, for x509, PGP and
// anything else that takes one. RSA signs PKCS#1 v1.5 only.
func (d *Device) KeySigner(key RSAKey) crypto.Signer { return boardSigner{d, key} }

type boardSigner struct {
	dev *Device
	key RSAKey
}

func (s boardSigner) Public() crypto.PublicKey { return s.key.Public }

func (s boardSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if _, pss := opts.(*rsa.PSSOptions); pss {
		return nil, errors.New("the board signs RSA with PKCS#1 v1.5 only")
	}
	if s.key.Alg == AlgEd25519 {
		return s.dev.SignMessage(s.key, digest)
	}
	return s.dev.SignRSA(s.key, opts.HashFunc(), digest)
}

// ErrPassphraseNeeded: the key file is encrypted; ask for its passphrase.
var ErrPassphraseNeeded = errors.New("this key file is protected with a passphrase")

// ParsedRSAKey is a key read from a file or pasted text, ready to store.
type ParsedRSAKey struct {
	DER     []byte
	Private bool
	Alg     string
	Bits    int
	Comment string
	// Cert: the certificate found with the key, if any (DER).
	Cert []byte
}

// Wipe clears the key material.
func (p *ParsedRSAKey) Wipe() {
	for i := range p.DER {
		p.DER[i] = 0
	}
}

func fromPrivate(key any) (*ParsedRSAKey, error) {
	switch v := key.(type) {
	case rsa.PrivateKey:
		key = &v
	case *ed25519.PrivateKey:
		key = *v
	}
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if err := k.Validate(); err != nil {
			return nil, fmt.Errorf("the RSA key is not valid: %w", err)
		}
		if len(k.Primes) != 2 {
			return nil, errors.New("only RSA keys with two primes are supported")
		}
	case *ecdsa.PrivateKey, ed25519.PrivateKey:
	default:
		return nil, errors.New("this key type is not supported (RSA, Ed25519, ECDSA P-256 and P-384 are)")
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("this key type is not supported")
	}
	alg, bits, err := describePublic(signer.Public())
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return &ParsedRSAKey{DER: der, Private: true, Alg: alg, Bits: bits}, nil
}

func fromPublic(key any) (*ParsedRSAKey, error) {
	if ck, ok := key.(ssh.CryptoPublicKey); ok {
		key = ck.CryptoPublicKey()
	}
	alg, bits, err := describePublic(key)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, err
	}
	return &ParsedRSAKey{DER: der, Alg: alg, Bits: bits}, nil
}

// ParseRSAKey reads a key in any common format: PEM (PKCS#1, PKCS#8, SEC1
// EC keys, encrypted PEM, public keys, X.509 certificates), DER, OpenSSH
// private keys (also with a passphrase) and OpenSSH public key lines. RSA,
// Ed25519, ECDSA P-256 and P-384.
func ParseRSAKey(data []byte, passphrase string) (*ParsedRSAKey, error) {
	text := bytes.TrimSpace(data)
	if len(text) == 0 {
		return nil, errors.New("the key is empty")
	}
	var out *ParsedRSAKey
	var err error
	switch {
	case bytes.HasPrefix(text, []byte("-----BEGIN OPENSSH PRIVATE KEY-----")):
		out, err = parseOpenSSH(text, passphrase)
	case bytes.Contains(text, []byte("-----BEGIN ")):
		out, err = parsePEM(text, passphrase)
	case bytes.HasPrefix(text, []byte("ssh-")) || bytes.HasPrefix(text, []byte("ecdsa-")) || bytes.Contains(text, []byte(" ssh-")):
		pub, comment, _, _, perr := ssh.ParseAuthorizedKey(text)
		if perr != nil {
			return nil, fmt.Errorf("not an OpenSSH public key: %w", perr)
		}
		out, err = fromPublic(pub)
		if out != nil {
			out.Comment = comment
		}
	default:
		out, err = parseDER(data)
	}
	if err != nil {
		return nil, err
	}
	if out.Alg == AlgRSA && (out.Bits < 1024 || out.Bits > 4096) {
		out.Wipe()
		return nil, fmt.Errorf("the key has %d bits; RSA keys of 1024 to 4096 bits are supported", out.Bits)
	}
	return out, nil
}

func parseOpenSSH(text []byte, passphrase string) (*ParsedRSAKey, error) {
	var key any
	var err error
	if passphrase != "" {
		key, err = ssh.ParseRawPrivateKeyWithPassphrase(text, []byte(passphrase))
	} else {
		key, err = ssh.ParseRawPrivateKey(text)
	}
	var missing *ssh.PassphraseMissingError
	if errors.As(err, &missing) {
		return nil, ErrPassphraseNeeded
	}
	if err != nil {
		if passphrase != "" && strings.Contains(err.Error(), "decryption") {
			return nil, errors.New("wrong passphrase for this key")
		}
		return nil, fmt.Errorf("not an OpenSSH private key: %w", err)
	}
	return fromPrivate(key)
}

func parsePEM(text []byte, passphrase string) (*ParsedRSAKey, error) {
	rest := text
	var found *ParsedRSAKey
	var cert []byte
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = next
		der := block.Bytes
		//nolint:staticcheck // legacy encrypted PEM ("Proc-Type: 4,ENCRYPTED") is still common
		if x509.IsEncryptedPEMBlock(block) {
			if passphrase == "" {
				return nil, ErrPassphraseNeeded
			}
			//nolint:staticcheck
			plain, err := x509.DecryptPEMBlock(block, []byte(passphrase))
			if err != nil {
				return nil, errors.New("wrong passphrase for this key")
			}
			der = plain
		}
		var p *ParsedRSAKey
		var err error
		switch block.Type {
		case "RSA PRIVATE KEY":
			k, perr := x509.ParsePKCS1PrivateKey(der)
			if perr != nil {
				return nil, fmt.Errorf("not a PKCS#1 RSA key: %w", perr)
			}
			p, err = fromPrivate(k)
		case "EC PRIVATE KEY":
			k, perr := x509.ParseECPrivateKey(der)
			if perr != nil {
				return nil, fmt.Errorf("not an EC key: %w", perr)
			}
			p, err = fromPrivate(k)
		case "PRIVATE KEY":
			k, perr := x509.ParsePKCS8PrivateKey(der)
			if perr != nil {
				return nil, fmt.Errorf("not a PKCS#8 key: %w", perr)
			}
			p, err = fromPrivate(k)
		case "ENCRYPTED PRIVATE KEY":
			return nil, errors.New("PKCS#8 keys encrypted with a passphrase are not supported; convert it first: openssl pkcs8 -in key.pem -out plain.pem")
		case "PUBLIC KEY":
			k, perr := x509.ParsePKIXPublicKey(der)
			if perr != nil {
				return nil, fmt.Errorf("not a public key: %w", perr)
			}
			p, err = fromPublic(k)
		case "RSA PUBLIC KEY":
			k, perr := x509.ParsePKCS1PublicKey(der)
			if perr != nil {
				return nil, fmt.Errorf("not a PKCS#1 public key: %w", perr)
			}
			p, err = fromPublic(k)
		case "CERTIFICATE":
			if cert == nil {
				cert = der
			}
			continue
		default:
			continue // parameters and the like
		}
		if err != nil {
			return nil, err
		}
		if found == nil {
			found = p
		}
	}
	if found == nil && cert != nil {
		c, err := x509.ParseCertificate(cert)
		if err != nil {
			return nil, fmt.Errorf("not a certificate: %w", err)
		}
		found, err = fromPublic(c.PublicKey)
		if err != nil {
			return nil, err
		}
	}
	if found == nil {
		return nil, errors.New("no key found in this PEM file")
	}
	found.Cert = cert
	return found, nil
}

func parseDER(der []byte) (*ParsedRSAKey, error) {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return fromPrivate(k)
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return fromPrivate(k)
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return fromPrivate(k)
	}
	if k, err := x509.ParsePKIXPublicKey(der); err == nil {
		return fromPublic(k)
	}
	if k, err := x509.ParsePKCS1PublicKey(der); err == nil {
		return fromPublic(k)
	}
	if c, err := x509.ParseCertificate(der); err == nil {
		p, err := fromPublic(c.PublicKey)
		if p != nil {
			p.Cert = der
		}
		return p, err
	}
	return nil, errors.New("no key found; use a .pem, .der, .key, .crt or OpenSSH key file")
}

// RSAPublicPEM is the public key as a PEM "PUBLIC KEY" block.
func RSAPublicPEM(pub crypto.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// RSAPublicOpenSSH is the public key as an OpenSSH line.
func RSAPublicOpenSSH(pub crypto.PublicKey, comment string) string {
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		return ""
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	if comment = strings.TrimSpace(comment); comment != "" {
		line += " " + strings.ReplaceAll(comment, " ", "-")
	}
	return line
}

// RSAFingerprint is the SHA-256 fingerprint as OpenSSH shows it.
func RSAFingerprint(pub crypto.PublicKey) string {
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		der, _ := x509.MarshalPKIXPublicKey(pub)
		sum := sha256.Sum256(der)
		return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	}
	return ssh.FingerprintSHA256(k)
}

// ExportRSAPrivateKey fetches the private key (PKCS#8 DER) of a stored key.
// The board hands it out only after a BOOT confirmation. Wipe the result
// after use.
func (d *Device) ExportRSAPrivateKey(key RSAKey) ([]byte, error) {
	if !key.Private {
		return nil, errors.New("only the public part of this key is stored")
	}
	var out struct {
		Priv string `json:"priv"`
	}
	if err := d.call(request{Command: "rsa_export", IDValue: key.ID}, &out); err != nil {
		return nil, err
	}
	der, err := base64.StdEncoding.DecodeString(out.Priv)
	out.Priv = ""
	if err != nil {
		return nil, errors.New("the board sent an unreadable key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	signer, ok := parsed.(crypto.Signer)
	if err != nil || !ok || !SamePublic(signer.Public(), key.Public) {
		clear(der)
		return nil, errors.New("the board sent a key that does not match its public key")
	}
	return der, nil
}

// DangerConfirm asks the board for a BOOT press followed by BOOT held for
// two seconds (firmware with "dangerConfirm").
func (d *Device) DangerConfirm() error {
	return d.call(request{Command: "danger_confirm"}, nil)
}
