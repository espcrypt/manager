package espcrypt

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

// RSAKey is an RSA key kept in the encrypted storage of a board. Private
// keys never leave the board; Public is always there.
type RSAKey struct {
	ID      int
	Label   string
	Bits    int
	Private bool
	Origin  string
	Public  *rsa.PublicKey
}

type rsaKeyWire struct {
	ID      int    `json:"id"`
	Label   string `json:"label"`
	Bits    int    `json:"bits"`
	Pub     string `json:"pub"`
	Private bool   `json:"private"`
	Origin  string `json:"origin"`
}

// RSAKeySizes are the sizes a board makes.
var RSAKeySizes = []int{2048, 3072, 4096}

func parseRSAPublic(b64 string) (*rsa.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("invalid RSA public key from the board: %w", err)
	}
	pub, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("the board sent a key that is not RSA")
	}
	return pub, nil
}

func (w rsaKeyWire) key() (RSAKey, error) {
	pub, err := parseRSAPublic(w.Pub)
	if err != nil {
		return RSAKey{}, err
	}
	return RSAKey{ID: w.ID, Label: w.Label, Bits: w.Bits, Private: w.Private, Origin: w.Origin, Public: pub}, nil
}

func (d *Device) ListRSAKeys() ([]RSAKey, error) {
	var out struct {
		Keys []rsaKeyWire `json:"keys"`
	}
	if err := d.call(request{Command: "rsa_list"}, &out); err != nil {
		return nil, err
	}
	keys := make([]RSAKey, 0, len(out.Keys))
	for _, w := range out.Keys {
		k, err := w.key()
		if err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, nil
}

// GenerateRSAKey makes a key on the board with its RSA accelerator. It
// returns the key and how long the board took.
func (d *Device) GenerateRSAKey(label string, bits int) (RSAKey, int, error) {
	var out struct {
		ID     int    `json:"id"`
		Pub    string `json:"pub"`
		Millis int    `json:"millis"`
	}
	if err := d.call(request{Command: "rsa_generate", Label: label, Size: bits}, &out); err != nil {
		return RSAKey{}, 0, err
	}
	pub, err := parseRSAPublic(out.Pub)
	if err != nil {
		return RSAKey{}, 0, err
	}
	return RSAKey{ID: out.ID, Label: label, Bits: pub.N.BitLen(), Private: true, Origin: "generated", Public: pub}, out.Millis, nil
}

// ImportRSAKey stores a key given as DER (PKCS#8 or PKCS#1 private key, or
// SubjectPublicKeyInfo / PKCS#1 public key), see ParseRSAKey.
func (d *Device) ImportRSAKey(label string, der []byte) (RSAKey, error) {
	var out struct {
		ID  int    `json:"id"`
		Pub string `json:"pub"`
	}
	data := base64.StdEncoding.EncodeToString(der)
	if err := d.call(request{Command: "rsa_import", Label: label, Data: data}, &out); err != nil {
		return RSAKey{}, err
	}
	pub, err := parseRSAPublic(out.Pub)
	if err != nil {
		return RSAKey{}, err
	}
	return RSAKey{ID: out.ID, Label: label, Bits: pub.N.BitLen(), Origin: "imported", Public: pub}, nil
}

// SignRSA makes a PKCS#1 v1.5 signature of a SHA-256, SHA-384 or SHA-512
// digest on the board and checks it with the public key.
func (d *Device) SignRSA(key RSAKey, hash crypto.Hash, digest []byte) ([]byte, error) {
	if len(digest) != hash.Size() {
		return nil, errors.New("the digest does not match the hash")
	}
	var out struct {
		Signature string `json:"signature"`
	}
	if err := d.call(request{Command: "rsa_sign", IDValue: key.ID, Data: base64.StdEncoding.EncodeToString(digest)}, &out); err != nil {
		return nil, err
	}
	sig, err := base64.StdEncoding.DecodeString(out.Signature)
	if err != nil {
		return nil, err
	}
	if err := rsa.VerifyPKCS1v15(key.Public, hash, digest, sig); err != nil {
		return nil, errors.New("the board's signature does not verify")
	}
	return sig, nil
}

// ErrPassphraseNeeded: the key file is encrypted; ask for its passphrase.
var ErrPassphraseNeeded = errors.New("this key file is protected with a passphrase")

// ParsedRSAKey is a key read from a file or pasted text, ready to store.
type ParsedRSAKey struct {
	DER     []byte
	Private bool
	Bits    int
	Comment string
}

// Wipe clears the key material.
func (p *ParsedRSAKey) Wipe() {
	for i := range p.DER {
		p.DER[i] = 0
	}
}

func fromPrivate(key any) (*ParsedRSAKey, error) {
	var k *rsa.PrivateKey
	switch v := key.(type) {
	case *rsa.PrivateKey:
		k = v
	case rsa.PrivateKey:
		k = &v
	default:
		return nil, errors.New("this is not an RSA key (only RSA keys go here)")
	}
	if err := k.Validate(); err != nil {
		return nil, fmt.Errorf("the RSA key is not valid: %w", err)
	}
	if len(k.Primes) != 2 {
		return nil, errors.New("only RSA keys with two primes are supported")
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return &ParsedRSAKey{DER: der, Private: true, Bits: k.N.BitLen()}, nil
}

func fromPublic(key any) (*ParsedRSAKey, error) {
	if ck, ok := key.(ssh.CryptoPublicKey); ok {
		key = ck.CryptoPublicKey()
	}
	pub, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("this is not an RSA key (only RSA keys go here)")
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return &ParsedRSAKey{DER: der, Bits: pub.N.BitLen()}, nil
}

// ParseRSAKey reads an RSA key in any common format: PEM (PKCS#1, PKCS#8,
// encrypted PEM, public keys, X.509 certificates), DER, OpenSSH private
// keys (also with a passphrase) and OpenSSH public keys (ssh-rsa ...).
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
	case bytes.HasPrefix(text, []byte("ssh-rsa ")) || bytes.Contains(text, []byte(" ssh-rsa ")):
		pub, comment, _, _, perr := ssh.ParseAuthorizedKey(text)
		if perr != nil {
			return nil, fmt.Errorf("not an OpenSSH public key: %w", perr)
		}
		out, err = fromPublic(pub)
		if out != nil {
			out.Comment = comment
		}
	case bytes.HasPrefix(text, []byte("ssh-")) || bytes.HasPrefix(text, []byte("ecdsa-")):
		return nil, errors.New("this is not an RSA key (only RSA keys go here)")
	default:
		out, err = parseDER(data)
	}
	if err != nil {
		return nil, err
	}
	if out.Bits < 1024 || out.Bits > 4096 {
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
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			return nil, errors.New("no RSA key found in this PEM file")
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
		switch block.Type {
		case "RSA PRIVATE KEY":
			k, err := x509.ParsePKCS1PrivateKey(der)
			if err != nil {
				return nil, fmt.Errorf("not a PKCS#1 RSA key: %w", err)
			}
			return fromPrivate(k)
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(der)
			if err != nil {
				return nil, fmt.Errorf("not a PKCS#8 key: %w", err)
			}
			return fromPrivate(k)
		case "ENCRYPTED PRIVATE KEY":
			return nil, errors.New("PKCS#8 keys encrypted with a passphrase are not supported; convert it first: openssl pkcs8 -in key.pem -out plain.pem")
		case "PUBLIC KEY":
			k, err := x509.ParsePKIXPublicKey(der)
			if err != nil {
				return nil, fmt.Errorf("not a public key: %w", err)
			}
			return fromPublic(k)
		case "RSA PUBLIC KEY":
			k, err := x509.ParsePKCS1PublicKey(der)
			if err != nil {
				return nil, fmt.Errorf("not a PKCS#1 public key: %w", err)
			}
			return fromPublic(k)
		case "CERTIFICATE":
			c, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, fmt.Errorf("not a certificate: %w", err)
			}
			return fromPublic(c.PublicKey)
		}
		// Other blocks (parameters, other certificates in a chain): go on.
	}
}

func parseDER(der []byte) (*ParsedRSAKey, error) {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return fromPrivate(k)
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return fromPrivate(k)
	}
	if k, err := x509.ParsePKIXPublicKey(der); err == nil {
		return fromPublic(k)
	}
	if k, err := x509.ParsePKCS1PublicKey(der); err == nil {
		return fromPublic(k)
	}
	if c, err := x509.ParseCertificate(der); err == nil {
		return fromPublic(c.PublicKey)
	}
	return nil, errors.New("no RSA key found; use a .pem, .der, .key or OpenSSH key file")
}

// RSAPublicPEM is the public key as a PEM "PUBLIC KEY" block.
func RSAPublicPEM(pub *rsa.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// RSAPublicOpenSSH is the public key as an OpenSSH line.
func RSAPublicOpenSSH(pub *rsa.PublicKey, comment string) string {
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
func RSAFingerprint(pub *rsa.PublicKey) string {
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		sum := sha256.Sum256(pub.N.Bytes())
		return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	}
	return ssh.FingerprintSHA256(k)
}

// ExportRSAPrivateKey fetches the private key (PKCS#8 DER) of a stored RSA
// key. The board hands it out only after a BOOT press (firmware 0.1.55 on).
// Wipe the result after use.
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
	priv, ok := parsed.(*rsa.PrivateKey)
	if err != nil || !ok || !bytes.Equal(priv.PublicKey.N.Bytes(), key.Public.N.Bytes()) {
		clear(der)
		return nil, errors.New("the board sent a key that does not match its public key")
	}
	return der, nil
}
