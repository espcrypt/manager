// Package pgpkey does OpenPGP with RSA keys kept on an espvault: a PGP
// public key to hand out, clearsigned messages signed on the board and the
// check of such messages, plus the check of plain file signatures.
package pgpkey

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/openpgp/armor"     //nolint:staticcheck // only RSA signing, which it does well
	"golang.org/x/crypto/openpgp/clearsign" //nolint:staticcheck
	"golang.org/x/crypto/openpgp/packet"    //nolint:staticcheck

	"espcrypt/internal/espcrypt"
)

// Created is the creation time of every PGP key made from a board key.
// A PGP fingerprint covers the creation time, so a fixed one gives the same
// fingerprint on every computer, every time.
var Created = time.Unix(1735689600, 0) // 2025-01-01 00:00:00 UTC

// signer signs with an RSA key on the board (PKCS#1 v1.5).
type signer struct {
	dev *espcrypt.Device
	key espcrypt.RSAKey
}

func (s signer) Public() crypto.PublicKey { return s.key.Public }

func (s signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if _, pss := opts.(*rsa.PSSOptions); pss {
		return nil, errors.New("the board signs with PKCS#1 v1.5 only")
	}
	return s.dev.SignRSA(s.key, opts.HashFunc(), digest)
}

type Key struct {
	Fingerprint string `json:"fingerprint"`
	KeyID       string `json:"keyId"`
	Armored     string `json:"armored"`
}

func fingerprint(pub *packet.PublicKey) string { return fmt.Sprintf("%X", pub.Fingerprint[:]) }

// PublicKey makes the PGP public key of a board key: the key, a user ID
// (the key's name) and a self-signature made on the board, all dated
// Created, so it is the same every time.
func PublicKey(dev *espcrypt.Device, k espcrypt.RSAKey) (Key, error) {
	if !k.Private {
		return Key{}, errors.New("a PGP key needs the private key on the board, to sign its own name")
	}
	priv := packet.NewSignerPrivateKey(Created, signer{dev, k})
	pub := &priv.PublicKey
	uid := packet.NewUserId(k.Label, "made on an espvault", "")
	if uid == nil {
		return Key{}, errors.New("the key's name cannot be a PGP user ID")
	}
	primary := true
	self := &packet.Signature{
		SigType:      packet.SigTypePositiveCert,
		PubKeyAlgo:   packet.PubKeyAlgoRSA,
		Hash:         crypto.SHA256,
		CreationTime: Created,
		IssuerKeyId:  &pub.KeyId,
		IsPrimaryId:  &primary,
		FlagsValid:   true,
		FlagSign:     true,
		FlagCertify:  true,
	}
	cfg := &packet.Config{DefaultHash: crypto.SHA256, Time: func() time.Time { return Created }}
	if err := self.SignUserId(uid.Id, pub, priv, cfg); err != nil {
		return Key{}, err
	}
	var out bytes.Buffer
	w, err := armor.Encode(&out, "PGP PUBLIC KEY BLOCK", map[string]string{"Comment": "espvault RSA key " + k.Label})
	if err != nil {
		return Key{}, err
	}
	for _, step := range []func() error{
		func() error { return pub.Serialize(w) },
		func() error { return uid.Serialize(w) },
		func() error { return self.Serialize(w) },
		w.Close,
	} {
		if err := step(); err != nil {
			return Key{}, err
		}
	}
	return Key{Fingerprint: fingerprint(pub), KeyID: fmt.Sprintf("%016X", pub.KeyId), Armored: out.String() + "\n"}, nil
}

// Sign clearsigns a text with a board key (SHA-256).
func Sign(dev *espcrypt.Device, k espcrypt.RSAKey, text string) (string, error) {
	if !k.Private {
		return "", errors.New("only the public part of this key is stored, so it cannot sign")
	}
	if strings.TrimSpace(text) == "" {
		return "", errors.New("write the message first")
	}
	priv := packet.NewSignerPrivateKey(Created, signer{dev, k})
	var out bytes.Buffer
	w, err := clearsign.Encode(&out, priv, &packet.Config{DefaultHash: crypto.SHA256, Time: time.Now})
	if err != nil {
		return "", err
	}
	if _, err := io.WriteString(w, text); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return out.String(), nil
}

type Result struct {
	Valid       bool   `json:"valid"`
	Key         string `json:"key"`
	Fingerprint string `json:"fingerprint"`
	Signed      string `json:"signed"`
	Message     string `json:"message"`
}

// Verify checks a clearsigned message against the given board keys (public
// parts are enough).
func Verify(keys []espcrypt.RSAKey, text string) (Result, error) {
	block, _ := clearsign.Decode([]byte(text))
	if block == nil {
		return Result{}, errors.New("this is not a PGP signed message (-----BEGIN PGP SIGNED MESSAGE-----)")
	}
	p, err := packet.Read(block.ArmoredSignature.Body)
	if err != nil {
		return Result{}, errors.New("the signature in the message cannot be read")
	}
	sig, ok := p.(*packet.Signature)
	if !ok || sig.IssuerKeyId == nil {
		return Result{}, errors.New("the message has no usable signature")
	}
	res := Result{Message: string(block.Plaintext)}
	if !sig.CreationTime.IsZero() {
		res.Signed = sig.CreationTime.Local().Format("2006-01-02 15:04")
	}
	for _, k := range keys {
		pub := packet.NewRSAPublicKey(Created, k.Public)
		if pub.KeyId != *sig.IssuerKeyId {
			continue
		}
		res.Key, res.Fingerprint = k.Label, fingerprint(pub)
		h := sig.Hash.New()
		h.Write(block.Bytes)
		res.Valid = pub.VerifySignature(h, sig) == nil
		return res, nil
	}
	return res, fmt.Errorf("signed by PGP key %016X, which is not on this espvault", *sig.IssuerKeyId)
}

// VerifyFile checks a file against a PKCS#1 v1.5 signature (SHA-256, -384
// or -512), the kind "Sign a file" makes.
func VerifyFile(k espcrypt.RSAKey, file, sigPath string) (string, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	sig, err := os.ReadFile(sigPath)
	if err != nil {
		return "", err
	}
	s256 := sha256.Sum256(data)
	s384 := sha512.Sum384(data)
	s512 := sha512.Sum512(data)
	for _, c := range []struct {
		h crypto.Hash
		d []byte
	}{{crypto.SHA256, s256[:]}, {crypto.SHA384, s384[:]}, {crypto.SHA512, s512[:]}} {
		if rsa.VerifyPKCS1v15(k.Public, c.h, c.d, sig) == nil {
			return fmt.Sprintf("Valid: signed with %s (%s)", k.Label, c.h), nil
		}
	}
	return "", fmt.Errorf("NOT valid: this signature was not made with %s for this file", k.Label)
}
