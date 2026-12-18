// Package pgpkey does OpenPGP with RSA and ECDSA keys kept on an espvault: a PGP
// public key to hand out, clearsigned messages signed on the board and the
// check of such messages, plus the check of plain file signatures.
package pgpkey

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/openpgp/armor"     //nolint:staticcheck // RSA and ECDSA signing, which it does well
	"golang.org/x/crypto/openpgp/clearsign" //nolint:staticcheck
	"golang.org/x/crypto/openpgp/packet"    //nolint:staticcheck

	"espcrypt/internal/espcrypt"
)

// Created is the creation time of every PGP key made from a board key.
// A PGP fingerprint covers the creation time, so a fixed one gives the same
// fingerprint on every computer, every time.
var Created = time.Unix(1735689600, 0) // 2025-01-01 00:00:00 UTC

// pgpReady: PGP works with RSA and ECDSA keys here (not Ed25519).
func pgpReady(k espcrypt.RSAKey) error {
	if k.Alg == espcrypt.AlgEd25519 {
		return errors.New("PGP is available for RSA and ECDSA keys, not for Ed25519 keys")
	}
	return nil
}

func pgpPublic(k espcrypt.RSAKey) *packet.PublicKey {
	switch pub := k.Public.(type) {
	case *rsa.PublicKey:
		return packet.NewRSAPublicKey(Created, pub)
	case *ecdsa.PublicKey:
		return packet.NewECDSAPublicKey(Created, pub)
	}
	return nil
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
	if err := pgpReady(k); err != nil {
		return Key{}, err
	}
	priv := packet.NewSignerPrivateKey(Created, dev.KeySigner(k))
	pub := &priv.PublicKey
	uid := packet.NewUserId(k.Label, "made on an espvault", "")
	if uid == nil {
		return Key{}, errors.New("the key's name cannot be a PGP user ID")
	}
	primary := true
	self := &packet.Signature{
		SigType:      packet.SigTypePositiveCert,
		PubKeyAlgo:   pub.PubKeyAlgo,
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
	w, err := armor.Encode(&out, "PGP PUBLIC KEY BLOCK", map[string]string{"Comment": "espvault " + k.AlgName() + " key " + k.Label})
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
	if err := pgpReady(k); err != nil {
		return "", err
	}
	priv := packet.NewSignerPrivateKey(Created, dev.KeySigner(k))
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
		pub := pgpPublic(k)
		if pub == nil || pub.KeyId != *sig.IssuerKeyId {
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

// VerifyFile checks a file against a signature as "Sign a file" makes it:
// RSA PKCS#1 v1.5 or ECDSA (DER) over SHA-256/384/512 of the file, or
// Ed25519 over the SHA-512 of the file.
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
	if pub, ok := k.Public.(ed25519.PublicKey); ok {
		if ed25519.Verify(pub, s512[:], sig) {
			return fmt.Sprintf("Valid: signed with %s (Ed25519 over SHA-512)", k.Label), nil
		}
		return "", fmt.Errorf("NOT valid: this signature was not made with %s for this file", k.Label)
	}
	for _, c := range []struct {
		h crypto.Hash
		d []byte
	}{{crypto.SHA256, s256[:]}, {crypto.SHA384, s384[:]}, {crypto.SHA512, s512[:]}} {
		ok := false
		switch pub := k.Public.(type) {
		case *rsa.PublicKey:
			ok = rsa.VerifyPKCS1v15(pub, c.h, c.d, sig) == nil
		case *ecdsa.PublicKey:
			ok = ecdsa.VerifyASN1(pub, c.d, sig)
		}
		if ok {
			return fmt.Sprintf("Valid: signed with %s (%s)", k.Label, c.h), nil
		}
	}
	return "", fmt.Errorf("NOT valid: this signature was not made with %s for this file", k.Label)
}
