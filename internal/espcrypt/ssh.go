package espcrypt

import (
	"strings"

	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"golang.org/x/crypto/ssh"
	"io"
	"math/big"
	"time"

	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
)

// SSHKey is an SSH key on the board: one of the original ECDSA P-256 SSH
// keys, or (Key set) a key from Keys & certificates marked for SSH, of any
// type (RSA, Ed25519, ECDSA P-256 or P-384).
type SSHKey struct {
	ID     int
	Label  string
	Public crypto.PublicKey
	Usage  Usage
	Key    *RSAKey
}

// Type is the key type for people: "Ed25519", "RSA-4096", "ECDSA P-256".
func (k SSHKey) Type() string {
	if k.Key != nil {
		return k.Key.AlgName()
	}
	return "ECDSA P-256"
}

// SSHAlgs are the types NewSSHKey makes, with the RSA sizes; RSA keys are
// made and used with the board's RSA accelerator.
var SSHAlgs = []struct {
	Alg  string
	Bits int
}{{AlgEd25519, 0}, {AlgP256, 0}, {AlgP384, 0}, {AlgRSA, 2048}, {AlgRSA, 3072}, {AlgRSA, 4096}}

type sshKeyWire struct {
	ID    int    `json:"id"`
	Label string `json:"label"`
	Pub   string `json:"pub"`
	Usage
}

func parsePublic(b64 string) (*ecdsa.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
	if err != nil {
		return nil, fmt.Errorf("invalid public key from device: %w", err)
	}
	return pub, nil
}

func (d *Device) ListSSHKeys() ([]SSHKey, error) {
	var out struct {
		Keys []sshKeyWire `json:"keys"`
	}
	if err := d.call(request{Command: "ssh_list"}, &out); err != nil {
		return nil, err
	}
	keys := make([]SSHKey, 0, len(out.Keys))
	for _, k := range out.Keys {
		pub, err := parsePublic(k.Pub)
		if err != nil {
			return nil, err
		}
		keys = append(keys, SSHKey{ID: k.ID, Label: k.Label, Public: pub, Usage: k.Usage})
	}
	// Keys from Keys & certificates that are marked for SSH (0.1.59+).
	if objects, err := d.ListRSAKeys(); err == nil {
		for _, o := range objects {
			if o.SSH && o.Private {
				o := o
				keys = append(keys, SSHKey{ID: o.ID, Label: o.Label, Public: o.Public, Usage: o.Usage, Key: &o})
			}
		}
	}
	return keys, nil
}

// NewSSHKey makes an SSH key of type alg (AlgEd25519, AlgP256, AlgP384 or
// AlgRSA with bits) on the board. Boards before 0.1.59 make only the
// original ECDSA P-256 SSH keys.
func (d *Device) NewSSHKey(label, alg string, bits int) (SSHKey, error) {
	st, _ := d.CachedStatus(time.Minute)
	if len(st.SSHKeyTypes) == 0 {
		if alg != "" && alg != AlgP256 {
			return SSHKey{}, fmt.Errorf("this board's firmware makes only ECDSA P-256 SSH keys; update it for %s", AlgName(alg, bits))
		}
		return d.GenerateSSHKey(label)
	}
	if alg == "" {
		alg = AlgEd25519
	}
	k, _, err := d.GenerateKey(label, alg, bits)
	if err != nil {
		return SSHKey{}, err
	}
	if err := d.SetKeySSH(k, true); err != nil {
		return SSHKey{}, err
	}
	k.SSH = true
	return SSHKey{ID: k.ID, Label: k.Label, Public: k.Public, Key: &k}, nil
}

func (d *Device) GenerateSSHKey(label string) (SSHKey, error) {
	var out sshKeyWire
	if err := d.call(request{Command: "ssh_generate", Label: label}, &out); err != nil {
		return SSHKey{}, err
	}
	pub, err := parsePublic(out.Pub)
	if err != nil {
		return SSHKey{}, err
	}
	return SSHKey{ID: out.ID, Label: label, Public: pub}, nil
}

func (d *Device) SignSSH(id int, digest []byte) ([]byte, error) {
	if len(digest) != sha256.Size {
		return nil, errors.New("espcrypt SSH keys sign SHA-256 digests only")
	}
	var out struct {
		R string `json:"r"`
		S string `json:"s"`
	}
	if err := d.call(request{Command: "ssh_sign", IDValue: id, Data: base64.StdEncoding.EncodeToString(digest)}, &out); err != nil {
		return nil, err
	}
	r, err1 := base64.StdEncoding.DecodeString(out.R)
	s, err2 := base64.StdEncoding.DecodeString(out.S)
	if err1 != nil || err2 != nil || len(r) != 32 || len(s) != 32 {
		return nil, errors.New("invalid signature from device")
	}
	var b cryptobyte.Builder
	b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1BigInt(new(big.Int).SetBytes(r))
		b.AddASN1BigInt(new(big.Int).SetBytes(s))
	})
	return b.Bytes()
}

func (d *Device) Signer(k SSHKey) crypto.Signer {
	if k.Key != nil {
		return d.KeySigner(*k.Key)
	}
	return &sshSigner{d: d, key: k}
}

type sshSigner struct {
	d   *Device
	key SSHKey
}

func (s *sshSigner) Public() crypto.PublicKey { return s.key.Public }

func (s *sshSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != crypto.SHA256 {
		return nil, fmt.Errorf("unsupported hash %v; espcrypt SSH keys use SHA-256", opts.HashFunc())
	}
	return s.d.SignSSH(s.key.ID, digest)
}

func AuthorizedKey(k SSHKey) (string, error) {
	pub, err := ssh.NewPublicKey(k.Public)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) + " " + k.Label, nil
}

// SSHKeyRecord is an SSH key's public part as the app remembers it, so a
// locked board still offers its keys. Pub is the original P-256 form; SSH
// (the SSH wire form, base64) is used for all types.
type SSHKeyRecord struct {
	ID    int    `json:"id"`
	Label string `json:"label"`
	Pub   string `json:"pub,omitempty"`
	SSH   string `json:"ssh,omitempty"`
	Key   bool   `json:"key,omitempty"`
	Alg   string `json:"alg,omitempty"`
	Bits  int    `json:"bits,omitempty"`
}

func RecordOf(k SSHKey) (SSHKeyRecord, bool) {
	pub, err := ssh.NewPublicKey(k.Public)
	if err != nil {
		return SSHKeyRecord{}, false
	}
	r := SSHKeyRecord{ID: k.ID, Label: k.Label, SSH: base64.StdEncoding.EncodeToString(pub.Marshal())}
	if k.Key != nil {
		r.Key, r.Alg, r.Bits = true, k.Key.Alg, k.Key.Bits
	} else if p, ok := k.Public.(*ecdsa.PublicKey); ok {
		if raw, err := p.Bytes(); err == nil {
			r.Pub = base64.StdEncoding.EncodeToString(raw)
		}
	}
	return r, true
}

func (r SSHKeyRecord) SSHKey() (SSHKey, bool) {
	var public crypto.PublicKey
	if r.SSH != "" {
		raw, err := base64.StdEncoding.DecodeString(r.SSH)
		if err != nil {
			return SSHKey{}, false
		}
		pub, err := ssh.ParsePublicKey(raw)
		if err != nil {
			return SSHKey{}, false
		}
		cp, ok := pub.(ssh.CryptoPublicKey)
		if !ok {
			return SSHKey{}, false
		}
		public = cp.CryptoPublicKey()
	} else {
		raw, err := base64.StdEncoding.DecodeString(r.Pub)
		if err != nil {
			return SSHKey{}, false
		}
		p, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
		if err != nil {
			return SSHKey{}, false
		}
		public = p
	}
	k := SSHKey{ID: r.ID, Label: r.Label, Public: public}
	if r.Key {
		k.Key = &RSAKey{ID: r.ID, Label: r.Label, Alg: r.Alg, Bits: r.Bits, Private: true, SSH: true, Public: public}
	}
	return k, true
}
