// Package sshcert makes OpenSSH certificates signed by a key on the board,
// so the board can be the certificate authority for users and hosts.
package sshcert

import (
	"crypto"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Request is what to certify and for whom.
type Request struct {
	// PublicKey: the key to certify, as an authorized_keys line.
	PublicKey string `json:"publicKey"`
	// Host: a host certificate (principals are host names) instead of a
	// user certificate (principals are user names).
	Host       bool     `json:"host"`
	Principals []string `json:"principals"`
	Days       int      `json:"days"`
	KeyID      string   `json:"keyId"`
}

var principalRe = regexp.MustCompile(`^[A-Za-z0-9._@*-]+$`)

// Sign certifies req.PublicKey with ca (the CA key on the board) and checks
// the result. It returns the certificate and its authorized_keys line.
func Sign(ca crypto.Signer, req Request) (*ssh.Certificate, string, error) {
	pub, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(req.PublicKey)))
	if err != nil {
		return nil, "", errors.New("paste an SSH public key (a line that starts with ssh-ed25519, ecdsa-sha2- or ssh-rsa)")
	}
	if _, isCert := pub.(*ssh.Certificate); isCert {
		return nil, "", errors.New("that is a certificate already; paste the public key itself")
	}
	var principals []string
	for _, p := range req.Principals {
		for _, f := range strings.FieldsFunc(p, func(r rune) bool { return r == ',' || r == ' ' }) {
			if !principalRe.MatchString(f) {
				return nil, "", fmt.Errorf("%q is not a valid name", f)
			}
			principals = append(principals, f)
		}
	}
	if len(principals) == 0 {
		if req.Host {
			return nil, "", errors.New("give the host name(s) the certificate is for")
		}
		return nil, "", errors.New("give the user name(s) the certificate is for")
	}
	if req.Days < 1 || req.Days > 3650 {
		return nil, "", errors.New("a certificate is valid for 1 to 3650 days")
	}
	signer, err := ssh.NewSignerFromSigner(ca)
	if err != nil {
		return nil, "", fmt.Errorf("this key cannot sign SSH certificates: %w", err)
	}
	if signer.PublicKey().Type() == ssh.KeyAlgoRSA {
		as, ok := signer.(ssh.AlgorithmSigner)
		if !ok {
			return nil, "", errors.New("this RSA key cannot sign with SHA-512")
		}
		if signer, err = ssh.NewSignerWithAlgorithms(as, []string{ssh.KeyAlgoRSASHA512}); err != nil {
			return nil, "", err
		}
	}
	var serial [8]byte
	if _, err := rand.Read(serial[:]); err != nil {
		return nil, "", err
	}
	id := strings.TrimSpace(req.KeyID)
	if id == "" {
		id = strings.Join(principals, ",")
		if comment != "" {
			id = comment
		}
	}
	now := time.Now()
	cert := &ssh.Certificate{
		Key:             pub,
		Serial:          binary.BigEndian.Uint64(serial[:]),
		CertType:        ssh.UserCert,
		KeyId:           id,
		ValidPrincipals: principals,
		ValidAfter:      uint64(now.Add(-5 * time.Minute).Unix()),
		ValidBefore:     uint64(now.Add(time.Duration(req.Days) * 24 * time.Hour).Unix()),
	}
	if req.Host {
		cert.CertType = ssh.HostCert
	} else {
		cert.Permissions.Extensions = map[string]string{
			"permit-X11-forwarding": "", "permit-agent-forwarding": "", "permit-port-forwarding": "",
			"permit-pty": "", "permit-user-rc": "",
		}
	}
	if err := cert.SignCert(rand.Reader, signer); err != nil {
		return nil, "", fmt.Errorf("signing failed: %w", err)
	}
	// Check it the way sshd will.
	checker := ssh.CertChecker{}
	if err := checker.CheckCert(principals[0], cert); err != nil {
		return nil, "", fmt.Errorf("the certificate does not check out: %w", err)
	}
	if string(cert.SignatureKey.Marshal()) != string(signer.PublicKey().Marshal()) {
		return nil, "", errors.New("the certificate is not signed by the CA key")
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
	if comment != "" {
		line += " " + comment
	}
	return cert, line, nil
}
