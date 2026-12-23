package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// AddKeyRequest puts a public key on a server. ServerID is a server of
// espcrypt, which signs in with its own key; without it Setup tells where the
// server is and how to sign in this once.
type AddKeyRequest struct {
	Key      string       `json:"key"`
	Name     string       `json:"name"`
	ServerID string       `json:"serverId"`
	Setup    SetupRequest `json:"setup"`
}

// AddedKey: Already when the server knew the key, Works when a sign-in with it
// succeeded. Without its private part on an unlocked espvault that is not
// tried, and neither is it when Note says why.
type AddedKey struct {
	Server  string `json:"server"`
	Already bool   `json:"already"`
	Works   bool   `json:"works"`
	Note    string `json:"note"`
}

func (m *Manager) AddKey(ctx context.Context, q AddKeyRequest) (AddedKey, error) {
	var out AddedKey
	pub, err := parseKey(q.Key)
	if err != nil {
		return out, errors.New("this is not an SSH public key")
	}
	line := keyLine(pub)
	var client *ssh.Client
	var target Target
	if q.ServerID != "" {
		r, conn, err := m.Open(q.ServerID)
		if err != nil {
			return out, err
		}
		if client, err = conn.Client(ctx); err != nil {
			return out, err
		}
		target, out.Server = r.Target(), r.Name
	} else {
		if err := CleanRequest(&q.Setup); err != nil {
			return out, err
		}
		if q.Setup.HostKey == "" {
			return out, errors.New("check the fingerprint of the server first")
		}
		s := &Setup{m: m, req: q.Setup}
		defer s.forgetSecrets()
		auth, err := s.firstAuth()
		if err != nil {
			return out, err
		}
		target = s.target()
		if client, err = dial(ctx, target, auth); err != nil {
			return out, err
		}
		defer client.Close()
		out.Server = q.Setup.User + "@" + q.Setup.Host
	}
	target.dial = m.Dial
	comment := strings.ReplaceAll(strings.TrimSpace(cleanComment(q.Name)), " ", "-") + "@espcrypt"
	said, err := runOn(ctx, client, withArgs(addKeyScript, line, comment), nil)
	if err != nil {
		return out, fmt.Errorf("the key could not be added to ~/.ssh/authorized_keys: %w", err)
	}
	out.Already = strings.TrimSpace(said) == "already"
	m.logf("info", "[Server] The SSH key %q is on %s now", q.Name, out.Server)

	signer := m.signerFor(line)
	if signer == nil {
		return out, nil
	}
	try, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	with, err := dial(try, target, []ssh.AuthMethod{ssh.PublicKeys(signer)})
	switch {
	case err == nil:
		_ = with.Close()
		out.Works = true
	case errors.Is(err, ErrAuth):
		out.Note = "The key is in ~/.ssh/authorized_keys, but the server does not let it in. Its SSH settings (sshd_config) may turn off PubkeyAuthentication or use another AuthorizedKeysFile."
	default:
		out.Note = "The key is on the server, but signing in with it could not be tried: " + err.Error()
	}
	return out, nil
}

// signerFor signs with the SSH key of line, when an unlocked espvault has it.
func (m *Manager) signerFor(line string) ssh.Signer {
	boards, err := m.Records.unlocked()
	if err != nil {
		return nil
	}
	for _, b := range boards {
		if s, err := (Record{Key: line, board: b}).signer(); err == nil {
			return s
		}
	}
	return nil
}
