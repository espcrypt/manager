package main

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"espcrypt/internal/espcrypt"
	"espcrypt/internal/gitsign"
	"espcrypt/internal/sshcert"
)

// SSHTypeView is one key type the SSH page offers.
type SSHTypeView struct {
	Alg       string `json:"alg"`
	Bits      int    `json:"bits"`
	Label     string `json:"label"`
	Note      string `json:"note"`
	Hardware  bool   `json:"hardware"`
	Available bool   `json:"available"`
}

// SSHKeyTypes: what NewSSHKey can make on the active board.
func (a *App) SSHKeyTypes() []SSHTypeView {
	all := false
	if entry, err := a.activeVault(); err == nil {
		if st, err := entry.Device.CachedStatus(time.Minute); err == nil {
			all = len(st.SSHKeyTypes) > 0
		}
	}
	notes := map[string]string{
		espcrypt.AlgEd25519: "Modern and short; works with GitHub, GitLab and OpenSSH 6.5+",
		espcrypt.AlgP256:    "Works almost everywhere",
		espcrypt.AlgP384:    "Stronger ECDSA",
		espcrypt.AlgRSA:     "Made and used with the chip's RSA accelerator; for older servers",
	}
	var out []SSHTypeView
	for _, t := range espcrypt.SSHAlgs {
		v := SSHTypeView{Alg: t.Alg, Bits: t.Bits, Label: espcrypt.AlgName(t.Alg, t.Bits), Note: notes[t.Alg], Hardware: t.Alg == espcrypt.AlgRSA}
		v.Available = all || t.Alg == espcrypt.AlgP256
		if t.Alg == espcrypt.AlgRSA && t.Bits == 4096 {
			v.Note = "Takes up to a few minutes to make on the board"
		}
		out = append(out, v)
	}
	return out
}

// NewSSHKey makes an SSH key of any type on the active board.
func (a *App) NewSSHKey(label, alg string, bits int) (SSHKeyView, error) {
	label = strings.TrimSpace(label)
	if label == "" {
		return SSHKeyView{}, errors.New("give the SSH key a name")
	}
	entry, err := a.activeVault()
	if err != nil {
		return SSHKeyView{}, err
	}
	k, err := entry.Device.NewSSHKey(label, alg, bits)
	if err != nil {
		a.logf("error", "SSH key generation failed: %v", err)
		return SSHKeyView{}, rsaError(err)
	}
	a.refreshSSHCache(entry)
	a.logf("info", "%s SSH key %q made on %s", k.Type(), label, entry.Info.Label)
	return sshView(sshKeyOn{entry: entry, key: k}), nil
}

// UseKeyForSSH lets the SSH agent offer a key from Keys & certificates, or
// stops it (the key itself stays).
func (a *App) UseKeyForSSH(id int, on bool) error {
	entry, k, err := a.findRSA(id)
	if err != nil {
		return err
	}
	if on && !k.Private {
		return errors.New("only a key with its private key can sign in")
	}
	if err := entry.Device.SetKeySSH(k, on); err != nil {
		return rsaError(err)
	}
	a.refreshSSHCache(entry)
	if on {
		a.logf("info", "%q is now an SSH key", k.Label)
	} else {
		a.logf("info", "%q is no longer offered for SSH", k.Label)
	}
	return nil
}

// ExportSSHPublicKey saves the authorized_keys line as a .pub file.
func (a *App) ExportSSHPublicKey(deviceID string, id int) (string, error) {
	k, err := a.findSSH(deviceID, id)
	if err != nil {
		return "", err
	}
	v := sshView(k)
	return a.saveFile("Export SSH public key", safeName(k.key.Label)+".pub", []byte(v.Authorized+"\n"))
}

func (a *App) findSSH(deviceID string, id int) (sshKeyOn, error) {
	entry, err := a.sshDevice(deviceID)
	if err != nil {
		return sshKeyOn{}, err
	}
	keys, err := a.deviceSSHKeys(entry)
	if err != nil {
		return sshKeyOn{}, err
	}
	for _, k := range keys {
		if k.ID == id {
			return sshKeyOn{entry: entry, key: k}, nil
		}
	}
	return sshKeyOn{}, errors.New("that SSH key is no longer on the espvault")
}

// ---- SSH certificates: a key on the board as SSH certificate authority ----

type SSHCertRequest = sshcert.Request

type SSHCertView struct {
	Certificate string `json:"certificate"`
	Summary     string `json:"summary"`
	// TrustServer / TrustClient: how servers and computers trust this CA.
	TrustServer string `json:"trustServer"`
	TrustClient string `json:"trustClient"`
}

// SignSSHCertificate makes an OpenSSH certificate for req.PublicKey, signed
// with SSH key id on the board as certificate authority.
func (a *App) SignSSHCertificate(deviceID string, id int, req SSHCertRequest) (SSHCertView, error) {
	ca, err := a.findSSH(deviceID, id)
	if err != nil {
		return SSHCertView{}, err
	}
	cert, line, err := sshcert.Sign(ca.entry.Device.Signer(ca.key), req)
	if err != nil {
		return SSHCertView{}, err
	}
	caLine := sshView(ca).Authorized
	kind := "user"
	if req.Host {
		kind = "host"
	}
	v := SSHCertView{
		Certificate: line,
		Summary: fmt.Sprintf("%s certificate for %s, valid until %s, signed by %q", kind, strings.Join(cert.ValidPrincipals, ", "),
			time.Unix(int64(cert.ValidBefore), 0).Format("2006-01-02"), ca.key.Label),
	}
	if req.Host {
		v.TrustServer = "In the server's /etc/ssh/sshd_config:\nHostCertificate /etc/ssh/ssh_host_" + certKeyName(cert.Key) + "_key-cert.pub"
		v.TrustClient = "In ~/.ssh/known_hosts on every computer:\n@cert-authority *.example.com " + caLine
	} else {
		v.TrustServer = "On the server, save the CA key as /etc/ssh/espvault_ca.pub:\n" + caLine + "\nand add to /etc/ssh/sshd_config:\nTrustedUserCAKeys /etc/ssh/espvault_ca.pub"
		v.TrustClient = "Save the certificate next to the key as <key>-cert.pub; ssh sends it along by itself."
	}
	a.logf("info", "SSH %s certificate signed with %q for %s", kind, ca.key.Label, strings.Join(cert.ValidPrincipals, ", "))
	return v, nil
}

func certKeyName(k ssh.PublicKey) string {
	switch k.Type() {
	case ssh.KeyAlgoED25519:
		return "ed25519"
	case ssh.KeyAlgoRSA:
		return "rsa"
	}
	return "ecdsa"
}

// SaveSSHCertificate saves a certificate line (from SignSSHCertificate).
func (a *App) SaveSSHCertificate(text string) (string, error) {
	text = strings.TrimSpace(text)
	if !strings.Contains(text, "-cert-v01@openssh.com ") {
		return "", errors.New("not an SSH certificate")
	}
	return a.saveFile("Save SSH certificate", "id-cert.pub", []byte(text+"\n"))
}

// ---- Git commit signing with an SSH key on the board ----

type GitSigningView = gitsign.Status

func (a *App) GitSigningStatus() GitSigningView { return gitsign.GetStatus() }

// SetupGitSigning makes Git sign commits and tags with SSH key id (through
// the app's SSH agent) and trust it in an allowed-signers file.
func (a *App) SetupGitSigning(deviceID string, id int, email string) error {
	k, err := a.findSSH(deviceID, id)
	if err != nil {
		return err
	}
	if err := gitsign.Setup(sshView(k).Authorized, email); err != nil {
		return err
	}
	a.logf("info", "Git now signs commits with SSH key %q (%s)", k.key.Label, strings.TrimSpace(email))
	return nil
}

func (a *App) StopGitSigning() error {
	if err := gitsign.Stop(); err != nil {
		return err
	}
	a.logf("info", "Git no longer signs commits")
	return nil
}

func (a *App) SetAgentEnvironment() error {
	if err := gitsign.SetAgentEnvironment(); err != nil {
		return err
	}
	a.logf("info", "SSH_AUTH_SOCK set to the espcrypt agent (new programs see it)")
	return nil
}
