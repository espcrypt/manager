package main

// Certificates for keys on the board: certificate requests, self-signed and
// CA certificates, a CA on the board that signs requests, import and export
// (PEM, DER, PKCS#12) and chain checks.

import (
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"software.sslmate.com/src/go-pkcs12"

	"espcrypt/internal/certs"
	"espcrypt/internal/espcrypt"
)

// CertView is a certificate as the app shows it.
type CertView = certs.View

func certView(c *x509.Certificate) *CertView { return certs.ViewOf(c) }

var certFilter = runtime.FileFilter{DisplayName: "Certificates (*.crt, *.cer, *.pem, *.der)", Pattern: "*.crt;*.cer;*.pem;*.der;*"}

func (a *App) certDevice(id int) (*vaultDeviceConnection, espcrypt.RSAKey, error) {
	entry, k, err := a.findRSA(id)
	if err != nil {
		return nil, k, err
	}
	if st, ok := entry.Device.LastStatus(time.Minute); ok && st.Version != "" && !st.Certificates {
		return nil, k, fmt.Errorf("firmware %s keeps no certificates yet; update its firmware first", st.Version)
	}
	return entry, k, nil
}

func signingKey(k espcrypt.RSAKey) error {
	if !k.Private {
		return errors.New("only the public part of this key is stored, so it cannot sign")
	}
	return nil
}

// CreateCSR makes a certificate request for a key, signed on the board, and
// saves it as a .csr file to hand to a CA.
func (a *App) CreateCSR(id int, req certs.Request) (string, error) {
	entry, k, err := a.findRSA(id)
	if err != nil {
		return "", err
	}
	if err := signingKey(k); err != nil {
		return "", err
	}
	der, err := certs.CSR(entry.Device.KeySigner(k), req)
	if err != nil {
		return "", rsaError(err)
	}
	p, err := a.saveFile("Save certificate request", safeName(req.CommonName)+".csr", []byte(certs.PEM("CERTIFICATE REQUEST", der)))
	if err == nil {
		a.logf("info", "Certificate request for %q made with key %q", req.CommonName, k.Label)
	}
	return p, err
}

// CreateSelfSigned makes a certificate for a key, signed by itself, and
// attaches it to the key. With req.CA it is a CA that can sign others.
func (a *App) CreateSelfSigned(id int, req certs.Request) (*CertView, error) {
	entry, k, err := a.certDevice(id)
	if err != nil {
		return nil, err
	}
	if err := signingKey(k); err != nil {
		return nil, err
	}
	der, err := certs.SelfSigned(entry.Device.KeySigner(k), req)
	if err != nil {
		return nil, rsaError(err)
	}
	if err := entry.Device.SetCertificate(k, der); err != nil {
		return nil, rsaError(err)
	}
	c, _ := x509.ParseCertificate(der)
	kind := "Self-signed certificate"
	if req.CA {
		kind = "CA certificate"
	}
	a.logf("info", "%s for %q attached to key %q", kind, req.CommonName, k.Label)
	return certView(c), nil
}

// IssueCertificate makes a certificate for key id, signed by the CA key
// caID (both on this board), and attaches it to key id.
func (a *App) IssueCertificate(caID, id int, req certs.Request) (*CertView, error) {
	entry, ca, err := a.certDevice(caID)
	if err != nil {
		return nil, err
	}
	if err := signingKey(ca); err != nil {
		return nil, err
	}
	_, k, err := a.findRSA(id)
	if err != nil {
		return nil, err
	}
	der, err := certs.Issue(ca.Certificate(), entry.Device.KeySigner(ca), k.Public, req)
	if err != nil {
		return nil, rsaError(err)
	}
	if err := entry.Device.SetCertificate(k, der); err != nil {
		return nil, rsaError(err)
	}
	c, _ := x509.ParseCertificate(der)
	a.logf("info", "Certificate for %q signed by CA %q and attached to key %q", req.CommonName, ca.Label, k.Label)
	return certView(c), nil
}

// SignCSRFile lets the user pick a certificate request, signs it with the CA
// key caID and saves the certificate (with the CA certificate after it).
func (a *App) SignCSRFile(caID int, req certs.Request) (string, error) {
	entry, ca, err := a.findRSA(caID)
	if err != nil {
		return "", err
	}
	if err := signingKey(ca); err != nil {
		return "", err
	}
	_, data, err := a.openFile("Choose a certificate request", runtime.FileFilter{DisplayName: "Certificate requests (*.csr, *.pem, *.req)", Pattern: "*.csr;*.pem;*.req;*.der;*"})
	if err != nil {
		return "", err
	}
	caCert := ca.Certificate()
	der, csr, err := certs.SignCSR(caCert, entry.Device.KeySigner(ca), data, req)
	if err != nil {
		return "", rsaError(err)
	}
	name := csr.Subject.CommonName
	if name == "" {
		name = "certificate"
	}
	out := certs.PEM("CERTIFICATE", der) + certs.PEM("CERTIFICATE", caCert.Raw)
	p, err := a.saveFile("Save the signed certificate", safeName(name)+".crt", []byte(out), certFilter)
	if err == nil {
		a.logf("info", "Certificate request of %q signed by CA %q", name, ca.Label)
	}
	return p, err
}

func (a *App) attachCertFrom(id int, data []byte) (*CertView, error) {
	entry, k, err := a.certDevice(id)
	if err != nil {
		return nil, err
	}
	all, err := certs.ParseAll(data)
	if err != nil {
		return nil, err
	}
	c := certs.FindFor(all, k.Public)
	if c == nil {
		return nil, fmt.Errorf("none of the certificates here belongs to key %q", k.Label)
	}
	if err := entry.Device.SetCertificate(k, c.Raw); err != nil {
		return nil, rsaError(err)
	}
	a.logf("info", "Certificate %q attached to key %q", c.Subject.CommonName, k.Label)
	return certView(c), nil
}

// ImportCertificate attaches a certificate file to a key (the one in the
// file that holds this key).
func (a *App) ImportCertificate(id int) (*CertView, error) {
	_, data, err := a.openFile("Choose the certificate", certFilter)
	if err != nil {
		return nil, err
	}
	return a.attachCertFrom(id, data)
}

// ImportCertificateText attaches a pasted certificate (PEM) to a key.
func (a *App) ImportCertificateText(id int, text string) (*CertView, error) {
	return a.attachCertFrom(id, []byte(text))
}

// RemoveCertificate takes the certificate off a key (the key stays).
func (a *App) RemoveCertificate(id int) error {
	entry, k, err := a.certDevice(id)
	if err != nil {
		return err
	}
	if err := entry.Device.SetCertificate(k, nil); err != nil {
		return rsaError(err)
	}
	a.logf("warn", "Certificate removed from key %q", k.Label)
	return nil
}

// chainFor finds the CA certificates on the board above c, nearest first.
func chainFor(c *x509.Certificate, keys []espcrypt.RSAKey) []*x509.Certificate {
	var out []*x509.Certificate
	for range 8 {
		if string(c.RawIssuer) == string(c.RawSubject) {
			return out
		}
		var next *x509.Certificate
		for _, k := range keys {
			if p := k.Certificate(); p != nil && p.IsCA && c.CheckSignatureFrom(p) == nil {
				next = p
				break
			}
		}
		if next == nil {
			return out
		}
		out = append(out, next)
		c = next
	}
	return out
}

// ExportCertificate saves a key's certificate: "pem", "der" or "chain"
// (PEM with the CA certificates on the board above it).
func (a *App) ExportCertificate(id int, format string) (string, error) {
	entry, k, err := a.findRSA(id)
	if err != nil {
		return "", err
	}
	c := k.Certificate()
	if c == nil {
		return "", errors.New("this key has no certificate")
	}
	name := safeName(firstNonEmpty(c.Subject.CommonName, k.Label))
	switch format {
	case "der":
		return a.saveFile("Export certificate", name+".cer", c.Raw, certFilter)
	case "chain":
		keys, err := entry.Device.ListRSAKeys()
		if err != nil {
			return "", err
		}
		out := certs.PEM("CERTIFICATE", c.Raw)
		for _, p := range chainFor(c, keys) {
			out += certs.PEM("CERTIFICATE", p.Raw)
		}
		return a.saveFile("Export certificate chain", name+"-chain.pem", []byte(out), certFilter)
	}
	return a.saveFile("Export certificate", name+".crt", []byte(certs.PEM("CERTIFICATE", c.Raw)), certFilter)
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

// ExportPKCS12 saves the key, its certificate and the CA certificates above
// it as a .p12/.pfx file protected by password (for Windows, macOS, browsers
// and mail programs). The board hands out the private key only after BOOT is
// pressed and then held.
func (a *App) ExportPKCS12(id int, password string) (string, error) {
	entry, k, err := a.findRSA(id)
	if err != nil {
		return "", err
	}
	c := k.Certificate()
	if c == nil {
		return "", errors.New("a .p12 file needs a certificate; make or import one for this key first")
	}
	if !k.Private {
		return "", errors.New("only the public part of this key is stored")
	}
	if len(password) < 8 {
		return "", errors.New("give the .p12 file a password of at least 8 characters")
	}
	p, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{Title: "Export key and certificate (.p12)", DefaultFilename: safeName(k.Label) + ".p12",
		Filters: []runtime.FileFilter{{DisplayName: "PKCS#12 (*.p12, *.pfx)", Pattern: "*.p12;*.pfx"}}})
	if err != nil || p == "" {
		return "", errors.New("cancelled")
	}
	keys, err := entry.Device.ListRSAKeys()
	if err != nil {
		return "", err
	}
	chain := chainFor(c, keys)
	a.logf("info", "Exporting %q as .p12: press BOOT on the board, then hold BOOT for 2 seconds", k.Label)
	der, err := entry.Device.ExportRSAPrivateKey(k)
	if err != nil {
		return "", rsaError(err)
	}
	defer clear(der)
	priv, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return "", err
	}
	out, err := pkcs12.Modern.Encode(priv, c, chain, password)
	if err != nil {
		return "", err
	}
	defer clear(out)
	if err := os.WriteFile(p, out, 0o600); err != nil {
		return "", err
	}
	a.logf("warn", "Key %q with its certificate saved to %s (protected with the password)", k.Label, filepath.Base(p))
	return p, nil
}

// VerifyCertificateFile checks a certificate file against the CA
// certificates on this espvault.
func (a *App) VerifyCertificateFile() (certs.Check, error) {
	entry, err := a.rsaDevice()
	if err != nil {
		return certs.Check{}, err
	}
	_, data, err := a.openFile("Choose a certificate to check", certFilter)
	if err != nil {
		return certs.Check{}, err
	}
	all, err := certs.ParseAll(data)
	if err != nil {
		return certs.Check{}, err
	}
	keys, err := entry.Device.ListRSAKeys()
	if err != nil {
		return certs.Check{}, rsaError(err)
	}
	var pool []*x509.Certificate
	for _, k := range keys {
		if c := k.Certificate(); c != nil {
			pool = append(pool, c)
		}
	}
	return certs.Verify(all, pool), nil
}

// ConfirmOnBoard asks the active espvault for a BOOT press followed by BOOT
// held for 2 seconds, before a dangerous step (delete, overwrite). It
// returns "confirmed", or "unsupported" when there is no board to ask or its
// firmware cannot do it yet (the app then asks on screen).
func (a *App) ConfirmOnBoard() (string, error) {
	entry, err := a.activeVault()
	if err != nil {
		return "unsupported", nil
	}
	st, ok := entry.Device.LastStatus(time.Minute)
	if !ok || !st.DangerConfirm {
		return "unsupported", nil
	}
	if st.SkipConfirm {
		return "confirmed", nil
	}
	a.logf("info", "Waiting for the board: press BOOT, then hold BOOT for 2 seconds")
	if err := entry.Device.DangerConfirm(); err != nil {
		if strings.Contains(err.Error(), "unknown command") {
			return "unsupported", nil
		}
		return "", err
	}
	return "confirmed", nil
}
