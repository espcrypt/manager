// Package certs makes and checks X.509 certificates for keys kept on an
// espvault: certificate requests (CSR), self-signed certificates, a CA on
// the board that signs requests and other keys, and chain checks. The
// private key always signs on the board, through a crypto.Signer.
package certs

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // the Subject Key Identifier is a SHA-1 by RFC 5280, not a security hash
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/mail"
	"strings"
	"time"
)

// Request says what goes in a certificate or certificate request.
type Request struct {
	CommonName   string `json:"commonName"`
	Organization string `json:"organization"`
	Unit         string `json:"unit"`
	Country      string `json:"country"`
	Province     string `json:"province"`
	Locality     string `json:"locality"`
	// DNS, IPs and Emails: separated by commas, spaces or new lines.
	DNS    string `json:"dns"`
	IPs    string `json:"ips"`
	Emails string `json:"emails"`
	// Days the certificate is valid (1 to 36500).
	Days int `json:"days"`
	// CA: the certificate may sign other certificates.
	CA bool `json:"ca"`
	// Usage: "server", "client", "code", "email" or "" (server and client).
	Usage string `json:"usage"`
}

func split(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
}

func (r Request) subject() (pkix.Name, error) {
	n := pkix.Name{CommonName: strings.TrimSpace(r.CommonName)}
	add := func(v string) []string {
		if v = strings.TrimSpace(v); v != "" {
			return []string{v}
		}
		return nil
	}
	n.Organization, n.OrganizationalUnit = add(r.Organization), add(r.Unit)
	n.Province, n.Locality = add(r.Province), add(r.Locality)
	if c := strings.ToUpper(strings.TrimSpace(r.Country)); c != "" {
		if len(c) != 2 {
			return n, errors.New("the country is a two-letter code, like NL")
		}
		n.Country = []string{c}
	}
	if n.CommonName == "" {
		return n, errors.New("fill in a name (common name), like example.com or your own name")
	}
	return n, nil
}

func (r Request) names() (dns []string, ips []net.IP, emails []string, err error) {
	for _, d := range split(r.DNS) {
		dns = append(dns, strings.ToLower(d))
	}
	for _, s := range split(r.IPs) {
		ip := net.ParseIP(s)
		if ip == nil {
			return nil, nil, nil, fmt.Errorf("%q is not an IP address", s)
		}
		ips = append(ips, ip)
	}
	for _, e := range split(r.Emails) {
		if _, perr := mail.ParseAddress(e); perr != nil {
			return nil, nil, nil, fmt.Errorf("%q is not an email address", e)
		}
		emails = append(emails, e)
	}
	return dns, ips, emails, nil
}

// SigAlg picks the signature algorithm for a key: SHA-256 with RSA and
// P-256, SHA-384 with P-384, Ed25519 as is.
func SigAlg(pub crypto.PublicKey) x509.SignatureAlgorithm {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return x509.SHA256WithRSA
	case *ecdsa.PublicKey:
		if k.Curve.Params().BitSize > 256 {
			return x509.ECDSAWithSHA384
		}
		return x509.ECDSAWithSHA256
	case ed25519.PublicKey:
		return x509.PureEd25519
	}
	return x509.UnknownSignatureAlgorithm
}

func keyID(pub crypto.PublicKey) []byte {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil
	}
	// RFC 5280 4.2.1.2 method 1 is over the subjectPublicKey bits; over the
	// whole SPKI is just as unique and what many tools do.
	sum := sha1.Sum(der) //nolint:gosec
	return sum[:]
}

func serial() (*big.Int, error) {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	return n.Add(n, big.NewInt(1)), nil
}

func (r Request) template(pub crypto.PublicKey, subject pkix.Name, now time.Time) (*x509.Certificate, error) {
	days := r.Days
	if days == 0 {
		days = 365
	}
	if days < 1 || days > 36500 {
		return nil, errors.New("a certificate is valid for 1 to 36500 days")
	}
	dns, ips, emails, err := r.names()
	if err != nil {
		return nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               subject,
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(0, 0, days),
		DNSNames:              dns,
		IPAddresses:           ips,
		EmailAddresses:        emails,
		SubjectKeyId:          keyID(pub),
		BasicConstraintsValid: true,
	}
	_, isRSA := pub.(*rsa.PublicKey)
	t.KeyUsage = x509.KeyUsageDigitalSignature
	if isRSA {
		t.KeyUsage |= x509.KeyUsageKeyEncipherment
	}
	if r.CA {
		t.IsCA = true
		t.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature
		return t, nil
	}
	switch r.Usage {
	case "server":
		t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	case "client":
		t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	case "code":
		t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}
	case "email":
		t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection}
		t.KeyUsage |= x509.KeyUsageContentCommitment
	default:
		t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}
	return t, nil
}

// CSR makes a certificate request signed by the key (DER).
func CSR(signer crypto.Signer, r Request) ([]byte, error) {
	subject, err := r.subject()
	if err != nil {
		return nil, err
	}
	dns, ips, emails, err := r.names()
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: subject, DNSNames: dns, IPAddresses: ips, EmailAddresses: emails,
		SignatureAlgorithm: SigAlg(signer.Public()),
	}, signer)
	if err != nil {
		return nil, err
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || csr.CheckSignature() != nil {
		return nil, errors.New("the certificate request did not come out right")
	}
	return der, nil
}

// SelfSigned makes a certificate for the key, signed by itself (DER).
func SelfSigned(signer crypto.Signer, r Request) ([]byte, error) {
	subject, err := r.subject()
	if err != nil {
		return nil, err
	}
	t, err := r.template(signer.Public(), subject, time.Now())
	if err != nil {
		return nil, err
	}
	t.SignatureAlgorithm = SigAlg(signer.Public())
	der, err := x509.CreateCertificate(rand.Reader, t, t, signer.Public(), signer)
	if err != nil {
		return nil, err
	}
	c, err := x509.ParseCertificate(der)
	if err != nil || c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) != nil {
		return nil, errors.New("the certificate did not come out right")
	}
	return der, nil
}

func checkCA(ca *x509.Certificate, caSigner crypto.Signer) error {
	if ca == nil {
		return errors.New("the CA key has no certificate yet; make a CA certificate for it first")
	}
	if !ca.IsCA || (ca.KeyUsage != 0 && ca.KeyUsage&x509.KeyUsageCertSign == 0) {
		return errors.New("the certificate of this key is not a CA certificate")
	}
	if !samePublic(ca.PublicKey, caSigner.Public()) {
		return errors.New("the CA certificate belongs to another key")
	}
	if time.Now().After(ca.NotAfter) {
		return errors.New("the CA certificate has expired")
	}
	return nil
}

func issue(ca *x509.Certificate, caSigner crypto.Signer, t *x509.Certificate, pub crypto.PublicKey) ([]byte, error) {
	if t.NotAfter.After(ca.NotAfter) {
		t.NotAfter = ca.NotAfter
	}
	t.AuthorityKeyId = ca.SubjectKeyId
	t.SignatureAlgorithm = SigAlg(caSigner.Public())
	der, err := x509.CreateCertificate(rand.Reader, t, ca, pub, caSigner)
	if err != nil {
		return nil, err
	}
	c, err := x509.ParseCertificate(der)
	if err != nil || c.CheckSignatureFrom(ca) != nil {
		return nil, errors.New("the certificate did not come out right")
	}
	return der, nil
}

// Issue makes a certificate for public key pub, signed by a CA key (DER).
func Issue(ca *x509.Certificate, caSigner crypto.Signer, pub crypto.PublicKey, r Request) ([]byte, error) {
	if err := checkCA(ca, caSigner); err != nil {
		return nil, err
	}
	subject, err := r.subject()
	if err != nil {
		return nil, err
	}
	t, err := r.template(pub, subject, time.Now())
	if err != nil {
		return nil, err
	}
	return issue(ca, caSigner, t, pub)
}

// SignCSR makes a certificate from a certificate request (PEM or DER),
// signed by a CA key. The request's name and addresses are used; r gives
// the days, CA and usage. It returns the certificate (DER) and the request.
func SignCSR(ca *x509.Certificate, caSigner crypto.Signer, data []byte, r Request) ([]byte, *x509.CertificateRequest, error) {
	if err := checkCA(ca, caSigner); err != nil {
		return nil, nil, err
	}
	der := data
	if block, _ := pem.Decode(data); block != nil {
		if !strings.Contains(block.Type, "CERTIFICATE REQUEST") {
			return nil, nil, errors.New("this file holds no certificate request (CSR)")
		}
		der = block.Bytes
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, nil, fmt.Errorf("not a certificate request: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, nil, errors.New("the request's own signature is wrong; it was changed or damaged")
	}
	if csr.Subject.CommonName == "" && len(csr.DNSNames) == 0 && len(csr.EmailAddresses) == 0 && len(csr.IPAddresses) == 0 {
		return nil, nil, errors.New("the request names nobody")
	}
	t, err := r.template(csr.PublicKey, csr.Subject, time.Now())
	if err != nil {
		return nil, nil, err
	}
	t.DNSNames, t.IPAddresses, t.EmailAddresses, t.URIs = csr.DNSNames, csr.IPAddresses, csr.EmailAddresses, csr.URIs
	t.SubjectKeyId = keyID(csr.PublicKey)
	out, err := issue(ca, caSigner, t, csr.PublicKey)
	return out, csr, err
}

func samePublic(a, b crypto.PublicKey) bool {
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(b)
}

// ParseAll reads every certificate in PEM text or one DER certificate.
func ParseAll(data []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	if bytes.Contains(data, []byte("-----BEGIN")) {
		rest := data
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" && block.Type != "TRUSTED CERTIFICATE" {
				continue
			}
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("a certificate in the file cannot be read: %w", err)
			}
			out = append(out, c)
		}
	} else if c, err := x509.ParseCertificate(bytes.TrimSpace(data)); err == nil {
		out = append(out, c)
	} else if cs, err := x509.ParseCertificates(data); err == nil {
		out = cs
	}
	if len(out) == 0 {
		return nil, errors.New("no certificate found; use a .crt, .cer or .pem file")
	}
	return out, nil
}

// FindFor returns the certificate in certs that holds public key pub.
func FindFor(certs []*x509.Certificate, pub crypto.PublicKey) *x509.Certificate {
	for _, c := range certs {
		if samePublic(c.PublicKey, pub) {
			return c
		}
	}
	return nil
}

// PEM is a certificate (or request, with typ) as PEM text.
func PEM(typ string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}))
}

// View is a certificate as the app shows it.
type View struct {
	CommonName  string   `json:"commonName"`
	Subject     string   `json:"subject"`
	Issuer      string   `json:"issuer"`
	Serial      string   `json:"serial"`
	NotBefore   string   `json:"notBefore"`
	NotAfter    string   `json:"notAfter"`
	DaysLeft    int      `json:"daysLeft"`
	Expired     bool     `json:"expired"`
	SelfSigned  bool     `json:"selfSigned"`
	IsCA        bool     `json:"isCA"`
	Names       []string `json:"names"`
	Usage       []string `json:"usage"`
	SigAlg      string   `json:"sigAlg"`
	Fingerprint string   `json:"fingerprint"`
	PEM         string   `json:"pem"`
}

var usageNames = map[x509.ExtKeyUsage]string{
	x509.ExtKeyUsageServerAuth:      "TLS server",
	x509.ExtKeyUsageClientAuth:      "TLS client",
	x509.ExtKeyUsageCodeSigning:     "code signing",
	x509.ExtKeyUsageEmailProtection: "email (S/MIME)",
	x509.ExtKeyUsageTimeStamping:    "time stamping",
	x509.ExtKeyUsageAny:             "any",
}

// ViewOf describes a certificate; nil gives nil.
func ViewOf(c *x509.Certificate) *View {
	if c == nil {
		return nil
	}
	sum := sha256.Sum256(c.Raw)
	v := &View{
		CommonName:  c.Subject.CommonName,
		Subject:     c.Subject.String(),
		Issuer:      c.Issuer.String(),
		Serial:      strings.ToUpper(hex.EncodeToString(c.SerialNumber.Bytes())),
		NotBefore:   c.NotBefore.Local().Format("2006-01-02"),
		NotAfter:    c.NotAfter.Local().Format("2006-01-02"),
		DaysLeft:    int(time.Until(c.NotAfter).Hours() / 24),
		Expired:     time.Now().After(c.NotAfter),
		IsCA:        c.IsCA,
		SigAlg:      c.SignatureAlgorithm.String(),
		Fingerprint: strings.ToUpper(hex.EncodeToString(sum[:])),
		PEM:         PEM("CERTIFICATE", c.Raw),
	}
	v.SelfSigned = bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
	v.Names = append(v.Names, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		v.Names = append(v.Names, ip.String())
	}
	v.Names = append(v.Names, c.EmailAddresses...)
	if c.IsCA {
		v.Usage = append(v.Usage, "CA")
	}
	for _, u := range c.ExtKeyUsage {
		if n, ok := usageNames[u]; ok {
			v.Usage = append(v.Usage, n)
		}
	}
	return v
}

// Check is the outcome of a chain check.
type Check struct {
	Valid   bool     `json:"valid"`
	Subject string   `json:"subject"`
	Chain   []string `json:"chain"`
	Problem string   `json:"problem"`
}

// Verify checks a certificate (the first in certs; the rest may be
// intermediates) against the trusted CA certificates in roots. Other CA
// certificates (not self-signed) in pool help build the chain.
func Verify(certs []*x509.Certificate, pool []*x509.Certificate) Check {
	if len(certs) == 0 {
		return Check{Problem: "no certificate"}
	}
	leaf := certs[0]
	res := Check{Subject: leaf.Subject.String()}
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	trusted := 0
	for _, c := range pool {
		if !c.IsCA {
			continue
		}
		if bytes.Equal(c.RawIssuer, c.RawSubject) {
			roots.AddCert(c)
			trusted++
		} else {
			inter.AddCert(c)
		}
	}
	if trusted == 0 {
		res.Problem = "there is no CA certificate (self-signed, CA) on this espvault to check against"
		return res
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		res.Problem = err.Error()
		return res
	}
	res.Valid = true
	for _, c := range chains[0] {
		res.Chain = append(res.Chain, c.Subject.String())
	}
	return res
}
