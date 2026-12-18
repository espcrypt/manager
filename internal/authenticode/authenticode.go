// Package authenticode signs Windows programs (PE files: .exe, .dll, .sys,
// .efi, ...) with Authenticode, the signature Windows shows under
// Properties > Digital Signatures and checks in SmartScreen and UAC. The
// private key signs through a crypto.Signer, so it stays on the espvault.
//
// What it makes: the PE image hash (SHA-256, without the checksum, the
// certificate table entry and the certificate table), wrapped in an
// SpcIndirectDataContent, in a PKCS#7 SignedData with the certificate
// chain, optionally with an RFC 3161 timestamp so the signature stays valid
// after the certificate expires. It is appended as a WIN_CERTIFICATE.
package authenticode

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"sort"
	"time"
	"unicode/utf16"
)

// DefaultTimestampURL is a free RFC 3161 timestamp service.
const DefaultTimestampURL = "http://timestamp.digicert.com"

var (
	oidSHA256          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSignedData      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidContentType     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidRSA             = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidECDSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidIndirectData    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 4}
	oidPEImageData     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 15}
	oidOpusInfo        = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 12}
	oidStatementType   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 11}
	oidIndividual      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 1, 21}
	oidRFC3161         = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 3, 3, 1}
)

// --- DER building ---

func tlv(tag byte, parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := []byte{tag}
	switch {
	case n < 0x80:
		out = append(out, byte(n))
	case n < 0x100:
		out = append(out, 0x81, byte(n))
	case n < 0x10000:
		out = append(out, 0x82, byte(n>>8), byte(n))
	default:
		out = append(out, 0x83, byte(n>>16), byte(n>>8), byte(n))
	}
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func seq(parts ...[]byte) []byte { return tlv(0x30, parts...) }

// set is a DER SET OF: its elements sorted by their encoding.
func set(parts ...[]byte) []byte {
	sorted := slices.Clone(parts)
	sort.Slice(sorted, func(i, j int) bool { return bytes.Compare(sorted[i], sorted[j]) < 0 })
	return tlv(0x31, sorted...)
}

func oid(o asn1.ObjectIdentifier) []byte { b, _ := asn1.Marshal(o); return b }
func integer(n *big.Int) []byte          { b, _ := asn1.Marshal(n); return b }
func octets(b []byte) []byte             { return tlv(0x04, b) }

var null = []byte{0x05, 0x00}

func algSHA256() []byte { return seq(oid(oidSHA256), null) }

func attribute(o asn1.ObjectIdentifier, value []byte) []byte { return seq(oid(o), set(value)) }

// --- PE layout ---

type peLayout struct {
	checksum   int // offset of the 4-byte CheckSum
	certDir    int // offset of the 8-byte certificate table entry
	certOffset int // where the certificate table starts (0: none)
	certSize   int
}

func parsePE(b []byte) (peLayout, error) {
	var l peLayout
	if len(b) < 0x40 || b[0] != 'M' || b[1] != 'Z' {
		return l, errors.New("this is not a Windows program (no MZ header)")
	}
	pe := int(binary.LittleEndian.Uint32(b[0x3c:]))
	if pe <= 0 || pe+24 > len(b) || !bytes.Equal(b[pe:pe+4], []byte("PE\x00\x00")) {
		return l, errors.New("this is not a Windows program (no PE header)")
	}
	opt := pe + 24
	optSize := int(binary.LittleEndian.Uint16(b[pe+20:]))
	if opt+optSize > len(b) || optSize < 2 {
		return l, errors.New("the program header is cut short")
	}
	var dirs, count int
	switch binary.LittleEndian.Uint16(b[opt:]) {
	case 0x10b: // PE32
		dirs, count = opt+96, int(binary.LittleEndian.Uint32(b[opt+92:]))
	case 0x20b: // PE32+
		dirs, count = opt+112, int(binary.LittleEndian.Uint32(b[opt+108:]))
	default:
		return l, errors.New("unknown kind of Windows program")
	}
	if count < 5 || dirs+5*8 > opt+optSize {
		return l, errors.New("the program has no room for a signature")
	}
	l.checksum = opt + 64
	l.certDir = dirs + 4*8
	l.certOffset = int(binary.LittleEndian.Uint32(b[l.certDir:]))
	l.certSize = int(binary.LittleEndian.Uint32(b[l.certDir+4:]))
	if l.certSize > 0 && (l.certOffset <= 0 || l.certOffset+l.certSize > len(b)) {
		return l, errors.New("the program's certificate table is damaged")
	}
	return l, nil
}

// imageHash is the Authenticode SHA-256 of a PE file without a signature.
func imageHash(b []byte, l peLayout) []byte {
	h := sha256.New()
	h.Write(b[:l.checksum])
	h.Write(b[l.checksum+4 : l.certDir])
	end := len(b)
	if l.certSize > 0 {
		end = l.certOffset
	}
	h.Write(b[l.certDir+8 : end])
	return h.Sum(nil)
}

// peChecksum is the checksum Windows uses for drivers and system files.
func peChecksum(b []byte, at int) uint32 {
	var sum uint64
	for i := 0; i+1 < len(b); i += 2 {
		if i == at || i == at+2 {
			continue
		}
		sum += uint64(binary.LittleEndian.Uint16(b[i:]))
		sum = (sum & 0xffff) + (sum >> 16)
	}
	if len(b)%2 == 1 {
		sum += uint64(b[len(b)-1])
		sum = (sum & 0xffff) + (sum >> 16)
	}
	sum = (sum & 0xffff) + (sum >> 16)
	return uint32(sum) + uint32(len(b))
}

// --- signing ---

// Options for Sign.
type Options struct {
	// Chain: certificates above the signing certificate (not the root is fine).
	Chain []*x509.Certificate
	// TimestampURL: an RFC 3161 service; "" signs without a timestamp.
	TimestampURL string
	// Description and URL: shown by Windows in the signature details.
	Description string
	URL         string
}

// Result says what was signed.
type Result struct {
	Replaced    bool   `json:"replaced"`
	Timestamped bool   `json:"timestamped"`
	Hash        string `json:"hash"`
}

// CheckCertificate refuses certificates Windows does not take for code.
func CheckCertificate(c *x509.Certificate) error {
	if c == nil {
		return errors.New("the key has no certificate")
	}
	switch c.PublicKey.(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey:
	default:
		return errors.New("Windows takes RSA and ECDSA certificates for code signing, not Ed25519")
	}
	if len(c.ExtKeyUsage) > 0 && !slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) && !slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return errors.New("this certificate is not for code signing (make one with “Used for: Code signing”)")
	}
	if time.Now().After(c.NotAfter) {
		return errors.New("the certificate has expired")
	}
	if time.Now().Before(c.NotBefore) {
		return errors.New("the certificate is not valid yet")
	}
	return nil
}

func bmp(s string) []byte {
	var out []byte
	for _, u := range utf16.Encode([]rune(s)) {
		out = append(out, byte(u>>8), byte(u))
	}
	return out
}

// Sign returns the PE file signed with cert and signer. An existing
// signature is replaced.
func Sign(file []byte, cert *x509.Certificate, signer crypto.Signer, o Options) ([]byte, Result, error) {
	var res Result
	if err := CheckCertificate(cert); err != nil {
		return nil, res, err
	}
	pub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(cert.PublicKey) {
		return nil, res, errors.New("the certificate belongs to another key")
	}
	l, err := parsePE(file)
	if err != nil {
		return nil, res, err
	}
	b := slices.Clone(file)
	if l.certSize > 0 {
		if l.certOffset+l.certSize < len(b)-8 {
			return nil, res, errors.New("the program has data after its signature; it cannot be re-signed safely")
		}
		b = b[:l.certOffset]
		res.Replaced = true
	}
	binary.LittleEndian.PutUint64(b[l.certDir:], 0)
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	l.certOffset, l.certSize = 0, 0
	digest := imageHash(b, l)
	res.Hash = fmt.Sprintf("%X", digest)

	// SpcIndirectDataContent
	peData := seq([]byte{0x03, 0x01, 0x00}, tlv(0xa0, tlv(0xa2, tlv(0x80, bmp("<<<Obsolete>>>")))))
	indirect := seq(seq(oid(oidPEImageData), peData), seq(algSHA256(), octets(digest)))
	// The message digest covers the content octets, not the tag and length.
	inner := indirect[len(indirect)-contentLen(indirect):]
	contentDigest := sha256.Sum256(inner)

	opus := seq()
	if o.Description != "" || o.URL != "" {
		var parts [][]byte
		if o.Description != "" {
			parts = append(parts, tlv(0xa0, tlv(0x80, bmp(o.Description))))
		}
		if o.URL != "" {
			parts = append(parts, tlv(0xa1, tlv(0x80, []byte(o.URL))))
		}
		opus = seq(parts...)
	}
	attrs := [][]byte{
		attribute(oidContentType, oid(oidIndirectData)),
		attribute(oidMessageDigest, octets(contentDigest[:])),
		attribute(oidOpusInfo, opus),
		attribute(oidStatementType, seq(oid(oidIndividual))),
	}
	signedAttrs := set(attrs...)
	attrDigest := sha256.Sum256(signedAttrs)
	sig, err := signer.Sign(rand.Reader, attrDigest[:], crypto.SHA256)
	if err != nil {
		return nil, res, err
	}
	var sigAlg []byte
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if rsa.VerifyPKCS1v15(k, crypto.SHA256, attrDigest[:], sig) != nil {
			return nil, res, errors.New("the board's signature does not verify")
		}
		sigAlg = seq(oid(oidRSA), null)
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(k, attrDigest[:], sig) {
			return nil, res, errors.New("the board's signature does not verify")
		}
		sigAlg = seq(oid(oidECDSAWithSHA256))
	}
	signerInfo := [][]byte{
		integer(big.NewInt(1)),
		seq(cert.RawIssuer, integer(cert.SerialNumber)),
		algSHA256(),
		append([]byte{0xa0}, signedAttrs[1:]...), // [0] IMPLICIT
		sigAlg,
		octets(sig),
	}
	if o.TimestampURL != "" {
		token, err := timestamp(o.TimestampURL, sig)
		if err != nil {
			return nil, res, fmt.Errorf("timestamp: %w (sign without a timestamp, or try again)", err)
		}
		signerInfo = append(signerInfo, tlv(0xa1, attribute(oidRFC3161, token)))
		res.Timestamped = true
	}
	var certs [][]byte
	certs = append(certs, cert.Raw)
	for _, c := range o.Chain {
		certs = append(certs, c.Raw)
	}
	signedData := seq(
		integer(big.NewInt(1)),
		set(algSHA256()),
		seq(oid(oidIndirectData), tlv(0xa0, indirect)),
		tlv(0xa0, certs...),
		set(seq(signerInfo...)),
	)
	pkcs7 := seq(oid(oidSignedData), tlv(0xa0, signedData))

	// WIN_CERTIFICATE, padded to 8 bytes.
	size := 8 + len(pkcs7)
	for size%8 != 0 {
		size++
	}
	win := make([]byte, size)
	binary.LittleEndian.PutUint32(win[0:], uint32(size))
	binary.LittleEndian.PutUint16(win[4:], 0x0200) // WIN_CERT_REVISION_2_0
	binary.LittleEndian.PutUint16(win[6:], 0x0002) // WIN_CERT_TYPE_PKCS_SIGNED_DATA
	copy(win[8:], pkcs7)
	offset := len(b)
	b = append(b, win...)
	binary.LittleEndian.PutUint32(b[l.certDir:], uint32(offset))
	binary.LittleEndian.PutUint32(b[l.certDir+4:], uint32(size))
	binary.LittleEndian.PutUint32(b[l.checksum:], peChecksum(b, l.checksum))

	// Check: the hash of the result is the one that was signed.
	l2, err := parsePE(b)
	if err != nil || !bytes.Equal(imageHash(b, l2), digest) {
		return nil, res, errors.New("the signed program did not come out right")
	}
	return b, res, nil
}

// contentLen: the length of the content octets of a DER element.
func contentLen(der []byte) int {
	if der[1] < 0x80 {
		return int(der[1])
	}
	n := 0
	for _, c := range der[2 : 2+int(der[1]&0x7f)] {
		n = n<<8 | int(c)
	}
	return n
}

// Signed reports whether a PE file already carries a signature, and checks
// that the signature's image hash still matches the file (so the program
// was not changed after signing). It does not check the certificate chain:
// Windows does that.
func Signed(file []byte) (bool, error) {
	l, err := parsePE(file)
	if err != nil {
		return false, err
	}
	if l.certSize == 0 {
		return false, nil
	}
	want := imageHash(file, l)
	if !bytes.Contains(file[l.certOffset:l.certOffset+l.certSize], want) {
		return true, errors.New("the program was changed after it was signed (SHA-256 image hash does not match)")
	}
	return true, nil
}

// --- RFC 3161 timestamp ---

func timestamp(url string, signature []byte) ([]byte, error) {
	imprint := sha256.Sum256(signature)
	nonce, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 63))
	if err != nil {
		return nil, err
	}
	req := seq(integer(big.NewInt(1)), seq(algSHA256(), octets(imprint[:])), integer(nonce), []byte{0x01, 0x01, 0xff})
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Post(url, "application/timestamp-query", bytes.NewReader(req))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the timestamp service answered %s", resp.Status)
	}
	var tsr struct {
		Status struct {
			Status int
			Rest   asn1.RawValue `asn1:"optional"`
		}
		Token asn1.RawValue `asn1:"optional"`
	}
	if _, err := asn1.Unmarshal(body, &tsr); err != nil {
		return nil, errors.New("the timestamp service sent something unreadable")
	}
	if tsr.Status.Status > 1 || len(tsr.Token.FullBytes) == 0 {
		return nil, fmt.Errorf("the timestamp service refused (status %d)", tsr.Status.Status)
	}
	if !bytes.Contains(tsr.Token.FullBytes, imprint[:]) {
		return nil, errors.New("the timestamp is not for this signature")
	}
	return tsr.Token.FullBytes, nil
}
