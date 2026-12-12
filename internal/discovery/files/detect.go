package files

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/uddeshya-world/qshift/internal/deadlines"
	"github.com/uddeshya-world/qshift/internal/discovery/probe"
)

const (
	noteOnDisk   = "private key stored on disk"
	noteKeystore = "keystore contents not inspected: parsing needs a dependency (owner decision)"
	algUnknown   = "unknown"
)

// Inspect classifies the content of one file. path is recorded verbatim.
func Inspect(path string, data []byte) []Finding {
	ext := strings.ToLower(filepath.Ext(path))
	if fs := inspectPEM(path, data); len(fs) > 0 {
		return fs
	}
	if f, ok := inspectKeystore(path, data); ok {
		return []Finding{f}
	}
	derExt := map[string]bool{".der": true, ".cer": true, ".crt": true, ".key": true, ".pub": true}
	if derExt[ext] || (len(data) > 0 && data[0] == 0x30 && len(data) < maxDERSniff) {
		if f, ok := inspectDER(path, data); ok {
			return []Finding{f}
		}
	}
	return nil
}

// inspectPEM finds every PEM block, recording the 1-based line of each BEGIN.
func inspectPEM(path string, data []byte) []Finding {
	var out []Finding
	pos := 0
	for pos < len(data) {
		i := nextBegin(data, pos)
		if i < 0 {
			break
		}
		blk, rest := pem.Decode(data[i:])
		if blk == nil {
			pos = i + len("-----BEGIN ")
			continue
		}
		f := fromPEMBlock(blk)
		f.Path, f.Offset, f.Line = path, i, 1+bytes.Count(data[:i], []byte{'\n'})
		out = append(out, f)
		pos = len(data) - len(rest)
	}
	return out
}

// nextBegin returns the offset of the next line that starts with a PEM BEGIN
// marker, or -1.
func nextBegin(data []byte, from int) int {
	m := []byte("-----BEGIN ")
	for i := from; i < len(data); {
		if bytes.HasPrefix(data[i:], m) {
			return i
		}
		j := bytes.IndexByte(data[i:], '\n')
		if j < 0 {
			return -1
		}
		i += j + 1
	}
	return -1
}

func fromPEMBlock(b *pem.Block) Finding {
	f := Finding{Format: FormatPEM, PEMType: sanitize(b.Type), Algorithm: algUnknown}
	switch b.Type {
	case "CERTIFICATE":
		f.Kind = KindCertificate
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			f.Notes = append(f.Notes, "certificate did not parse: "+err.Error())
			return f
		}
		applyCert(&f, c)
	case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "DSA PRIVATE KEY":
		f.Kind = KindPrivateKey
		f.Notes = append(f.Notes, noteOnDisk)
		legacyEnc := strings.Contains(b.Headers["Proc-Type"], "ENCRYPTED")
		switch {
		case b.Type == "ENCRYPTED PRIVATE KEY" || legacyEnc:
			f.Encrypted = true
			if dek := b.Headers["DEK-Info"]; dek != "" {
				f.Cipher = sanitize(strings.SplitN(dek, ",", 2)[0])
			}
			f.Notes = append(f.Notes, "encrypted: algorithm not visible without the passphrase")
		case b.Type == "DSA PRIVATE KEY":
			f.Algorithm, f.QuantumVulnerable = "DSA", true
		default:
			parsePrivate(&f, b.Type, b.Bytes)
		}
	case "PUBLIC KEY", "RSA PUBLIC KEY":
		f.Kind = KindPublicKey
		var pub any
		var err error
		if b.Type == "RSA PUBLIC KEY" {
			pub, err = x509.ParsePKCS1PublicKey(b.Bytes)
		} else {
			pub, err = x509.ParsePKIXPublicKey(b.Bytes)
		}
		if err != nil {
			f.Notes = append(f.Notes, "public key did not parse: "+err.Error())
			return f
		}
		applyPublic(&f, pub)
	case "OPENSSH PRIVATE KEY":
		f.Kind, f.Format = KindPrivateKey, FormatOpenSSH
		f.Notes = append(f.Notes, noteOnDisk)
		applyOpenSSH(&f, b.Bytes)
	default:
		f.Kind = KindPEMUnknown
	}
	return f
}

func parsePrivate(f *Finding, typ string, der []byte) {
	var key any
	var err error
	switch typ {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(der)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(der)
	default:
		key, err = x509.ParsePKCS8PrivateKey(der)
	}
	if err != nil {
		f.Notes = append(f.Notes, "private key did not parse: "+err.Error())
		return
	}
	switch k := key.(type) {
	case *ecdh.PrivateKey:
		applyPublic(f, k.PublicKey())
	case interface{ Public() crypto.PublicKey }:
		applyPublic(f, k.Public())
	}
}

func applyPublic(f *Finding, pub any) {
	d, ok := probe.DescribeKey(pub)
	if !ok {
		f.Notes = append(f.Notes, "unsupported key type")
		return
	}
	f.Algorithm, f.KeyBits, f.Curve, f.QuantumVulnerable = d.Algorithm, d.Bits, d.Curve, d.Vulnerable
	f.PublicKeySHA256 = spkiHash(pub)
}

func spkiHash(pub any) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func applyCert(f *Finding, c *x509.Certificate) {
	ci := probe.DescribeCert(c)
	f.Cert = &ci
	f.Algorithm, f.KeyBits, f.QuantumVulnerable, f.PublicKeySHA256 = ci.KeyAlgorithm, ci.KeyBits, ci.QuantumVulnerable, ci.PublicKeySHA256
	if d, ok := probe.DescribeKey(c.PublicKey); ok {
		f.Curve = d.Curve
	} else {
		f.Algorithm = algUnknown
	}
	if !probe.IsP256CA(c) {
		return
	}
	f.P256CA = true
	ch, ed := deadlines.ChromeP256CADistrust, deadlines.EdgeP256CADistrust
	f.Notes = append(f.Notes, fmt.Sprintf("CA certificate with an ECDSA P-256 key: Chrome distrusts such CAs in chains to its root store on %s, Edge on %s (%s)",
		ch.At.Format("2006-01-02"), ed.At.Format("2006-01-02"), ch.Source))
	if bytes.Equal(c.RawSubject, c.RawIssuer) {
		f.P256Root = true
		w := deadlines.WindowsP256RootDistrust
		f.Notes = append(f.Notes, fmt.Sprintf("self-signed P-256 root: Windows removes trust in P-256 roots on %s (%s)", w.At.Format("2006-01-02"), w.Source))
	}
}

func inspectDER(path string, data []byte) (Finding, bool) {
	f := Finding{Path: path, Format: FormatDER, Algorithm: algUnknown}
	if c, err := x509.ParseCertificate(data); err == nil {
		f.Kind = KindCertificate
		applyCert(&f, c)
		return f, true
	}
	for _, parse := range []func([]byte) (any, error){
		x509.ParsePKCS8PrivateKey,
		func(b []byte) (any, error) { return x509.ParsePKCS1PrivateKey(b) },
		func(b []byte) (any, error) { return x509.ParseECPrivateKey(b) },
	} {
		if key, err := parse(data); err == nil {
			f.Kind = KindPrivateKey
			f.Notes = append(f.Notes, noteOnDisk)
			switch k := key.(type) {
			case *ecdh.PrivateKey:
				applyPublic(&f, k.PublicKey())
			case interface{ Public() crypto.PublicKey }:
				applyPublic(&f, k.Public())
			}
			return f, true
		}
	}
	for _, parse := range []func([]byte) (any, error){
		x509.ParsePKIXPublicKey,
		func(b []byte) (any, error) { return x509.ParsePKCS1PublicKey(b) },
	} {
		if pub, err := parse(data); err == nil {
			f.Kind = KindPublicKey
			applyPublic(&f, pub)
			return f, true
		}
	}
	return f, false
}

var (
	oidPKCS7Data   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidPKCS7Signed = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
)

func inspectKeystore(path string, data []byte) (Finding, bool) {
	f := Finding{Path: path, Kind: KindKeystore, Algorithm: algUnknown, Notes: []string{noteKeystore}}
	switch {
	case bytes.HasPrefix(data, []byte{0xFE, 0xED, 0xFE, 0xED}):
		f.Format = FormatJKS
	case bytes.HasPrefix(data, []byte{0xCE, 0xCE, 0xCE, 0xCE}):
		f.Format = FormatJCEKS
	case isPKCS12(data):
		f.Format = FormatPKCS12
	default:
		return f, false
	}
	return f, true
}

// isPKCS12 checks the PFX header: SEQUENCE { INTEGER 3, ContentInfo(data|signedData), ... }.
func isPKCS12(data []byte) bool {
	if len(data) == 0 || data[0] != 0x30 {
		return false
	}
	var pfx struct {
		Version  int
		AuthSafe asn1.RawValue
		MacData  asn1.RawValue `asn1:"optional"`
	}
	if _, err := asn1.Unmarshal(data, &pfx); err != nil || pfx.Version != 3 {
		return false
	}
	var ci struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0,optional"`
	}
	if _, err := asn1.Unmarshal(pfx.AuthSafe.FullBytes, &ci); err != nil {
		return false
	}
	return ci.Type.Equal(oidPKCS7Data) || ci.Type.Equal(oidPKCS7Signed)
}

// sanitize keeps short printable ASCII from untrusted file content.
func sanitize(s string) string {
	if len(s) > 64 {
		return algUnknown
	}
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return algUnknown
		}
	}
	return s
}
