package probe

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/uddeshya-world/qshift/internal/deadlines"
)

// CertInfo is the public, non-secret description of one certificate.
type CertInfo struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	KeyAlgorithm       string    `json:"keyAlgorithm"`
	SignatureAlgorithm string    `json:"signatureAlgorithm"`
	IsCA               bool      `json:"isCA"`
	NotBefore          time.Time `json:"notBefore"`
	NotAfter           time.Time `json:"notAfter"`
	SHA256             string    `json:"sha256"`
	SerialNumber       string    `json:"serialNumber"`
	PublicKeySHA256    string    `json:"publicKeySha256"` // SHA-256 of SubjectPublicKeyInfo
	KeyBits            int       `json:"keyBits"`
	QuantumVulnerable  bool      `json:"quantumVulnerable"`
	// DNSNames are the DNS subject alternative names, lower-cased and sorted.
	DNSNames []string `json:"dnsNames,omitempty"`
}

// Mar2027Status is the verdict for the Chrome P-256 CA distrust check.
type Mar2027Status string

const (
	// StatusPass: no trusted path to the root contains a P-256 CA key.
	StatusPass Mar2027Status = "PASS"
	// StatusWarn: a P-256 CA is involved but the current leaf expires before the
	// deadline, or an alternative clean path exists.
	StatusWarn Mar2027Status = "WARN"
	// StatusFail: every trusted path contains a P-256 CA key and the current
	// leaf is still valid on the deadline, so Chrome will reject it.
	StatusFail Mar2027Status = "FAIL"
	// StatusUnknown: the chain did not verify against the trust store used.
	StatusUnknown Mar2027Status = "UNKNOWN"
)

// Mar2027 holds the Chrome P-256 CA distrust verdict for one endpoint.
type Mar2027 struct {
	Status       Mar2027Status `json:"status"`
	Deadline     time.Time     `json:"deadline"`
	LeafNotAfter time.Time     `json:"leafNotAfter"`
	LeafOutlives bool          `json:"leafValidOnDeadline"`
	// LeafKeyP256 is informational: Chrome's rule does not cover leaf keys.
	LeafKeyP256 bool `json:"leafKeyP256"`
	// RootP256 is set when a verified path ends at a P-256 root: Windows
	// removes trust in those roots earlier (deadlines.WindowsP256RootDistrust).
	RootP256 bool       `json:"rootKeyP256,omitempty"`
	P256CAs  []CertInfo `json:"p256CAs,omitempty"`
	// RenewalCutoff is set when a P-256 CA is on every trusted path: a renewal
	// with the current certificate's lifetime, issued by the same CA on or
	// after this instant, will still be valid on the deadline and fail.
	RenewalCutoff  *time.Time `json:"renewalCutoff,omitempty"`
	Recommendation string     `json:"recommendation,omitempty"`
	Reasons        []string   `json:"reasons"`
	DaysToDeadline int        `json:"daysToDeadline"`
	// ChromeTermLimit is set when a trusted path ends at a Chrome Root Store
	// anchor with an SCT-date term limit.
	ChromeTermLimit *TermLimit `json:"chromeTermLimit,omitempty"`
}

// TermLimit records a Chrome Root Store anchor constraint and how the leaf
// relates to it.
type TermLimit struct {
	Anchor string `json:"anchor"`
	// SCTNotAfter: Chrome trusts the anchor only for certificates whose
	// earliest SCT is at or before this instant.
	SCTNotAfter time.Time `json:"sctNotAfter"`
	EarliestSCT time.Time `json:"earliestSct"`
	// SCTSource is embedded-sct, tls-sct or notBefore (no SCT found).
	SCTSource string `json:"sctSource"`
	// DistrustedNow: every trusted path is cut by a term limit, so current
	// Chrome already rejects this certificate.
	DistrustedNow bool `json:"distrustedNow"`
}

// ReplacementAdvice is what Chrome asked CAs to move to.
const ReplacementAdvice = "reissue from a CA chain whose root and intermediates use ECDSA P-384 or RSA-3072+ keys (leaf key may stay P-256)"

// DescribeCert builds the public, non-secret CertInfo for c.
func DescribeCert(c *x509.Certificate) CertInfo {
	sum := sha256.Sum256(c.Raw)
	spki := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	alg, vuln := keyAlgorithm(c)
	return CertInfo{
		SerialNumber:       c.SerialNumber.Text(16),
		PublicKeySHA256:    hex.EncodeToString(spki[:]),
		KeyBits:            keyBits(c),
		Subject:            name(c.Subject.CommonName, c.Subject.String()),
		Issuer:             name(c.Issuer.CommonName, c.Issuer.String()),
		KeyAlgorithm:       alg,
		SignatureAlgorithm: c.SignatureAlgorithm.String(),
		IsCA:               c.IsCA,
		NotBefore:          c.NotBefore.UTC(),
		NotAfter:           c.NotAfter.UTC(),
		SHA256:             hex.EncodeToString(sum[:]),
		QuantumVulnerable:  vuln,
		DNSNames:           dnsNames(c),
	}
}

func dnsNames(c *x509.Certificate) []string {
	var out []string
	seen := map[string]bool{}
	for _, n := range c.DNSNames {
		n = strings.ToLower(n)
		if n != "" && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

func name(cn, full string) string {
	if cn != "" {
		return cn
	}
	return full
}

// KeyDesc is the non-secret description of a public key.
type KeyDesc struct {
	Algorithm  string // "RSA-2048", "ECDSA-P256", "Ed25519", "X25519"
	Bits       int
	Curve      string // ECDSA curve in NIST form ("P-256"); empty otherwise
	Vulnerable bool   // broken by a cryptographically relevant quantum computer (Shor)
}

// DescribeKey describes a parsed public key; ok is false for key types qshift
// does not classify.
func DescribeKey(pub any) (d KeyDesc, ok bool) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return KeyDesc{Algorithm: fmt.Sprintf("RSA-%d", k.N.BitLen()), Bits: k.N.BitLen(), Vulnerable: true}, true
	case *ecdsa.PublicKey:
		return KeyDesc{Algorithm: "ECDSA-" + curveName(k.Curve), Bits: k.Curve.Params().BitSize, Curve: k.Curve.Params().Name, Vulnerable: true}, true
	case ed25519.PublicKey:
		return KeyDesc{Algorithm: "Ed25519", Bits: 256, Vulnerable: true}, true
	case *ecdh.PublicKey:
		if k.Curve() == ecdh.X25519() {
			return KeyDesc{Algorithm: "X25519", Bits: 256, Vulnerable: true}, true
		}
	}
	return KeyDesc{}, false
}

// keyAlgorithm names the certificate's public key and reports whether it is
// broken by a cryptographically relevant quantum computer (Shor).
func keyAlgorithm(c *x509.Certificate) (string, bool) {
	if d, ok := DescribeKey(c.PublicKey); ok {
		return d.Algorithm, d.Vulnerable
	}
	return "UNKNOWN(" + c.PublicKeyAlgorithm.String() + ")", false
}

func keyBits(c *x509.Certificate) int {
	d, _ := DescribeKey(c.PublicKey)
	return d.Bits
}

func curveName(c elliptic.Curve) string {
	if c == nil || c.Params() == nil {
		return "unknown"
	}
	return strings.ReplaceAll(c.Params().Name, "-", "")
}

// IsP256CA reports whether c is a CA certificate with an ECDSA P-256 key, the
// case Chrome and Edge distrust from deadlines.ChromeP256CADistrust.
func IsP256CA(c *x509.Certificate) bool { return c.IsCA && isP256(c) }

func isP256(c *x509.Certificate) bool {
	k, ok := c.PublicKey.(*ecdsa.PublicKey)
	return ok && k.Curve == elliptic.P256()
}

// pathHasP256CA reports whether any CA certificate (index >= 1) in the path
// uses a P-256 key.
func pathHasP256CA(path []*x509.Certificate) bool {
	for _, c := range path[min(1, len(path)):] {
		if isP256(c) {
			return true
		}
	}
	return false
}

// evaluateMar2027 applies the Chrome Root Program rule: a chain is rejected if
// any CA certificate on the path to a Chrome Root Store root has a P-256 key.
// served is the chain as sent by the server (leaf first); verified holds the
// paths the local verifier built, or nil if verifyErr is set.
func evaluateMar2027(served []*x509.Certificate, verified [][]*x509.Certificate, verifyErr error, deadline, now time.Time) Mar2027 {
	m := Mar2027{Deadline: deadline.UTC(), DaysToDeadline: daysBetween(now, deadline)}
	if len(served) == 0 {
		m.Status = StatusUnknown
		m.Reasons = []string{"server sent no certificates"}
		return m
	}
	leaf := served[0]
	m.LeafNotAfter = leaf.NotAfter.UTC()
	m.LeafOutlives = !leaf.NotAfter.Before(deadline)
	m.LeafKeyP256 = isP256(leaf)

	seen := map[string]bool{}
	collect := func(path []*x509.Certificate) {
		for _, c := range path[min(1, len(path)):] {
			if !isP256(c) {
				continue
			}
			ci := DescribeCert(c)
			if !seen[ci.SHA256] {
				seen[ci.SHA256] = true
				m.P256CAs = append(m.P256CAs, ci)
			}
		}
	}
	collect(served)
	for _, p := range verified {
		collect(p)
	}
	servedP256 := pathHasP256CA(served)

	if verifyErr != nil {
		m.Status = StatusUnknown
		m.Reasons = append(m.Reasons, "chain did not verify against the trust store: "+verifyErr.Error())
		if servedP256 {
			m.Reasons = append(m.Reasons, "served chain contains a P-256 CA key; if it chains to a public root, Chrome will reject it on "+deadline.Format("2006-01-02"))
		}
		return m
	}

	affected := 0
	for _, p := range verified {
		if pathHasP256CA(p) {
			affected++
		}
	}

	switch {
	case affected > 0 && affected == len(verified):
		m.Recommendation = ReplacementAdvice
		lifetime := leaf.NotAfter.Sub(leaf.NotBefore)
		cutoff := deadline.Add(-lifetime).UTC()
		m.RenewalCutoff = &cutoff
		if m.LeafOutlives {
			m.Status = StatusFail
			m.Reasons = append(m.Reasons, fmt.Sprintf(
				"every trusted path contains a P-256 CA key and the current certificate is valid until %s, after the %s cutoff: Chrome will reject this site before the certificate expires",
				day(m.LeafNotAfter), day(deadline)))
		} else {
			m.Status = StatusWarn
			m.Reasons = append(m.Reasons, fmt.Sprintf(
				"every trusted path contains a P-256 CA key; the current certificate expires %s, before the cutoff, so its renewal must not come from the same CA",
				day(m.LeafNotAfter)))
		}
		m.Reasons = append(m.Reasons, fmt.Sprintf(
			"a %d-day renewal issued by this CA on or after %s will still be valid on %s and fail in Chrome",
			int(lifetime.Hours()/24+0.5), day(cutoff), day(deadline)))
	case affected > 0 || servedP256:
		m.Status = StatusWarn
		m.Recommendation = "serve only the chain whose CAs use P-384 or RSA-3072+ keys"
		m.Reasons = append(m.Reasons, "a P-256 CA key appears in the served chain or in some trusted paths, but a clean path also exists; serve the clean chain so Chrome does not depend on alternative path building")
	default:
		m.Status = StatusPass
		m.Reasons = append(m.Reasons, "no CA certificate on any trusted path uses a P-256 key")
	}
	for _, p := range verified {
		if isP256(p[len(p)-1]) {
			m.RootP256 = true
		}
	}
	if m.RootP256 {
		w := deadlines.WindowsP256RootDistrust
		m.Reasons = append(m.Reasons, fmt.Sprintf(
			"the root itself has a P-256 key: Windows removes trust in P-256 roots on %s, earlier than Chrome and Edge, so clients using the Windows trust store fail first",
			w.At.Format("2006-01-02")))
	}
	if m.LeafKeyP256 {
		m.Reasons = append(m.Reasons, "the site certificate's own key is ECDSA P-256; that is not affected, because Chrome's rule covers CA keys only")
	}
	return m
}

func daysBetween(from, to time.Time) int {
	return int(to.Sub(from).Hours() / 24)
}
