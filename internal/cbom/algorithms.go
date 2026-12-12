package cbom

import (
	"fmt"
	"strings"
)

// Algorithm is a normalized cryptographic algorithm. Families and curves use
// only values from the CycloneDX 1.7 cryptography-defs enums; when no enum
// value fits (e.g. a bare RSA key), Family is left empty rather than invented.
type Algorithm struct {
	Name            string
	OID             string
	Primitive       string
	Family          string
	ParameterSet    string
	EllipticCurve   string
	Mode            string
	CryptoFunctions []string
	Classical       *int // classical security bits; nil when it depends on another asset
	QSL             int  // NIST quantum security category; 0 = broken by a CRQC
}

func (a Algorithm) Ref() string { return "crypto/algorithm/" + slug(a.Name) }

func bits(n int) *int { return &n }

func slug(s string) string {
	return strings.ToLower(strings.NewReplacer(" ", "-", "/", "-", "_", "-").Replace(s))
}

// Key-exchange groups, keyed by IANA TLS Supported Groups name.
var groups = map[string]Algorithm{
	"X25519MLKEM768":     {Name: "X25519MLKEM768", Primitive: "kem", Family: "ML-KEM", ParameterSet: "768", CryptoFunctions: []string{"encapsulate", "decapsulate"}, Classical: bits(128), QSL: 3},
	"SecP256r1MLKEM768":  {Name: "SecP256r1MLKEM768", Primitive: "kem", Family: "ML-KEM", ParameterSet: "768", CryptoFunctions: []string{"encapsulate", "decapsulate"}, Classical: bits(128), QSL: 3},
	"SecP384r1MLKEM1024": {Name: "SecP384r1MLKEM1024", Primitive: "kem", Family: "ML-KEM", ParameterSet: "1024", CryptoFunctions: []string{"encapsulate", "decapsulate"}, Classical: bits(192), QSL: 5},
	"MLKEM1024":          {Name: "MLKEM1024", OID: "2.16.840.1.101.3.4.4.3", Primitive: "kem", Family: "ML-KEM", ParameterSet: "1024", CryptoFunctions: []string{"encapsulate", "decapsulate"}, QSL: 5},
	"x25519":             {Name: "x25519", OID: "1.3.101.110", Primitive: "key-agree", Family: "ECDH", EllipticCurve: "other/Curve25519", CryptoFunctions: []string{"keygen", "keyderive"}, Classical: bits(128), QSL: 0},
	"secp256r1":          {Name: "secp256r1", OID: "1.2.840.10045.3.1.7", Primitive: "key-agree", Family: "ECDH", EllipticCurve: "nist/P-256", CryptoFunctions: []string{"keygen", "keyderive"}, Classical: bits(128), QSL: 0},
	"secp384r1":          {Name: "secp384r1", OID: "1.3.132.0.34", Primitive: "key-agree", Family: "ECDH", EllipticCurve: "nist/P-384", CryptoFunctions: []string{"keygen", "keyderive"}, Classical: bits(192), QSL: 0},
	"secp521r1":          {Name: "secp521r1", OID: "1.3.132.0.35", Primitive: "key-agree", Family: "ECDH", EllipticCurve: "nist/P-521", CryptoFunctions: []string{"keygen", "keyderive"}, Classical: bits(256), QSL: 0},
}

// goGroupNames maps crypto/tls CurveID.String() to IANA group names.
var goGroupNames = map[string]string{
	"X25519": "x25519", "CurveP256": "secp256r1", "CurveP384": "secp384r1", "CurveP521": "secp521r1",
}

// GroupName returns the IANA name for a Go CurveID name.
func GroupName(goName string) string {
	if n, ok := goGroupNames[goName]; ok {
		return n
	}
	return goName
}

func groupAlgorithm(iana string) Algorithm {
	if a, ok := groups[iana]; ok {
		return a
	}
	return Algorithm{Name: iana, Primitive: "unknown"}
}

// keyAlgorithm maps probe.CertInfo.KeyAlgorithm ("RSA-2048", "ECDSA-P256", ...).
func keyAlgorithm(name string, keyBits int) Algorithm {
	switch {
	case strings.HasPrefix(name, "RSA-"):
		// rsaEncryption keys sign with PKCS#1 v1.5 or PSS: no single family fits.
		return Algorithm{Name: name, OID: "1.2.840.113549.1.1.1", Primitive: "signature", ParameterSet: fmt.Sprint(keyBits),
			CryptoFunctions: []string{"sign", "verify"}, Classical: bits(rsaStrength(keyBits)), QSL: 0}
	case name == "ECDSA-P256":
		return ecdsaKey(name, "nist/P-256", 128)
	case name == "ECDSA-P384":
		return ecdsaKey(name, "nist/P-384", 192)
	case name == "ECDSA-P521":
		return ecdsaKey(name, "nist/P-521", 256)
	case name == "X25519":
		return groups["x25519"]
	case name == "Ed25519":
		return Algorithm{Name: name, OID: "1.3.101.112", Primitive: "signature", Family: "EdDSA", CryptoFunctions: []string{"sign", "verify"}, Classical: bits(128), QSL: 0}
	default:
		return Algorithm{Name: name, Primitive: "unknown"}
	}
}

func ecdsaKey(name, curve string, strength int) Algorithm {
	return Algorithm{Name: name, OID: "1.2.840.10045.2.1", Primitive: "signature", Family: "ECDSA", EllipticCurve: curve,
		CryptoFunctions: []string{"sign", "verify"}, Classical: bits(strength), QSL: 0}
}

// rsaStrength follows NIST SP 800-57 Part 1 Table 2, rounding down.
func rsaStrength(n int) int {
	switch {
	case n >= 15360:
		return 256
	case n >= 7680:
		return 192
	case n >= 3072:
		return 128
	case n >= 2048:
		return 112
	default:
		return 80
	}
}

// signatureAlgorithm maps x509.SignatureAlgorithm.String() values.
var signatureAlgorithms = map[string]Algorithm{
	"SHA1-RSA":      {Name: "SHA1-RSA", OID: "1.2.840.113549.1.1.5", Primitive: "signature", Family: "RSASSA-PKCS1", ParameterSet: "SHA-1"},
	"SHA256-RSA":    {Name: "SHA256-RSA", OID: "1.2.840.113549.1.1.11", Primitive: "signature", Family: "RSASSA-PKCS1", ParameterSet: "SHA-256"},
	"SHA384-RSA":    {Name: "SHA384-RSA", OID: "1.2.840.113549.1.1.12", Primitive: "signature", Family: "RSASSA-PKCS1", ParameterSet: "SHA-384"},
	"SHA512-RSA":    {Name: "SHA512-RSA", OID: "1.2.840.113549.1.1.13", Primitive: "signature", Family: "RSASSA-PKCS1", ParameterSet: "SHA-512"},
	"SHA256-RSAPSS": {Name: "SHA256-RSAPSS", OID: "1.2.840.113549.1.1.10", Primitive: "signature", Family: "RSASSA-PSS", ParameterSet: "SHA-256"},
	"SHA384-RSAPSS": {Name: "SHA384-RSAPSS", OID: "1.2.840.113549.1.1.10", Primitive: "signature", Family: "RSASSA-PSS", ParameterSet: "SHA-384"},
	"SHA512-RSAPSS": {Name: "SHA512-RSAPSS", OID: "1.2.840.113549.1.1.10", Primitive: "signature", Family: "RSASSA-PSS", ParameterSet: "SHA-512"},
	"ECDSA-SHA1":    {Name: "ECDSA-SHA1", OID: "1.2.840.10045.4.1", Primitive: "signature", Family: "ECDSA", ParameterSet: "SHA-1"},
	"ECDSA-SHA256":  {Name: "ECDSA-SHA256", OID: "1.2.840.10045.4.3.2", Primitive: "signature", Family: "ECDSA", ParameterSet: "SHA-256"},
	"ECDSA-SHA384":  {Name: "ECDSA-SHA384", OID: "1.2.840.10045.4.3.3", Primitive: "signature", Family: "ECDSA", ParameterSet: "SHA-384"},
	"ECDSA-SHA512":  {Name: "ECDSA-SHA512", OID: "1.2.840.10045.4.3.4", Primitive: "signature", Family: "ECDSA", ParameterSet: "SHA-512"},
	"Ed25519":       {Name: "Ed25519-signature", OID: "1.3.101.112", Primitive: "signature", Family: "EdDSA"},
	"MD5-RSA":       {Name: "MD5-RSA", OID: "1.2.840.113549.1.1.4", Primitive: "signature", Family: "RSASSA-PKCS1", ParameterSet: "MD5"},
	"DSA-SHA256":    {Name: "DSA-SHA256", OID: "2.16.840.1.101.3.4.3.2", Primitive: "signature", Family: "DSA", ParameterSet: "SHA-256"},
}

func signatureAlgorithm(name string) Algorithm {
	a, ok := signatureAlgorithms[name]
	if !ok {
		return Algorithm{Name: name, Primitive: "signature", QSL: 0}
	}
	a.CryptoFunctions = []string{"sign", "verify"}
	return a // all classical signatures: QSL 0; strength depends on the issuer key
}

// Symmetric pieces of TLS cipher suites.
var bulkCiphers = map[string]Algorithm{
	"AES_128_GCM":       {Name: "AES-128-GCM", OID: "2.16.840.1.101.3.4.1.6", Primitive: "ae", Family: "AES", ParameterSet: "128", Mode: "gcm", Classical: bits(128), QSL: 1},
	"AES_256_GCM":       {Name: "AES-256-GCM", OID: "2.16.840.1.101.3.4.1.46", Primitive: "ae", Family: "AES", ParameterSet: "256", Mode: "gcm", Classical: bits(256), QSL: 5},
	"AES_128_CBC":       {Name: "AES-128-CBC", OID: "2.16.840.1.101.3.4.1.2", Primitive: "block-cipher", Family: "AES", ParameterSet: "128", Mode: "cbc", Classical: bits(128), QSL: 1},
	"AES_256_CBC":       {Name: "AES-256-CBC", OID: "2.16.840.1.101.3.4.1.42", Primitive: "block-cipher", Family: "AES", ParameterSet: "256", Mode: "cbc", Classical: bits(256), QSL: 5},
	"CHACHA20_POLY1305": {Name: "ChaCha20-Poly1305", OID: "1.2.840.113549.1.9.16.3.18", Primitive: "ae", Family: "ChaCha20", ParameterSet: "256", Classical: bits(256), QSL: 5},
	"3DES_EDE_CBC":      {Name: "3DES-EDE-CBC", OID: "1.2.840.113549.3.7", Primitive: "block-cipher", Family: "3DES", ParameterSet: "168", Mode: "cbc", Classical: bits(112), QSL: 0},
	"RC4_128":           {Name: "RC4-128", Primitive: "stream-cipher", Family: "RC4", ParameterSet: "128", Classical: bits(0), QSL: 0},
}

var hashes = map[string]Algorithm{
	"SHA256": {Name: "SHA-256", OID: "2.16.840.1.101.3.4.2.1", Primitive: "hash", Family: "SHA-2", ParameterSet: "256", CryptoFunctions: []string{"digest"}, Classical: bits(128), QSL: 2},
	"SHA384": {Name: "SHA-384", OID: "2.16.840.1.101.3.4.2.2", Primitive: "hash", Family: "SHA-2", ParameterSet: "384", CryptoFunctions: []string{"digest"}, Classical: bits(192), QSL: 4},
	"SHA":    {Name: "SHA-1", OID: "1.3.14.3.2.26", Primitive: "hash", Family: "SHA-1", ParameterSet: "160", CryptoFunctions: []string{"digest"}, Classical: bits(0), QSL: 0},
}

// cipherSuiteAlgorithms splits a Go/IANA cipher suite name such as
// TLS_AES_128_GCM_SHA256 or TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 into its
// bulk cipher and hash. Unknown parts are skipped.
func cipherSuiteAlgorithms(suite string) []Algorithm {
	s := strings.TrimPrefix(suite, "TLS_")
	if i := strings.Index(s, "_WITH_"); i >= 0 {
		s = s[i+len("_WITH_"):]
	}
	i := strings.LastIndex(s, "_")
	if i < 0 {
		return nil
	}
	var out []Algorithm
	for _, a := range []struct {
		m map[string]Algorithm
		k string
	}{{bulkCiphers, s[:i]}, {hashes, s[i+1:]}} {
		if alg, ok := a.m[a.k]; ok {
			if alg.Primitive == "ae" || alg.Primitive == "block-cipher" || alg.Primitive == "stream-cipher" {
				alg.CryptoFunctions = []string{"encrypt", "decrypt"}
			}
			out = append(out, alg)
		}
	}
	return out
}

// tls13SignatureScheme returns the TLS 1.3 signature scheme a server with the
// given leaf key must use. TLS 1.3 binds ECDSA schemes to the curve, so this
// is exact; RSA keys can use several PSS schemes, so none is returned.
func tls13SignatureScheme(keyAlg string) string {
	switch keyAlg {
	case "ECDSA-P256":
		return "ecdsa_secp256r1_sha256"
	case "ECDSA-P384":
		return "ecdsa_secp384r1_sha384"
	case "ECDSA-P521":
		return "ecdsa_secp521r1_sha512"
	case "Ed25519":
		return "ed25519"
	}
	return ""
}
