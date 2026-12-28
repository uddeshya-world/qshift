package cbomin

import (
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
)

// Classify sets QuantumVulnerable, Role and Jose on a.
//
// Rules (the same as qshift's own assets: RSA, ECDSA, ECDH, DH, DSA, EdDSA and
// X25519/X448 are broken by a CRQC; ML-KEM, ML-DSA and SLH-DSA are not):
//
//   - A document-supplied nistQuantumSecurityLevel above 0 means not vulnerable.
//   - An asset is vulnerable only on a positive match: a classical public-key
//     family, a name with one, or an elliptic curve. A hash, a block cipher
//     (AES-128 included, AGENTS.md rule 6) or an unrecognised name is never
//     flagged, whatever its level.
//   - Role comes first from cryptoFunctions, the use the scanner saw: sign or
//     verify is signature; encrypt, decrypt, encapsulate or decapsulate is key
//     exchange (the planner's tier for public-key encryption is the same).
//   - Then from the primitive: kem and key-agree are key exchange, signature is
//     signature, pke is key exchange except for RSA. CBOMkit writes pke for any
//     RSA key it sees built (OID rsaEncryption, cryptoFunctions [keygen]), and
//     that key may sign: PyJWT builds its RS256 keys that way.
//   - With neither, the family decides for the families that have one role
//     (ECDH, DH, X25519 key exchange; ECDSA, DSA, EdDSA signature). RSA with no
//     stated use has no role.
func Classify(a *Asset) {
	a.QuantumVulnerable, a.Role = false, ""
	a.Jose = isJose(*a)
	if a.NISTQuantumSecurityLevel != nil && *a.NISTQuantumSecurityLevel > 0 {
		return
	}
	fam := classicalFamily(*a)
	if fam == "" {
		return
	}
	a.QuantumVulnerable = true
	sig, kex := false, false
	for _, f := range a.CryptoFunctions {
		switch strings.ToLower(f) {
		case "sign", "verify":
			sig = true
		case "encrypt", "decrypt", "encapsulate", "decapsulate":
			kex = true
		}
	}
	switch {
	case sig && !kex:
		a.Role = RoleSignature
	case kex && !sig:
		a.Role = RoleKeyExchange
	case sig && kex:
		// Both uses seen: the role is not one thing.
	case a.Primitive == "kem", a.Primitive == "key-agree", a.Primitive == "pke" && fam != "RSA":
		a.Role = RoleKeyExchange
	case a.Primitive == "signature":
		a.Role = RoleSignature
	case a.Primitive == "pke":
		// RSA key with no stated use: no role.
	default:
		switch fam {
		case "ECDH", "DH", "X25519":
			a.Role = RoleKeyExchange
		case "ECDSA", "DSA", "EDDSA":
			a.Role = RoleSignature
		}
	}
}

// tokens upper-cases s and splits it on anything that is not a letter or digit.
func tokens(s string) []string {
	return strings.FieldsFunc(strings.ToUpper(s), func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
	})
}

var pqMarkers = []string{"MLKEM", "MLDSA", "SLHDSA", "FNDSA", "KYBER", "DILITHIUM", "SPHINCS", "FALCON", "XMSS", "FRODOKEM", "MCELIECE"}

func isPQ(s string) bool {
	for _, t := range tokens(s) {
		switch t {
		case "LMS", "HSS", "BIKE", "HQC":
			return true
		}
	}
	n := strings.Join(tokens(s), "")
	for _, m := range pqMarkers {
		if strings.Contains(n, m) {
			return true
		}
	}
	return false
}

// classicalFamily returns the quantum-vulnerable family of a, or "".
func classicalFamily(a Asset) string {
	if isPQ(a.Family) || isPQ(a.Name) {
		return ""
	}
	for _, s := range []string{a.Family, a.Name} {
		if f := matchFamily(s); f != "" {
			return f
		}
	}
	if a.Curve != "" && (a.Primitive == "signature" || a.Primitive == "key-agree" || a.Primitive == "pke" || a.Primitive == "kem" || a.Primitive == "") {
		// An elliptic-curve parameter only exists for classical EC crypto here:
		// the PQ families were excluded above.
		if a.Primitive == "signature" {
			return "ECDSA"
		}
		return "ECDH"
	}
	return ""
}

// matchFamily maps a family or algorithm name to a canonical classical
// public-key family, or "".
func matchFamily(s string) string {
	for _, t := range tokens(s) {
		switch {
		case t == "ECDSA" || strings.HasSuffix(t, "WITHECDSA"):
			return "ECDSA"
		case t == "ECDH" || t == "ECDHE" || t == "ECIES":
			return "ECDH"
		case t == "DSA" || strings.HasSuffix(t, "WITHDSA"):
			return "DSA"
		case t == "DH" || t == "DHE" || t == "FFDH" || t == "DIFFIE" || t == "ELGAMAL":
			return "DH"
		case t == "ED25519" || t == "ED448" || t == "EDDSA":
			return "EDDSA"
		case t == "X25519" || t == "X448":
			return "X25519"
		case strings.HasPrefix(t, "RSA") || strings.HasSuffix(t, "WITHRSA") || t == "RSASSA" || t == "RSAES":
			return "RSA"
		}
	}
	return ""
}

// isJose reports whether the asset is a JWS algorithm id (RS256, PS384, ES512)
// or its occurrence context names a JWT/JOSE API.
func isJose(a Asset) bool {
	for _, t := range tokens(a.Name) {
		if len(t) == 5 && (strings.HasPrefix(t, "RS") || strings.HasPrefix(t, "PS") || strings.HasPrefix(t, "ES")) {
			switch t[2:] {
			case "256", "384", "512":
				return true
			}
		}
	}
	for _, o := range a.Occurrences {
		c := strings.ToLower(o.Context)
		for _, k := range []string{"jwt", "jose", "jws", "jwk"} {
			if strings.Contains(c, k) {
				return true
			}
		}
	}
	return false
}

// contentRef is a stable identity: random source bom-refs differ per scan.
func contentRef(a Asset) string {
	h := sha256.New()
	for _, s := range []string{a.Name, a.Primitive, a.Family, a.ParameterSet, strconv.Itoa(a.KeySize), a.Curve, a.OID} {
		h.Write([]byte(s))
		h.Write([]byte{0})
	}
	for _, o := range a.Occurrences {
		h.Write([]byte(o.Path + "\x00" + strconv.Itoa(o.Line) + "\x00" + strconv.Itoa(o.Offset) + "\x00"))
	}
	return "crypto/code/sha256:" + hex.EncodeToString(h.Sum(nil))[:32]
}
