package files

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
)

const opensshMagic = "openssh-key-v1\x00"

var errShort = errors.New("truncated")

// sshReader reads SSH wire-format fields with bounds checks.
type sshReader struct{ b []byte }

func (r *sshReader) u32() (uint32, error) {
	if len(r.b) < 4 {
		return 0, errShort
	}
	v := binary.BigEndian.Uint32(r.b)
	r.b = r.b[4:]
	return v, nil
}

func (r *sshReader) str() ([]byte, error) {
	n, err := r.u32()
	if err != nil {
		return nil, err
	}
	if uint64(n) > uint64(len(r.b)) {
		return nil, errShort
	}
	s := r.b[:n]
	r.b = r.b[n:]
	return s, nil
}

// applyOpenSSH reads only the openssh-key-v1 header and the public blob, which
// is stored in the clear even when the private part is encrypted.
func applyOpenSSH(f *Finding, der []byte) {
	if len(der) < len(opensshMagic) || string(der[:len(opensshMagic)]) != opensshMagic {
		f.Notes = append(f.Notes, "not an openssh-key-v1 container")
		return
	}
	r := &sshReader{der[len(opensshMagic):]}
	cipher, err1 := r.str()
	_, err2 := r.str() // kdfname
	_, err3 := r.str() // kdfoptions
	n, err4 := r.u32()
	pub, err5 := r.str()
	if err := errors.Join(err1, err2, err3, err4, err5); err != nil {
		f.Notes = append(f.Notes, "openssh header did not parse: "+err.Error())
		return
	}
	f.Encrypted = string(cipher) != "none"
	if f.Encrypted {
		f.Cipher = sanitize(string(cipher))
	}
	if n != 1 {
		f.Notes = append(f.Notes, fmt.Sprintf("container holds %d keys; first reported", n))
	}
	pr := &sshReader{pub}
	kt, err := pr.str()
	if err != nil {
		f.Notes = append(f.Notes, "openssh public blob did not parse")
		return
	}
	switch t := string(kt); t {
	case "ssh-rsa":
		e, err1 := pr.str()
		nn, err2 := pr.str()
		if err1 != nil || err2 != nil {
			f.Notes = append(f.Notes, "openssh RSA public blob did not parse")
			return
		}
		mod := new(big.Int).SetBytes(nn)
		f.Algorithm, f.KeyBits, f.QuantumVulnerable = fmt.Sprintf("RSA-%d", mod.BitLen()), mod.BitLen(), true
		if ex := new(big.Int).SetBytes(e); ex.IsInt64() && ex.Int64() < 1<<31 && ex.Sign() > 0 && mod.Sign() > 0 {
			f.PublicKeySHA256 = spkiHash(&rsa.PublicKey{N: mod, E: int(ex.Int64())})
		}
	case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
		curves := map[string]struct {
			name string
			c    ecdh.Curve
			bits int
		}{
			"ecdsa-sha2-nistp256": {"P-256", ecdh.P256(), 256},
			"ecdsa-sha2-nistp384": {"P-384", ecdh.P384(), 384},
			"ecdsa-sha2-nistp521": {"P-521", ecdh.P521(), 521},
		}
		c := curves[t]
		f.Algorithm, f.KeyBits, f.Curve, f.QuantumVulnerable = "ECDSA-"+c.name[:1]+c.name[2:], c.bits, c.name, true
		_, _ = pr.str() // curve identifier
		if pt, err := pr.str(); err == nil {
			if k, err := c.c.NewPublicKey(pt); err == nil {
				f.PublicKeySHA256 = spkiHash(k)
			}
		}
	case "ssh-ed25519":
		f.Algorithm, f.KeyBits, f.QuantumVulnerable = "Ed25519", 256, true
		if k, err := pr.str(); err == nil && len(k) == ed25519.PublicKeySize {
			f.PublicKeySHA256 = spkiHash(ed25519.PublicKey(k))
		}
	case "sk-ssh-ed25519@openssh.com":
		f.Algorithm, f.KeyBits, f.QuantumVulnerable = "SK-Ed25519", 256, true
	case "sk-ecdsa-sha2-nistp256@openssh.com":
		f.Algorithm, f.KeyBits, f.Curve, f.QuantumVulnerable = "SK-ECDSA-P256", 256, "P-256", true
	case "ssh-dss":
		f.Algorithm, f.QuantumVulnerable = "DSA", true
	default:
		f.Notes = append(f.Notes, "unrecognised openssh key type "+sanitize(t))
	}
}
