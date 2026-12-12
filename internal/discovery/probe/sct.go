package probe

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"time"
)

// oidSCTList is the X.509 extension carrying embedded SCTs (RFC 6962 3.3).
var oidSCTList = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}

// sctTimestamp reads the timestamp of one serialized SCT (RFC 6962 3.2):
// version(1) | log_id(32) | timestamp(8, ms since epoch) | ...
// Signatures are not verified: the time is used only to evaluate Chrome's
// anchor term limits, and is reported as such.
func sctTimestamp(sct []byte) (time.Time, error) {
	if len(sct) < 1+32+8 || sct[0] != 0 {
		return time.Time{}, errors.New("malformed SCT")
	}
	ms := binary.BigEndian.Uint64(sct[33:41])
	return time.UnixMilli(int64(ms)).UTC(), nil
}

// sctList splits a TLS-encoded SignedCertificateTimestampList.
func sctList(b []byte) ([][]byte, error) {
	if len(b) < 2 {
		return nil, errors.New("short SCT list")
	}
	n := int(binary.BigEndian.Uint16(b))
	b = b[2:]
	if n != len(b) {
		return nil, errors.New("SCT list length mismatch")
	}
	var out [][]byte
	for len(b) > 0 {
		if len(b) < 2 {
			return nil, errors.New("truncated SCT")
		}
		l := int(binary.BigEndian.Uint16(b))
		if len(b) < 2+l {
			return nil, errors.New("truncated SCT")
		}
		out = append(out, b[2:2+l])
		b = b[2+l:]
	}
	return out, nil
}

// earliestSCT returns the earliest SCT time from the leaf's embedded list and
// the SCTs delivered in the TLS handshake, with its source; or the leaf's
// NotBefore when neither is present.
func earliestSCT(leaf *x509.Certificate, tlsSCTs [][]byte) (time.Time, string) {
	var times []time.Time
	for _, e := range leaf.Extensions {
		if !e.Id.Equal(oidSCTList) {
			continue
		}
		var inner []byte
		if _, err := asn1.Unmarshal(e.Value, &inner); err != nil {
			continue
		}
		scts, err := sctList(inner)
		if err != nil {
			continue
		}
		for _, s := range scts {
			if t, err := sctTimestamp(s); err == nil {
				times = append(times, t)
			}
		}
	}
	src := "embedded-sct"
	if len(times) == 0 {
		src = "tls-sct"
	}
	for _, s := range tlsSCTs {
		if t, err := sctTimestamp(s); err == nil {
			times = append(times, t)
		}
	}
	if len(times) == 0 {
		return leaf.NotBefore.UTC(), "notBefore"
	}
	min := times[0]
	for _, t := range times[1:] {
		if t.Before(min) {
			min = t
		}
	}
	return min, src
}
