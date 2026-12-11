// Package truststore provides the trust anchors used to verify probed chains.
//
// Chrome verifies with its own Chrome Root Store on every desktop platform, and
// the 2027 P-256 CA distrust applies only to chains ending in that store, so the
// embedded Chrome store is the default. Refresh with `make update-chrome-roots`.
package truststore

import (
	"crypto/x509"
	_ "embed"
	"fmt"
	"regexp"
	"strconv"
)

//go:embed chrome_roots.pem
var chromePEM []byte

// Info describes an embedded store.
type Info struct {
	Version int
	Anchors int
	Fetched string
}

func (i Info) String() string {
	return fmt.Sprintf("Chrome Root Store v%d (%d anchors, fetched %s)", i.Version, i.Anchors, i.Fetched)
}

var header = regexp.MustCompile(`(?m)^# (version_major|anchors|fetched): (\S+)$`)

// Chrome returns the embedded Chrome Root Store and its metadata.
func Chrome() (*x509.CertPool, Info, error) {
	var info Info
	for _, m := range header.FindAllSubmatch(chromePEM, -1) {
		switch string(m[1]) {
		case "version_major":
			info.Version, _ = strconv.Atoi(string(m[2]))
		case "anchors":
			info.Anchors, _ = strconv.Atoi(string(m[2]))
		case "fetched":
			info.Fetched = string(m[2])
		}
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(chromePEM) {
		return nil, info, fmt.Errorf("embedded Chrome Root Store has no certificates")
	}
	return pool, info, nil
}

// ChromePEM returns the raw embedded bundle (for tests and export).
func ChromePEM() []byte { return chromePEM }
