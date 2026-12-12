// Package truststore provides the trust anchors used to verify probed chains.
//
// Chrome verifies with its own Chrome Root Store on every desktop platform, and
// the 2027 P-256 CA distrust applies only to chains ending in that store, so the
// embedded Chrome store is the default. Refresh with `make update-chrome-roots`.
package truststore

import (
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"time"
)

//go:embed chrome_roots.pem
var chromePEM []byte

//go:embed chrome_constraints.json
var chromeConstraintsJSON []byte

// Constraint is a Chrome Root Store term limit on one anchor: from Chrome
// MinChromeVersion on, the anchor is trusted only for certificates whose
// earliest SCT is at or before SCTNotAfter.
type Constraint struct {
	SCTNotAfter      time.Time
	MinChromeVersion string
}

// ChromeConstraints returns anchor constraints keyed by the anchor
// certificate's SHA-256 (hex).
func ChromeConstraints() (map[string]Constraint, error) {
	var raw map[string]struct {
		SCTNotAfter      int64  `json:"sctNotAfterUnix"`
		MinChromeVersion string `json:"minChromeVersion"`
	}
	if err := json.Unmarshal(chromeConstraintsJSON, &raw); err != nil {
		return nil, fmt.Errorf("embedded Chrome constraints: %w", err)
	}
	out := make(map[string]Constraint, len(raw))
	for k, v := range raw {
		out[k] = Constraint{SCTNotAfter: time.Unix(v.SCTNotAfter, 0).UTC(), MinChromeVersion: v.MinChromeVersion}
	}
	return out, nil
}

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
