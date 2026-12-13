// Package deadlines holds externally imposed cryptographic cutoff dates.
// Every entry carries its primary source so reports can cite it.
package deadlines

import (
	"sort"
	"time"
)

// Deadline is a dated, sourced external cutoff.
type Deadline struct {
	ID      string    `json:"id"`
	Title   string    `json:"title"`
	At      time.Time `json:"at"`
	Source  string    `json:"source"`
	Checked string    `json:"sourceChecked"` // date the source was last read (YYYY-MM-DD)
	// Scope says whom the date binds when it is not everyone (for example
	// US federal systems). Empty means a general or product-wide cutoff.
	Scope string `json:"scope,omitempty"`
}

// ChromeP256CADistrust: Chrome 164+ stops trusting TLS server certificates whose
// chain to a Chrome Root Store root contains any CA certificate (root,
// intermediate or cross-cert) with an ECDSA P-256 key. Subscriber (leaf) keys
// are not affected. Announced by the Chrome Root Program on 2026-12-03.
var ChromeP256CADistrust = Deadline{
	ID:      "CHROME-P256-CA-2027",
	Title:   "Chrome distrusts ECDSA P-256 CA keys",
	At:      time.Date(2027, time.March, 15, 0, 0, 0, 0, time.UTC),
	Source:  "https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o",
	Checked: "2026-12-10",
}

// EdgeP256CADistrust: Microsoft Edge applies the same CA-key rule as Chrome on
// the same date. Announced with the Windows change on 2026-12-04.
var EdgeP256CADistrust = Deadline{
	ID:      "EDGE-P256-CA-2027",
	Title:   "Microsoft Edge distrusts ECDSA P-256 CA keys",
	At:      time.Date(2027, time.March, 15, 0, 0, 0, 0, time.UTC),
	Source:  "https://github.com/TrustedRootProgram/Program-Requirements/blob/main/Announcements.md",
	Checked: "2026-12-11",
}

// WindowsP256RootDistrust: the Microsoft Trusted Root Program removes trust in
// ECDSA P-256 *root* certificates on Windows. As announced (2026-12-04) it
// covers roots only; intermediates and grandfathering are not addressed.
var WindowsP256RootDistrust = Deadline{
	ID:      "WINDOWS-P256-ROOT-2027",
	Title:   "Windows removes trust in ECDSA P-256 root certificates",
	At:      time.Date(2027, time.February, 23, 0, 0, 0, 0, time.UTC),
	Source:  "https://github.com/TrustedRootProgram/Program-Requirements/blob/main/Announcements.md",
	Checked: "2026-12-11",
}

// NIST IR 8547 (final, October 2026), Tables 2 and 4: every quantum-vulnerable
// public-key algorithm in scope (RSA, ECDSA and EdDSA signatures; finite-field
// and elliptic-curve Diffie-Hellman and MQV key establishment) is "Deprecated
// after 2030" and "Disallowed after 2035". The final version dropped the
// 112-bit versus 128-bit security-strength split of the draft: every row reads
// the same. NIST gives calendar years, so the instant is the last day of the
// year.
const (
	nistIR8547Page = "https://csrc.nist.gov/pubs/ir/8547/final"
	nistIR8547PDF  = "https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf"
)

// NISTDeprecate2030: quantum-vulnerable public-key algorithms are deprecated after 2030.
var NISTDeprecate2030 = Deadline{
	ID:      "NIST-IR8547-DEPRECATE-2030",
	Title:   "NIST IR 8547: quantum-vulnerable public-key algorithms deprecated after 2030",
	At:      time.Date(2030, time.December, 31, 0, 0, 0, 0, time.UTC),
	Source:  nistIR8547Page + " (PDF " + nistIR8547PDF + ", Tables 2 and 4)",
	Checked: "2026-12-13",
}

// NISTDisallow2035: the same algorithms are disallowed after 2035.
var NISTDisallow2035 = Deadline{
	ID:      "NIST-IR8547-DISALLOW-2035",
	Title:   "NIST IR 8547: quantum-vulnerable public-key algorithms disallowed after 2035",
	At:      time.Date(2035, time.December, 31, 0, 0, 0, 0, time.UTC),
	Source:  nistIR8547Page + " (PDF " + nistIR8547PDF + ", Tables 2 and 4)",
	Checked: "2026-12-13",
}

// USFederalScope is the Scope of the EO 14412 / OMB M-26-15 deadlines.
const USFederalScope = "US federal (EO 14412 / OMB M-26-15)"

// USEO14412KEX2030: federal high-value assets, high-impact systems and other
// systems prioritized under OMB M-26-15 must adopt post-quantum cryptography
// for key establishment by 2030-12-31 (NIST IR 8547 final, sections 1 and 4).
var USEO14412KEX2030 = Deadline{
	ID:      "US-EO14412-KEX-2030",
	Title:   "US federal systems: post-quantum key establishment by 2030-12-31",
	At:      time.Date(2030, time.December, 31, 0, 0, 0, 0, time.UTC),
	Source:  nistIR8547Page + " (PDF " + nistIR8547PDF + ", sections 1 and 4)",
	Checked: "2026-12-13",
	Scope:   USFederalScope,
}

// USEO14412SIG2031: the same systems, digital signatures by 2031-12-31.
var USEO14412SIG2031 = Deadline{
	ID:      "US-EO14412-SIG-2031",
	Title:   "US federal systems: post-quantum digital signatures by 2031-12-31",
	At:      time.Date(2031, time.December, 31, 0, 0, 0, 0, time.UTC),
	Source:  nistIR8547Page + " (PDF " + nistIR8547PDF + ", sections 1 and 4)",
	Checked: "2026-12-13",
	Scope:   USFederalScope,
}

// USOMBTLS132030: federal agencies must support TLS 1.3 by 2030-01-02 (EO
// 14306 / OMB M-26-15, as stated in NIST IR 8547 final).
var USOMBTLS132030 = Deadline{
	ID:      "US-OMB-TLS13-2030",
	Title:   "US federal agencies: support TLS 1.3 by 2030-01-02",
	At:      time.Date(2030, time.January, 2, 0, 0, 0, 0, time.UTC),
	Source:  nistIR8547Page + " (PDF " + nistIR8547PDF + ")",
	Checked: "2026-12-13",
	Scope:   USFederalScope,
}

// CNSA 2.0 dates are deliberately absent: the NSA PDFs returned HTTP 403 when
// checked on 2026-12-13, so no primary source was read, and AGENTS.md forbids
// shipping a date without one. Add them here once a source has been read.

// All lists every deadline, sorted by ID.
func All() []Deadline {
	all := []Deadline{
		ChromeP256CADistrust, EdgeP256CADistrust, WindowsP256RootDistrust,
		NISTDeprecate2030, NISTDisallow2035, USEO14412KEX2030, USEO14412SIG2031, USOMBTLS132030,
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	return all
}

// ByID returns the deadline with the given ID.
func ByID(id string) (Deadline, bool) {
	for _, d := range All() {
		if d.ID == id {
			return d, true
		}
	}
	return Deadline{}, false
}
