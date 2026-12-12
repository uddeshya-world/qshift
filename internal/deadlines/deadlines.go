// Package deadlines holds externally imposed cryptographic cutoff dates.
// Every entry carries its primary source so reports can cite it.
package deadlines

import "time"

// Deadline is a dated, sourced external cutoff.
type Deadline struct {
	ID      string    `json:"id"`
	Title   string    `json:"title"`
	At      time.Time `json:"at"`
	Source  string    `json:"source"`
	Checked string    `json:"sourceChecked"` // date the source was last read (YYYY-MM-DD)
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
