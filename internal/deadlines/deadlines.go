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
