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
	// Status says how binding the source is: StatusDraft, StatusInForce or
	// StatusGuidance. Empty means the entry predates the field and is a
	// vendor or standards-body cutoff.
	Status string `json:"status,omitempty"`
}

// Status values for Deadline.Status.
const (
	StatusDraft    = "draft"
	StatusInForce  = "in-force"
	StatusGuidance = "guidance"
)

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

// Indian regulators. As of 2026-12-27 no Indian regulator has set a binding
// post-quantum date. The entries below are the dated milestones that two
// official documents *recommend*. Both are Status "guidance": neither is an
// RBI direction or a SEBI/IRDAI/IFSCA circular. Where a source gives only a
// month or a year, the instant is the last day of that period.
const (
	dstRoadmapPDF = "https://www.dst.gov.in/static/uploads/2026/07/dba5f97fa8f4c8db5ef668306548a470.pdf"
	rbiQSAFEPage  = "https://www.rbi.org.in/scripts/PublicationReportDetails.aspx?UrlPage=&ID=1330"

	// IndiaDSTCIIScope and IndiaDSTEnterpriseScope are the Scope values of the
	// DST roadmap milestones.
	IndiaDSTCIIScope        = "India: CII sectors incl. BFSI (DST roadmap, recommended)"
	IndiaDSTEnterpriseScope = "India: other enterprises (DST roadmap, recommended)"
	// IndiaRBIScope is the Scope of the RBI Q-SAFE committee milestones.
	IndiaRBIScope = "India: RBI-regulated entities (Q-SAFE committee report, recommended)"
)

func dst(id, title string, year int, scope string) Deadline {
	return Deadline{
		ID: id, Title: title,
		At:     time.Date(year, time.December, 31, 0, 0, 0, 0, time.UTC),
		Source: dstRoadmapPDF + " (Annexure C, Milestones at a glance)", Checked: "2026-12-27",
		Scope: scope, Status: StatusGuidance,
	}
}

func rbi(id, title string, year int, src string) Deadline {
	return Deadline{
		ID: id, Title: title,
		At:     time.Date(year, time.December, 31, 0, 0, 0, 0, time.UTC),
		Source: rbiQSAFEPage + " (" + src + ")", Checked: "2026-12-27",
		Scope: IndiaRBIScope, Status: StatusGuidance,
	}
}

// DST National Quantum Mission roadmap "Quantum-Safe Ecosystem in India"
// (May 2026), Milestones at a glance. The report describes them as
// "recommended milestones" and leaves binding mandates to sectoral regulators.
var (
	INDSTCIIM12027  = dst("IN-DST-CII-M1-2027", "India DST roadmap: CII sectors (incl. BFSI) complete preparatory stage (CBOM, quantum risk assessment) by 2027-12-31", 2027, IndiaDSTCIIScope)
	INDSTCIIM22028  = dst("IN-DST-CII-M2-2028", "India DST roadmap: CII sectors (incl. BFSI) migrate high-priority systems by 2028-12-31", 2028, IndiaDSTCIIScope)
	INDSTCIIM32029  = dst("IN-DST-CII-M3-2029", "India DST roadmap: CII sectors (incl. BFSI) reach resiliency for all systems by 2029-12-31", 2029, IndiaDSTCIIScope)
	INDSTEntM12028  = dst("IN-DST-ENT-M1-2028", "India DST roadmap: other enterprises complete preparatory stage by 2028-12-31", 2028, IndiaDSTEnterpriseScope)
	INDSTEntM22030  = dst("IN-DST-ENT-M2-2030", "India DST roadmap: other enterprises migrate high-priority systems by 2030-12-31", 2030, IndiaDSTEnterpriseScope)
	INDSTEntM32033  = dst("IN-DST-ENT-M3-2033", "India DST roadmap: other enterprises reach resiliency for all systems by 2033-12-31", 2033, IndiaDSTEnterpriseScope)
	INRBICBOM2027   = rbi("IN-RBI-QSAFE-CBOM-2027", "RBI Q-SAFE committee: baseline cryptographic inventory (CBOM) of critical systems by 2027-12-31", 2027, "Recommendation 3")
	INRBIShort2027  = rbi("IN-RBI-QSAFE-SHORT-2027", "RBI Q-SAFE committee: short-term actions by December 2027", 2027, "para 4.3.4")
	INRBIMedium2028 = rbi("IN-RBI-QSAFE-MEDIUM-2028", "RBI Q-SAFE committee: medium-term actions by December 2028", 2028, "para 4.3.4")
	INRBILong2029   = rbi("IN-RBI-QSAFE-LONG-2029", "RBI Q-SAFE committee: long-term actions by December 2029", 2029, "para 4.3.4")
)

// CNSA 2.0 dates are deliberately absent: the NSA PDFs returned HTTP 403 when
// checked on 2026-12-13, so no primary source was read, and AGENTS.md forbids
// shipping a date without one. Add them here once a source has been read.

// All lists every deadline, sorted by ID.
func All() []Deadline {
	all := []Deadline{
		ChromeP256CADistrust, EdgeP256CADistrust, WindowsP256RootDistrust,
		NISTDeprecate2030, NISTDisallow2035, USEO14412KEX2030, USEO14412SIG2031, USOMBTLS132030,
		INDSTCIIM12027, INDSTCIIM22028, INDSTCIIM32029, INDSTEntM12028, INDSTEntM22030, INDSTEntM32033,
		INRBICBOM2027, INRBIShort2027, INRBIMedium2028, INRBILong2029,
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
