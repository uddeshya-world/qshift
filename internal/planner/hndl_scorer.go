package planner

import (
	"fmt"
	"math"
	"strings"

	"github.com/uddeshya-world/qshift/internal/cbomin"
	"github.com/uddeshya-world/qshift/internal/discovery/files"
	"github.com/uddeshya-world/qshift/internal/discovery/probe"
	"github.com/uddeshya-world/qshift/internal/discovery/tlsconf"
	"github.com/uddeshya-world/qshift/internal/reachability"
)

// Score = 0.35*QV + 0.25*Reach + 0.20*Shelf + 0.20*Deadline.
//
// The weights are those of the blueprint. The QV term is evaluated as ordered
// tiers (first match wins), not as the blueprint's "100 if KEX OR nistQSL == 0"
// clause, which would make the signature tier unreachable (AGENTS.md rule 5).
const (
	WeightQV       = 0.35
	WeightReach    = 0.25
	WeightShelf    = 0.20
	WeightDeadline = 0.20
)

// QV tiers.
const (
	QVKeyExchange = 100 // classical key exchange / KEM
	QVSignature   = 60  // classical signature or CA
	QVNone        = 0   // not scored
)

// ReachScore maps reachability to the Reach term. One table, easy to change.
var ReachScore = map[reachability.Reachability]int{
	reachability.ReachableProduction: 100,
	reachability.ReachableStatic:     75,
	reachability.Unknown:             10,
	reachability.DormantLibrary:      10,
}

// Deadline tiers.
const (
	// DeadlineP256 applies to assets under the Chrome/Edge 2027-03-15 P-256 CA
	// cutoff or the Windows 2027-02-23 P-256 root cutoff.
	DeadlineP256 = 100
	// DeadlineIR8547 applies to every other quantum-vulnerable asset: NIST IR
	// 8547 deprecates it after 2030 (and EO 14412 sets 2030/2031 for US federal
	// systems).
	DeadlineIR8547 = 70
	// DeadlineDisallow2035 is reserved for an asset whose only deadline is
	// "disallowed after 2035". Under the final NIST IR 8547 every quantum-
	// vulnerable algorithm is deprecated after 2030 as well, so no asset maps
	// here today and none is forced into it.
	DeadlineDisallow2035 = 40
)

// ShelfBand maps a shelf life in years to the Shelf term. The blueprint gives
// more than 10 years, 3 to 10 and under 1; the 1-to-3-year band (25) is our
// interpolation between them, not a blueprint value.
type ShelfBand struct {
	MinYears float64
	Score    int
	Label    string
}

// ShelfBands are ordered from the longest shelf life down.
var ShelfBands = []ShelfBand{
	{10, 100, ">= 10 years"},
	{3, 50, "3 to < 10 years"},
	{1, 25, "1 to < 3 years (interpolated; not in the blueprint)"},
	{0, 10, "< 1 year"},
}

// ShelfScore returns the Shelf term and its band label for a shelf life.
func ShelfScore(years float64) (int, string) {
	for _, b := range ShelfBands {
		if years >= b.MinYears {
			return b.Score, b.Label
		}
	}
	return ShelfBands[len(ShelfBands)-1].Score, ShelfBands[len(ShelfBands)-1].Label
}

// Components are the four inputs to the score. Shelf is nil when no shelf life
// was provided.
type Components struct {
	QV       int  `json:"qv"`
	Reach    int  `json:"reach"`
	Shelf    *int `json:"shelf"`
	Deadline int  `json:"deadline"`
}

// Breakdown is a score with the reasons behind each component.
type Breakdown struct {
	Score      int        `json:"score"`
	Components Components `json:"components"`
	// Renormalized is true when no shelf life was provided: the Shelf term is
	// dropped and the other three weights are scaled to sum to 1 (divided by
	// 0.80), so a missing shelf life is never assumed.
	Renormalized bool     `json:"renormalized"`
	Reasons      []string `json:"reasons"`
}

// Compute applies the formula and rounds half away from zero to 0..100.
func Compute(c Components) (score int, renormalized bool) {
	sum := WeightQV*float64(c.QV) + WeightReach*float64(c.Reach) + WeightDeadline*float64(c.Deadline)
	w := WeightQV + WeightReach + WeightDeadline
	if c.Shelf != nil {
		sum += WeightShelf * float64(*c.Shelf)
		w += WeightShelf
	} else {
		renormalized = true
	}
	v := int(math.Round(sum / w))
	return max(0, min(100, v)), renormalized
}

// IsInformationalAlgorithm reports whether an algorithm is informational only
// (AGENTS.md rule 6): AES-128 is NIST category 1, and flagging it is noise.
// Nothing in the scan produces such an asset today; the rule is encoded so a
// future producer cannot score it.
func IsInformationalAlgorithm(name string) bool {
	n := strings.ToUpper(strings.NewReplacer("_", "-", " ", "-").Replace(name))
	return strings.HasPrefix(n, "AES-128") || n == "AES128"
}

// qvTier evaluates the QV term for an asset (first match wins) and says why.
// A zero score means the asset is not scored.
func qvTier(a *Asset) (int, string) {
	if IsInformationalAlgorithm(a.Algorithm) {
		return QVNone, "AES-128 is informational only (NIST category 1)"
	}
	switch a.Kind {
	case KindEndpoint:
		if a.Ep != nil && a.Ep.HybridSupported != nil && !*a.Ep.HybridSupported {
			return QVKeyExchange, "classical key exchange: the endpoint negotiates no hybrid ML-KEM group"
		}
		if a.Ep != nil && a.Ep.ChainQV {
			return QVSignature, "classical signature: the served certificate chain uses quantum-vulnerable keys"
		}
	case KindCode:
		if !a.QuantumVulnerable {
			return QVNone, ""
		}
		switch a.Role {
		case cbomin.RoleKeyExchange:
			return QVKeyExchange, "classical key exchange in source code: " + a.Algorithm + " (static finding; no runtime evidence)"
		case cbomin.RoleSignature:
			return QVSignature, "classical signature in source code: " + a.Algorithm + " (static finding; no runtime evidence)"
		}
		return QVSignature, "classical public-key algorithm in source code: " + a.Algorithm + "; the source CBOM does not say whether it signs or encrypts, so it is scored as a signature"
	case files.KindCertificate, files.KindPrivateKey, files.KindPublicKey:
		if a.QuantumVulnerable {
			return QVSignature, "classical signature/CA: quantum-vulnerable " + a.Kind + " (" + a.Algorithm + ")"
		}
	case files.KindTLSConfig:
		switch a.RuleID {
		case tlsconf.RuleTLS13Disabled:
			return QVKeyExchange, "classical key exchange: TLS 1.3 is disabled, so no hybrid group can be negotiated"
		case tlsconf.RuleGroupsNoHyb:
			return QVKeyExchange, "classical key exchange: the configured groups include no hybrid ML-KEM group"
		case tlsconf.RuleClassicalKey:
			switch a.Usage {
			case "ENCRYPT_DECRYPT", "KEY_AGREEMENT":
				return QVKeyExchange, "classical KMS key used for " + a.Usage + " (key encapsulation/agreement)"
			case "SIGN_VERIFY":
				return QVSignature, "classical KMS key used for SIGN_VERIFY"
			case "dynamic":
				return QVSignature, "classical key; the KMS key_usage is not a literal, so it is scored as a signature key"
			case "":
				return QVSignature, "classical key (" + a.Value + ")"
			default:
				return QVSignature, "classical KMS key with usage " + a.Usage
			}
		}
	}
	return QVNone, ""
}

// deadlineTier evaluates the Deadline term for a scored asset.
func deadlineTier(a *Asset) (int, string) {
	switch {
	case a.Kind == KindEndpoint && a.Ep != nil && (a.Ep.Mar2027 == string(probe.StatusFail) || a.Ep.Mar2027 == string(probe.StatusWarn)):
		return DeadlineP256, "Chrome/Edge distrust ECDSA P-256 CA keys on 2027-03-15 (Mar-2027 " + a.Ep.Mar2027 + ")"
	case a.Kind == KindEndpoint && a.Ep != nil && a.Ep.RootP256:
		return DeadlineP256, "the chain ends at a P-256 root, which Windows distrusts on 2027-02-23"
	case a.Kind == files.KindCertificate && a.P256CA:
		return DeadlineP256, "P-256 CA certificate: Chrome/Edge distrust ECDSA P-256 CA keys on 2027-03-15"
	case a.Kind == files.KindCertificate && a.P256Root:
		return DeadlineP256, "P-256 root certificate: Windows distrusts it on 2027-02-23"
	case a.OnP256Chain:
		return DeadlineP256, "served on an endpoint whose chain is under the P-256 CA cutoff (2027-03-15, or the Windows root cutoff 2027-02-23)"
	}
	return DeadlineIR8547, "quantum-vulnerable: NIST IR 8547 deprecates it after 2030 (US federal: EO 14412 key establishment 2030-12-31, signatures 2031-12-31)"
}

// Score computes the breakdown for an asset. shelfYears is nil when no shelf
// life is known. ok is false when the asset is not scored (QV 0).
func Score(a *Asset, shelfYears *float64, shelfLabel string) (b Breakdown, ok bool) {
	qv, qvWhy := qvTier(a)
	if qv == QVNone {
		return Breakdown{}, false
	}
	reach, ok2 := ReachScore[a.Reachability]
	if !ok2 {
		reach = ReachScore[reachability.Unknown]
	}
	dl, dlWhy := deadlineTier(a)
	c := Components{QV: qv, Reach: reach, Deadline: dl}
	b.Reasons = []string{
		fmt.Sprintf("QV %d: %s", qv, qvWhy),
		fmt.Sprintf("Reach %d: %s", reach, a.Reachability),
	}
	if shelfYears != nil {
		s, band := ShelfScore(*shelfYears)
		c.Shelf = &s
		why := fmt.Sprintf("Shelf %d: %s year(s), %s", s, trimFloat(*shelfYears), band)
		if shelfLabel != "" {
			why += " [" + shelfLabel + "]"
		}
		b.Reasons = append(b.Reasons, why)
	} else {
		b.Reasons = append(b.Reasons, "Shelf not provided: the term is dropped and the other weights are renormalized over 0.80 (no shelf life is assumed)")
	}
	b.Reasons = append(b.Reasons, fmt.Sprintf("Deadline %d: %s", dl, dlWhy))
	b.Components = c
	b.Score, b.Renormalized = Compute(c)
	return b, true
}

func trimFloat(f float64) string {
	s := fmt.Sprintf("%.2f", f)
	s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	return s
}
