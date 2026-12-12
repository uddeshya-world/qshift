package probe

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/uddeshya-world/qshift/internal/truststore"
)

// termLimits is the outcome of applying Chrome anchor constraints to the
// verified paths of one endpoint.
type termLimits struct {
	cut       *TermLimit // earliest limit among paths Chrome rejects today
	keptLimit *TermLimit // earliest limit among surviving constrained paths
	keptFree  int        // surviving paths ending at an unconstrained anchor
	kept      int
}

// applyAnchorLimits drops verified paths whose anchor's term limit the leaf
// misses, mirroring Chrome (M153+): the anchor is trusted only for
// certificates whose earliest SCT is at or before the anchor's limit.
func applyAnchorLimits(leaf *x509.Certificate, tlsSCTs [][]byte, paths [][]*x509.Certificate, limits map[string]truststore.Constraint) ([][]*x509.Certificate, termLimits) {
	var tl termLimits
	sct, src := earliestSCT(leaf, tlsSCTs)
	earliest := func(cur *TermLimit, anchor *x509.Certificate, c truststore.Constraint) *TermLimit {
		if cur != nil && !c.SCTNotAfter.Before(cur.SCTNotAfter) {
			return cur
		}
		return &TermLimit{
			Anchor: name(anchor.Subject.CommonName, anchor.Subject.String()), SCTNotAfter: c.SCTNotAfter,
			EarliestSCT: sct, SCTSource: src,
		}
	}
	var kept [][]*x509.Certificate
	for _, p := range paths {
		anchor := p[len(p)-1]
		sum := sha256.Sum256(anchor.Raw)
		c, ok := limits[hex.EncodeToString(sum[:])]
		switch {
		case !ok:
			tl.keptFree++
			kept = append(kept, p)
		case sct.After(c.SCTNotAfter):
			tl.cut = earliest(tl.cut, anchor, c)
		default:
			tl.keptLimit = earliest(tl.keptLimit, anchor, c)
			kept = append(kept, p)
		}
	}
	tl.kept = len(kept)
	return kept, tl
}

func day(t time.Time) string { return t.UTC().Format("2006-01-02") }

func sctNote(l *TermLimit) string {
	if l.SCTSource == "notBefore" {
		return " (no SCT found; used the certificate's notBefore)"
	}
	return ""
}

// apply folds the term-limit outcome into the verdict.
func (tl termLimits) apply(m *Mar2027, served []*x509.Certificate, now time.Time) {
	if tl.cut == nil && tl.keptLimit == nil {
		return
	}
	if tl.kept == 0 {
		l := tl.cut
		l.DistrustedNow = true
		m.ChromeTermLimit = l
		m.Status = StatusFail
		m.RenewalCutoff = nil
		m.Recommendation = "reissue from a CA whose root is trusted by Chrome without a term limit"
		m.Reasons = []string{fmt.Sprintf(
			"Chrome already distrusts this certificate: root %q is trusted only for certificates logged on or before %s, and this one was logged %s%s",
			l.Anchor, day(l.SCTNotAfter), day(l.EarliestSCT), sctNote(l))}
		if m.LeafKeyP256 {
			m.Reasons = append(m.Reasons, "the site certificate's own key is ECDSA P-256; that is not affected, because Chrome's rule covers CA keys only")
		}
		return
	}
	if tl.cut != nil {
		m.ChromeTermLimit = tl.cut
		m.Reasons = append(m.Reasons, fmt.Sprintf(
			"the path to root %q is past its Chrome term limit (%s) and Chrome ignores it, but another trusted path exists; the cross-certificate serves only non-Chrome clients",
			tl.cut.Anchor, day(tl.cut.SCTNotAfter)))
	}
	l := tl.keptLimit
	if l == nil || tl.keptFree > 0 {
		return // a surviving path has no term limit: renewals from this CA keep working
	}
	m.ChromeTermLimit = l
	leaf := served[0]
	if !l.SCTNotAfter.Before(leaf.NotAfter) {
		m.Reasons = append(m.Reasons, fmt.Sprintf(
			"root %q has a Chrome term limit: certificates from it logged after %s will not be trusted; plan renewals after that date on a different root",
			l.Anchor, day(l.SCTNotAfter)))
		return
	}
	if m.Status == StatusPass {
		m.Status = StatusWarn
	}
	if m.Recommendation == "" {
		m.Recommendation = "renew from a CA whose root is trusted by Chrome without a term limit"
	}
	verb := "will not trust"
	if now.After(l.SCTNotAfter) {
		verb = "no longer trusts"
	}
	m.Reasons = append(m.Reasons, fmt.Sprintf(
		"root %q has a Chrome term limit: Chrome %s certificates from it logged after %s; the current certificate expires %s, so its renewal must come from a different root",
		l.Anchor, verb, day(l.SCTNotAfter), day(leaf.NotAfter)))
}
