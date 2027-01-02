package planner

import (
	"encoding/json"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/uddeshya-world/qshift/internal/cbomin"
	"github.com/uddeshya-world/qshift/internal/correlate"
	"github.com/uddeshya-world/qshift/internal/deadlines"
	"github.com/uddeshya-world/qshift/internal/discovery/files"
	"github.com/uddeshya-world/qshift/internal/discovery/tlsconf"
	"github.com/uddeshya-world/qshift/internal/reachability"
)

// Track IDs.
const (
	TrackImmediate = "immediate"
	TrackNearTerm  = "near-term"
	TrackLongTerm  = "long-term"
)

var trackTitles = map[string]string{
	TrackImmediate: "Immediate: before the 2027 P-256 CA cutoffs",
	TrackNearTerm:  "Near-term: hybrid TLS and key exchange",
	TrackLongTerm:  "Long-term: signatures and dormant assets",
}

// RuleRef is a matched interop rule as it appears in the plan.
type RuleRef struct {
	ID               string            `json:"id"`
	Title            string            `json:"title"`
	Severity         string            `json:"severity"`
	Mitigation       []string          `json:"mitigation"`
	Sources          []RuleSource      `json:"sources"`
	VerifiedBy       string            `json:"verifiedBy"`
	AffectedVersions []AffectedVersion `json:"affectedVersions,omitempty"`
}

// PlannedAsset is one scored asset.
type PlannedAsset struct {
	Rank         int                       `json:"rank"`
	Kind         string                    `json:"kind"`
	Name         string                    `json:"name"`
	RuleID       string                    `json:"ruleId,omitempty"`
	Setting      string                    `json:"setting,omitempty"`
	Algorithm    string                    `json:"algorithm,omitempty"`
	Score        int                       `json:"score"`
	Components   Components                `json:"components"`
	Renormalized bool                      `json:"renormalized"`
	Reasons      []string                  `json:"reasons"`
	Reachability reachability.Reachability `json:"reachability"`
	Shelf        Shelf                     `json:"shelf"`
	Evidence     []Evidence                `json:"evidence,omitempty"`
	Rules        []RuleRef                 `json:"interopRules,omitempty"`
	Deadlines    []string                  `json:"deadlines"`
	Action       string                    `json:"action"`
}

// Track is a group of assets with a shared horizon.
type Track struct {
	ID     string         `json:"id"`
	Title  string         `json:"title"`
	Assets []PlannedAsset `json:"assets"`
}

// Summary counts the plan.
type Summary struct {
	Assets          int `json:"assets"`
	Immediate       int `json:"immediate"`
	NearTerm        int `json:"nearTerm"`
	LongTerm        int `json:"longTerm"`
	Other           int `json:"otherFindings"`
	ShelfProvided   int `json:"shelfProvided"`
	ShelfNotGiven   int `json:"shelfNotProvided"`
	InteropMatches  int `json:"interopRuleMatches"`
	RulesLoaded     int `json:"interopRulesLoaded"`
	EndpointsInPlan int `json:"endpoints"`
}

// Formula documents how scores are computed.
type Formula struct {
	Expression  string  `json:"expression"`
	WeightQV    float64 `json:"weightQV"`
	WeightReach float64 `json:"weightReach"`
	WeightShelf float64 `json:"weightShelf"`
	WeightDead  float64 `json:"weightDeadline"`
	Note        string  `json:"note"`
}

// Plan is the migration roadmap. It carries only timestamps and paths taken
// from its inputs, so equal inputs give byte-equal output.
type Plan struct {
	Tool             string               `json:"tool"`
	Version          string               `json:"version"`
	ProbeGeneratedAt time.Time            `json:"probeGeneratedAt"`
	ScanPaths        []string             `json:"scanPaths"`
	Formula          Formula              `json:"formula"`
	Tracks           []Track              `json:"tracks"`
	Other            []OtherFinding       `json:"otherFindings"`
	Deadlines        []deadlines.Deadline `json:"deadlines"`
	Summary          Summary              `json:"summary"`
}

// Options configures Build.
type Options struct {
	Version string
	Context *Context // may be nil: no shelf life is assumed
	Engine  *Engine  // required
}

func trackOf(a *Asset, qv, deadline int) string {
	switch {
	case deadline == DeadlineP256:
		return TrackImmediate
	case a.Reachability == reachability.DormantLibrary:
		return TrackLongTerm
	case qv == QVKeyExchange:
		return TrackNearTerm
	}
	return TrackLongTerm
}

// Build scores every asset in the correlation report and assembles the plan.
func Build(rep correlate.Report, opt Options) Plan {
	p := Plan{
		Tool: "qshift plan", Version: opt.Version, ProbeGeneratedAt: rep.ProbeGeneratedAt,
		ScanPaths: append([]string{}, rep.ScanPaths...),
		Formula: Formula{
			Expression: "0.35*QV + 0.25*Reach + 0.20*Shelf + 0.20*Deadline",
			WeightQV:   WeightQV, WeightReach: WeightReach, WeightShelf: WeightShelf, WeightDead: WeightDeadline,
			Note: "QV is an ordered tier (100 key exchange/KEM, 60 signature/CA); with no shelf life the Shelf term is dropped and the other weights are divided by 0.80",
		},
		Other: []OtherFinding{}, Deadlines: []deadlines.Deadline{},
	}
	p.Summary.RulesLoaded = len(opt.Engine.Rules())
	byTrack := map[string][]PlannedAsset{}
	usedDeadlines := map[string]bool{deadlines.NISTDeprecate2030.ID: true}
	for _, a := range BuildAssets(rep) {
		sh := opt.Context.Lookup(a)
		var years *float64
		if sh.Provided {
			years = sh.Years
		}
		b, scored := Score(a, years, sh.Label)
		if !scored {
			if o, ok := otherReason(a); ok {
				p.Other = append(p.Other, o)
			}
			continue
		}
		matched := opt.Engine.Match(a)
		pa := PlannedAsset{
			Kind: a.Kind, Name: a.Name(), RuleID: a.RuleID, Algorithm: a.Algorithm,
			Score: b.Score, Components: b.Components, Renormalized: b.Renormalized, Reasons: b.Reasons,
			Reachability: a.Reachability, Shelf: sh, Evidence: a.Evidence,
			Deadlines: deadlineRefs(a, b.Components.Deadline), Action: Action(a),
		}
		if a.Directive != "" {
			pa.Setting = a.Directive + "=" + a.Value
		}
		for _, r := range matched {
			pa.Rules = append(pa.Rules, RuleRef{ID: r.ID, Title: r.Title, Severity: r.Severity, Mitigation: r.Mitigation,
				Sources: r.Sources, VerifiedBy: r.VerifiedBy, AffectedVersions: r.AffectedVersions})
		}
		for _, id := range pa.Deadlines {
			usedDeadlines[id] = true
		}
		p.Summary.InteropMatches += len(pa.Rules)
		if sh.Provided {
			p.Summary.ShelfProvided++
		} else {
			p.Summary.ShelfNotGiven++
		}
		if a.Kind == KindEndpoint {
			p.Summary.EndpointsInPlan++
		}
		t := trackOf(a, b.Components.QV, b.Components.Deadline)
		byTrack[t] = append(byTrack[t], pa)
	}
	p.Other = append(p.Other, unprobedEndpoints(rep)...)
	sort.SliceStable(p.Other, func(i, j int) bool {
		a, b := p.Other[i], p.Other[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.RuleID < b.RuleID
	})
	for _, id := range []string{TrackImmediate, TrackNearTerm, TrackLongTerm} {
		list := byTrack[id]
		sort.SliceStable(list, func(i, j int) bool {
			if list[i].Score != list[j].Score {
				return list[i].Score > list[j].Score
			}
			if list[i].Kind != list[j].Kind {
				return list[i].Kind < list[j].Kind
			}
			if list[i].Name != list[j].Name {
				return list[i].Name < list[j].Name
			}
			return list[i].RuleID < list[j].RuleID
		})
		for i := range list {
			list[i].Rank = i + 1
		}
		if list == nil {
			list = []PlannedAsset{}
		}
		p.Tracks = append(p.Tracks, Track{ID: id, Title: trackTitles[id], Assets: list})
		p.Summary.Assets += len(list)
	}
	p.Summary.Immediate, p.Summary.NearTerm, p.Summary.LongTerm = len(byTrack[TrackImmediate]), len(byTrack[TrackNearTerm]), len(byTrack[TrackLongTerm])
	p.Summary.Other = len(p.Other)
	for _, d := range deadlines.All() {
		if usedDeadlines[d.ID] {
			p.Deadlines = append(p.Deadlines, d)
		}
	}
	return p
}

// otherReason explains why an unscored finding is listed in the appendix.
// Findings that are not tls-config (a classical-free key, a keystore) are not
// listed: they carry no migration signal.
func otherReason(a *Asset) (OtherFinding, bool) {
	if a.Kind != files.KindTLSConfig {
		return OtherFinding{}, false
	}
	why := ""
	switch a.RuleID {
	case tlsconf.RuleLegacy:
		why = "a classical weakness (legacy protocol), not a post-quantum one"
	case tlsconf.RuleCertRef:
		why = "inventory: the certificate file this setting references"
	case tlsconf.RulePolicyUnknown:
		why = "an ELB policy that qshift could not assess"
	default:
		why = "not scored"
	}
	return OtherFinding{Name: a.Name(), Kind: a.Kind, RuleID: a.RuleID, Why: why}, true
}

func deadlineRefs(a *Asset, dl int) []string {
	ids := []string{}
	if dl == DeadlineP256 {
		if a.Kind == KindEndpoint && a.Ep != nil && a.Ep.RootP256 || a.P256Root {
			ids = append(ids, deadlines.WindowsP256RootDistrust.ID)
		}
		if a.Kind != KindEndpoint || a.Ep == nil || a.Ep.Mar2027 == "FAIL" || a.Ep.Mar2027 == "WARN" {
			ids = append(ids, deadlines.ChromeP256CADistrust.ID, deadlines.EdgeP256CADistrust.ID)
		}
	}
	ids = append(ids, deadlines.NISTDeprecate2030.ID)
	sort.Strings(ids)
	return ids
}

func day(d deadlines.Deadline) string { return d.At.UTC().Format("2006-01-02") }

// Action is the recommended action for an asset, from a small fixed table.
// Nothing here is free text: every string is selected by the asset's class.
func Action(a *Asset) string {
	chrome, win := day(deadlines.ChromeP256CADistrust), day(deadlines.WindowsP256RootDistrust)
	switch a.Kind {
	case KindEndpoint:
		var parts []string
		if a.Ep != nil && (a.Ep.Mar2027 == "FAIL" || a.Ep.Mar2027 == "WARN") {
			parts = append(parts, "reissue the leaf from a CA chain with no ECDSA P-256 CA key before "+chrome)
		}
		if a.Ep != nil && a.Ep.RootP256 {
			parts = append(parts, "move the chain to a non-P-256 root before "+win+" (Windows)")
		}
		if a.Ep != nil && a.Ep.HybridSupported != nil && !*a.Ep.HybridSupported {
			parts = append(parts, "enable hybrid key exchange (X25519MLKEM768) on the terminating server or load balancer; the matched interop rules say why it is off")
		}
		if len(parts) == 0 {
			parts = append(parts, "plan an ML-DSA migration for the certificate chain; no drop-in post-quantum replacement exists for X.509 web PKI yet, so the action is an agility wrapper only")
		}
		return capitalize(strings.Join(parts, "; ")) + "."
	case files.KindCertificate:
		switch {
		case a.P256CA || a.P256Root || a.OnP256Chain:
			return "Replace this certificate's CA chain with one that has no ECDSA P-256 CA key before " + chrome + " (root before " + win + " on Windows)."
		}
		return agilityOnly
	case files.KindPrivateKey, files.KindPublicKey:
		return agilityOnly
	case KindCode:
		return codeAction(a)
	case files.KindTLSConfig:
		return configAction(a)
	}
	return agilityOnly
}

// joseAction cites RFC 9964 (Proposed Standard, May 2026), which registers
// ML-DSA-44, ML-DSA-65 and ML-DSA-87 for JOSE and COSE:
// https://datatracker.ietf.org/doc/rfc9964/ (checked 2027-01-02).
const joseAction = "Plan a move to ML-DSA: RFC 9964 standardizes ML-DSA-44, ML-DSA-65 and ML-DSA-87 for JOSE and COSE. First make the signing algorithm configurable, and check that the JWT/JOSE library of every issuer and verifier supports it."

// codeAction is the action for a source-code finding. Hybrid X25519MLKEM768
// applies to TLS key exchange only; signatures need ML-DSA (AGENTS.md rule 9).
func codeAction(a *Asset) string {
	switch {
	case a.Jose:
		return joseAction
	case a.Role == cbomin.RoleKeyExchange:
		return "Plan a move to ML-KEM (hybrid X25519MLKEM768 where this is TLS key exchange); keep the algorithm replaceable in code."
	case a.Role == cbomin.RoleSignature:
		return "Plan a move to ML-DSA (or SLH-DSA) for this signature, and keep the algorithm replaceable in code."
	}
	return "Plan a post-quantum replacement by primitive (ML-KEM for key establishment, ML-DSA for signatures); the source CBOM does not say which this is."
}

const agilityOnly = "Plan an ML-DSA migration; there is no drop-in post-quantum replacement for X.509 web PKI yet, so the action is an agility wrapper only (keep the algorithm replaceable)."

var elbDirectives = map[string]bool{
	"ssl_policy": true, "alb.ingress.kubernetes.io/ssl-policy": true,
	"service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy": true,
}

func configAction(a *Asset) string {
	switch a.RuleID {
	case tlsconf.RuleTLS13Disabled:
		switch {
		case elbDirectives[a.Directive]:
			return "Set " + a.Directive + " to an ELBSecurityPolicy-TLS13-* policy with a -PQ- suffix (TLS 1.3 and hybrid key exchange)."
		case a.Directive == "ssl_policy.policy_name" || a.Directive == "ssl_policy.disabled_protocols":
			return "Use AppGwSslPolicy20220101 or AppGwSslPolicy20220101S (TLS 1.3, V2 SKU) and do not disable TLSv1_3."
		}
		return "Enable TLS 1.3 (remove the setting that disables it) so hybrid key exchange can negotiate."
	case tlsconf.RuleGroupsNoHyb:
		switch {
		case elbDirectives[a.Directive]:
			if v := tlsconf.PQVariant(a.Value); v != "" {
				return "Set " + a.Directive + " to " + v + " (the -PQ- variant of this policy)."
			}
			return "Set " + a.Directive + " to a -PQ- ELB security policy."
		case a.Directive == "post_quantum_key_exchange":
			return "Set post_quantum_key_exchange to DEFAULT or ENABLED."
		}
		return "Enable hybrid: remove the pinned groups list so the library default applies, or add X25519MLKEM768 to it."
	case tlsconf.RuleClassicalKey:
		switch a.Usage {
		case "ENCRYPT_DECRYPT", "KEY_AGREEMENT":
			return "Plan a move to an ML-KEM key spec (ML_KEM_512, ML_KEM_768 or ML_KEM_1024)."
		case "SIGN_VERIFY":
			return "Plan a move to an ML-DSA key spec (ML_DSA_44, ML_DSA_65 or ML_DSA_87)."
		case "dynamic":
			return "Plan a move to ML-DSA (signing) or ML-KEM (encryption, key agreement) key specs, by the key's usage."
		}
		return "Plan an ML-DSA migration; no drop-in post-quantum replacement exists for this key yet, so the action is an agility wrapper only."
	}
	return "Review the setting."
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// WriteJSON writes the plan as indented JSON.
func (p Plan) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(p)
}
