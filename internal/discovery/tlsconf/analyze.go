package tlsconf

import (
	"strings"
	"unicode"
)

// Software names.
const (
	Nginx  = "nginx"
	Apache = "apache"
	Envoy  = "envoy"
)

// Contexts: whether the directive configures the listening side or the
// connection to an upstream. Envoy's side is not derived, so it is "unknown".
const (
	CtxServer  = "server"
	CtxProxy   = "proxy"
	CtxUnknown = "unknown"
)

// LinkedCert describes a finding in the same scan that lives in the file a
// config directive references. It carries no key material.
type LinkedCert struct {
	Path      string `json:"path"`
	Line      int    `json:"line,omitempty"`
	Kind      string `json:"kind"`
	Algorithm string `json:"algorithm"`
	SHA256    string `json:"sha256,omitempty"` // certificate SHA-256
	P256CA    bool   `json:"p256CA,omitempty"`
}

// Info is the tls-config part of a scan finding.
type Info struct {
	RuleID      string       `json:"ruleId"`
	Severity    string       `json:"severity"`
	Software    string       `json:"software"`
	Directive   string       `json:"directive"`
	Value       string       `json:"value"`          // sanitized
	Context     string       `json:"context"`        // server|proxy|unknown, or the resource (resource.<type>.<name>, <Kind>/<ns>/<name>) for IaC
	Side        string       `json:"side,omitempty"` // server|proxy where an IaC setting names its side
	Source      string       `json:"source"`         // primary-source URL
	Sources     []string     `json:"sources,omitempty"`
	Title       string       `json:"title"`
	VerifiedBy  string       `json:"verifiedBy"`
	CertRef     string       `json:"certRef,omitempty"` // referenced file, sanitized, as written
	LinkedCerts []LinkedCert `json:"linkedCerts,omitempty"`
	// BlockPath is the start lines of the enclosing blocks, outermost first
	// (nginx http/server/location, Apache VirtualHost). Empty for IaC
	// findings, whose block is Context.
	BlockPath []int `json:"blockPath,omitempty"`
	// Usage is the key usage of a classical KMS key (IAC-CLASSICAL-KEY on
	// aws_kms_key): the literal key_usage, the documented default
	// ENCRYPT_DECRYPT when unset, or "dynamic" when not a literal.
	Usage string `json:"usage,omitempty"`
}

// Result is one directive-level finding. For TLSCONF-CERT-REF, RefRaw holds
// the path as written (unsanitized, for resolution by the caller).
type Result struct {
	Info  Info
	Line  int
	Notes []string
	// RefRaw is the unsanitized referenced file path (cert-ref findings only).
	RefRaw string
}

// StaticNote is attached to every finding.
const StaticNote = "static per-directive analysis: includes and inheritance between configuration levels are not resolved"

const maxValue = 200

// Sanitize keeps printable ASCII and replaces anything else (control and
// escape bytes, non-ASCII) with '?', truncating long values, so attacker
// controlled config text cannot reach a terminal or a report unquoted.
func Sanitize(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= maxValue {
			b.WriteString("...")
			break
		}
		if r < 0x7f && unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			b.WriteByte('?')
		}
		n++
	}
	return b.String()
}

func newResult(ruleID, software, directive, value, ctx, scope string, line int, notes ...string) Result {
	r := ruleByID(ruleID)
	return Result{
		Line: line,
		Info: Info{
			RuleID: r.ID, Severity: r.Severity, Software: software, Directive: Sanitize(directive), Value: Sanitize(value),
			Context: ctx, Source: r.SourceURL(scope), Title: r.Title, VerifiedBy: r.VerifiedBy,
		},
		Notes: append(notes, StaticNote),
	}
}

func certRef(software, directive, value, ctx, scope string, line int, rawPath string) Result {
	r := newResult(RuleCertRef, software, directive, value, ctx, scope, line)
	r.RefRaw = rawPath
	r.Info.CertRef = Sanitize(rawPath)
	return r
}

// protocolResults evaluates an effective protocol set (lower-case names such
// as "tlsv1.3").
func protocolResults(set map[string]bool, software, directive, value, ctx, scope string, line int) []Result {
	var out []Result
	if !set["tlsv1.3"] {
		out = append(out, newResult(RuleTLS13Disabled, software, directive, value, ctx, scope, line))
	}
	var legacy []string
	for _, p := range []string{"sslv2", "sslv3", "tlsv1", "tlsv1.1"} {
		if set[p] {
			legacy = append(legacy, p)
		}
	}
	if len(legacy) > 0 {
		out = append(out, newResult(RuleLegacy, software, directive, value, ctx, scope, line, "enabled legacy protocols: "+strings.Join(legacy, ", ")))
	}
	return out
}

func groupResults(list, software, directive, value, ctx, scope string, line int) []Result {
	g := ParseGroups(list)
	if !g.PinnedWithoutHybrid() {
		return nil
	}
	note := "the scanner cannot know the linked OpenSSL version; OpenSSL 3.5+ defaults offer X25519MLKEM768 only when the list is not pinned"
	if g.RemovedHybrid {
		note = "an explicit '-' entry removes a ML-KEM group; " + note
	}
	return []Result{newResult(RuleGroupsNoHyb, software, directive, value, ctx, scope, line, note)}
}

// AnalyzeNginx analyses nginx configuration text.
func AnalyzeNginx(data []byte) []Result { return AnalyzeNginxDoc(data).Results }

// AnalyzeNginxDoc is AnalyzeNginx plus the hostnames declared by server blocks.
// Each result carries the block path of its directive.
func AnalyzeNginxDoc(data []byte) Analysis {
	var an Analysis
	stmts := ParseNginx(data)
	for _, s := range stmts {
		rs := nginxStmt(nil, s)
		for i := range rs {
			rs[i].Info.BlockPath = s.BlockPath
		}
		an.Results = append(an.Results, rs...)
	}
	an.Hosts = nginxHosts(stmts)
	return an
}

func nginxStmt(out []Result, s Stmt) []Result {
	{
		val := strings.Join(s.Args, " ")
		switch s.Name {
		case "ssl_protocols", "proxy_ssl_protocols":
			if len(s.Args) == 0 {
				return out
			}
			ctx, scope := CtxServer, ScopeNginxSSL
			if s.Name == "proxy_ssl_protocols" {
				ctx, scope = CtxProxy, ScopeNginxProxy
			}
			set := map[string]bool{}
			for _, a := range s.Args {
				set[strings.ToLower(a)] = true
			}
			out = append(out, protocolResults(set, Nginx, s.Name, val, ctx, scope, s.Line)...)
		case "ssl_ecdh_curve":
			if len(s.Args) == 0 || strings.EqualFold(s.Args[0], "auto") {
				return out // auto: the list built into OpenSSL
			}
			out = append(out, groupResults(s.Args[0], Nginx, s.Name, val, CtxServer, ScopeNginxSSL, s.Line)...)
		case "ssl_conf_command", "proxy_ssl_conf_command":
			if len(s.Args) < 2 || !isGroupsCmd(s.Args[0]) {
				return out
			}
			ctx, scope := CtxServer, ScopeNginxSSL
			if s.Name == "proxy_ssl_conf_command" {
				ctx, scope = CtxProxy, ScopeNginxProxy
			}
			out = append(out, groupResults(s.Args[1], Nginx, s.Name, val, ctx, scope, s.Line)...)
		case "ssl_certificate", "proxy_ssl_certificate":
			if len(s.Args) == 0 {
				return out
			}
			ctx, scope := CtxServer, ScopeNginxSSL
			if s.Name == "proxy_ssl_certificate" {
				ctx, scope = CtxProxy, ScopeNginxProxy
			}
			out = append(out, certRef(Nginx, s.Name, val, ctx, scope, s.Line, s.Args[0]))
		}
	}
	return out
}

func isGroupsCmd(name string) bool {
	return strings.EqualFold(name, "Groups") || strings.EqualFold(name, "Curves")
}

var apacheAll = []string{"sslv3", "tlsv1", "tlsv1.1", "tlsv1.2", "tlsv1.3"}

// ApacheProtocols computes the effective protocol set of an SSLProtocol or
// SSLProxyProtocol argument list. 'all' is +SSLv3 +TLSv1 +TLSv1.1 +TLSv1.2
// +TLSv1.3 (the Apache manual, for OpenSSL 1.1.1+). The set is computed only
// when the list starts with an all-variant (then +X / -X apply in order) or
// consists solely of bare names (exactly those protocols); anything else, or
// an unknown name, is undetermined (ok=false) rather than guessed.
func ApacheProtocols(args []string) (set map[string]bool, ok bool) {
	if len(args) == 0 {
		return nil, false
	}
	known := map[string]bool{}
	for _, p := range apacheAll {
		known[p] = true
	}
	set = map[string]bool{}
	apply := func(sign byte, name string) bool {
		name = strings.ToLower(name)
		names := []string{name}
		if name == "all" {
			names = apacheAll
		} else if !known[name] {
			return false
		}
		for _, n := range names {
			if sign == '-' {
				delete(set, n)
			} else {
				set[n] = true
			}
		}
		return true
	}
	split := func(a string) (byte, string) {
		if a != "" && (a[0] == '+' || a[0] == '-') {
			return a[0], a[1:]
		}
		return 0, a
	}
	_, first := split(args[0])
	if strings.EqualFold(first, "all") {
		for _, a := range args {
			sign, name := split(a)
			if sign == 0 {
				sign = '+'
				if !strings.EqualFold(name, "all") {
					return nil, false // bare name mixed with +/-: semantics not documented
				}
			}
			if !apply(sign, name) {
				return nil, false
			}
		}
		return set, true
	}
	for _, a := range args {
		if sign, name := split(a); sign != 0 || !apply('+', name) {
			return nil, false
		}
	}
	return set, true
}

// AnalyzeApache analyses Apache httpd configuration text.
func AnalyzeApache(data []byte) []Result { return AnalyzeApacheDoc(data).Results }

// AnalyzeApacheDoc is AnalyzeApache plus the hostnames declared by
// VirtualHost blocks. Each result carries the block path of its directive.
func AnalyzeApacheDoc(data []byte) Analysis {
	var an Analysis
	stmts := ParseApache(data)
	for _, s := range stmts {
		rs := apacheStmt(nil, s)
		for i := range rs {
			rs[i].Info.BlockPath = s.BlockPath
		}
		an.Results = append(an.Results, rs...)
	}
	an.Hosts = apacheHosts(stmts)
	return an
}

func apacheStmt(out []Result, s Stmt) []Result {
	{
		name := strings.ToLower(s.Name)
		val := strings.Join(s.Args, " ")
		switch name {
		case "sslprotocol", "sslproxyprotocol":
			set, ok := ApacheProtocols(s.Args)
			if !ok {
				return out
			}
			ctx := CtxServer
			if name == "sslproxyprotocol" {
				ctx = CtxProxy
			}
			out = append(out, protocolResults(set, Apache, s.Name, val, ctx, ScopeApache, s.Line)...)
		case "sslopensslconfcmd":
			if len(s.Args) < 2 || !isGroupsCmd(s.Args[0]) {
				return out
			}
			out = append(out, groupResults(s.Args[1], Apache, s.Name, val, CtxServer, ScopeApache, s.Line)...)
		case "sslcertificatefile", "sslcertificatechainfile":
			if len(s.Args) == 0 || strings.HasPrefix(strings.ToLower(s.Args[0]), "pkcs11:") {
				return out // a token identifier, not a file
			}
			out = append(out, certRef(Apache, s.Name, val, CtxServer, ScopeApache, s.Line, s.Args[0]))
		}
	}
	return out
}
