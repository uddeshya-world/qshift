package tlsconf

import (
	"net"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Hostname sources recorded in HostBinding.Source.
const (
	HostsNginxServerName = "server_name"
	HostsApacheServer    = "ServerName/ServerAlias"
	HostsIngress         = "ingress"
	HostsACM             = "acm"
)

// HostSecret ties the hosts of one Ingress tls entry to its Secret.
type HostSecret struct {
	Secret string   `json:"secret"`
	Hosts  []string `json:"hosts,omitempty"`
}

// HostBinding is data, not a finding: the hostnames a configuration object
// declares. The scan reports it as kind "hostnames" so `qshift correlate` can
// match live endpoints to the object (and to the findings in its block).
type HostBinding struct {
	Software   string       `json:"software"`
	Source     string       `json:"source"`
	Context    string       `json:"context,omitempty"`   // IaC object: resource.<type>.<name>, <Kind>/<ns>/<name>
	Namespace  string       `json:"namespace,omitempty"` // Kubernetes namespace, as written
	Names      []string     `json:"names"`               // normalised, sorted, wildcards only as "*.label..."
	TLSSecrets []HostSecret `json:"tlsSecrets,omitempty"`
}

// HostResult locates a HostBinding. Line is the start of the block or object;
// BlockPath is the nginx/Apache block path ending at the server block.
type HostResult struct {
	Binding   HostBinding
	Line      int
	BlockPath []int
}

// NormalizeHost lower-cases a hostname, strips one trailing dot and accepts
// it only if it is a plain DNS name or a "*.name" wildcard. Regex names,
// variables, IP literals and other wildcard forms are rejected.
func NormalizeHost(n string) (string, bool) {
	n = strings.ToLower(strings.TrimSpace(n))
	n = strings.TrimSuffix(n, ".")
	if n == "" || n == "_" || len(n) > 253 || net.ParseIP(n) != nil {
		return "", false
	}
	rest := n
	if strings.HasPrefix(n, "*.") {
		rest = n[2:]
		if !strings.Contains(rest, ".") { // "*.com": no wildcard over a bare TLD
			return "", false
		}
	}
	for _, label := range strings.Split(rest, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return "", false
			}
		}
	}
	return n, true
}

// IsIPLiteral reports whether h is an IPv4/IPv6 address (optionally bracketed).
func IsIPLiteral(h string) bool {
	return net.ParseIP(strings.Trim(strings.TrimSuffix(h, "."), "[]")) != nil
}

// MatchHost reports whether a declared name (exact or "*.x.y") covers host.
// Both are normalised first; a wildcard matches exactly one leftmost label
// (RFC 6125 section 6.4.3), never the apex and never two labels. An IP-literal
// host never matches by name.
func MatchHost(name, host string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "" || IsIPLiteral(h) {
		return false
	}
	n, ok := NormalizeHost(name)
	if !ok {
		return false
	}
	if !strings.HasPrefix(n, "*.") {
		return n == h
	}
	i := strings.IndexByte(h, '.')
	return i > 0 && h[i+1:] == n[2:]
}

func uniqSorted(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// blockEnd returns the index of the innermost block named name (per match) and
// ok, so hostnames can be attached to the enclosing server/VirtualHost even
// when the directive sits in a nested block.
func innermost(names []string, match func(string) bool) (int, bool) {
	for i := len(names) - 1; i >= 0; i-- {
		if match(names[i]) {
			return i, true
		}
	}
	return 0, false
}

func nginxHosts(stmts []Stmt) []HostResult {
	type acc struct {
		path  []int
		names []string
	}
	byLine := map[string]*acc{}
	var order []string
	for _, s := range stmts {
		if s.Name != "server_name" {
			continue
		}
		i, ok := innermost(s.BlockNames, func(n string) bool { return n == "server" })
		if !ok {
			continue
		}
		path := s.BlockPath[:i+1]
		key := pathKey(path)
		a := byLine[key]
		if a == nil {
			a = &acc{path: path}
			byLine[key] = a
			order = append(order, key)
		}
		for _, n := range s.Args {
			if v, ok := NormalizeHost(n); ok {
				a.names = append(a.names, v)
			}
		}
	}
	var out []HostResult
	for _, k := range order {
		a := byLine[k]
		if len(a.names) == 0 {
			continue
		}
		out = append(out, HostResult{
			Binding:   HostBinding{Software: Nginx, Source: HostsNginxServerName, Names: uniqSorted(a.names)},
			Line:      a.path[len(a.path)-1],
			BlockPath: a.path,
		})
	}
	return out
}

func pathKey(p []int) string {
	var b strings.Builder
	for _, n := range p {
		b.WriteString(strconv.Itoa(n))
		b.WriteByte('/')
	}
	return b.String()
}

// apacheHostArg reduces a ServerName value (host, host:port, scheme://host:port)
// to a host.
func apacheHostArg(v string) string {
	if i := strings.Index(v, "://"); i >= 0 {
		v = v[i+3:]
	}
	if i := strings.IndexByte(v, '/'); i >= 0 {
		v = v[:i]
	}
	if strings.HasPrefix(v, "[") { // IPv6 literal: never a name
		return ""
	}
	if i := strings.LastIndexByte(v, ':'); i >= 0 {
		if _, err := strconv.Atoi(v[i+1:]); err == nil {
			v = v[:i]
		}
	}
	return v
}

func apacheHosts(stmts []Stmt) []HostResult {
	type acc struct {
		path  []int
		line  int
		names []string
	}
	byKey := map[string]*acc{}
	var order []string
	for _, s := range stmts {
		lname := strings.ToLower(s.Name)
		if lname != "servername" && lname != "serveralias" {
			continue
		}
		path := []int(nil)
		if i, ok := innermost(s.BlockNames, func(n string) bool { return strings.EqualFold(n, "VirtualHost") }); ok {
			path = s.BlockPath[:i+1]
		} else if len(s.BlockNames) > 0 {
			continue // inside some other section (Directory, IfModule at top level): not a host declaration
		}
		key := pathKey(path)
		a := byKey[key]
		if a == nil {
			a = &acc{path: path, line: s.Line}
			if len(path) > 0 {
				a.line = path[len(path)-1]
			}
			byKey[key] = a
			order = append(order, key)
		}
		for _, arg := range s.Args {
			if lname == "servername" {
				arg = apacheHostArg(arg)
			}
			if v, ok := NormalizeHost(arg); ok {
				a.names = append(a.names, v)
			}
		}
	}
	var out []HostResult
	for _, k := range order {
		a := byKey[k]
		if len(a.names) == 0 {
			continue
		}
		out = append(out, HostResult{
			Binding:   HostBinding{Software: Apache, Source: HostsApacheServer, Names: uniqSorted(a.names)},
			Line:      a.line,
			BlockPath: a.path,
		})
	}
	return out
}

// kubeIngressHosts reads spec.rules[].host and spec.tls[].hosts/secretName.
func kubeIngressHosts(root *yaml.Node, ns, ctx string) (HostResult, bool) {
	var names []string
	var secrets []HostSecret
	_, rules := mpath(root, "spec", "rules")
	if rules != nil && rules.Kind == yaml.SequenceNode {
		for _, r := range rules.Content {
			if h, ok := str(r, "host"); ok {
				if v, ok := NormalizeHost(h); ok {
					names = append(names, v)
				}
			}
		}
	}
	_, tlsList := mpath(root, "spec", "tls")
	if tlsList != nil && tlsList.Kind == yaml.SequenceNode {
		for _, e := range tlsList.Content {
			var hosts []string
			if _, hs := mget(e, "hosts"); hs != nil && hs.Kind == yaml.SequenceNode {
				for _, h := range hs.Content {
					if v, ok := scalarOf(h); ok {
						if nv, ok := NormalizeHost(v); ok {
							hosts = append(hosts, nv)
							names = append(names, nv)
						}
					}
				}
			}
			if sec, ok := str(e, "secretName"); ok && sec != "" {
				secrets = append(secrets, HostSecret{Secret: Sanitize(sec), Hosts: uniqSorted(hosts)})
			}
		}
	}
	if len(names) == 0 {
		return HostResult{}, false
	}
	sort.SliceStable(secrets, func(i, j int) bool { return secrets[i].Secret < secrets[j].Secret })
	return HostResult{
		Binding: HostBinding{Software: Kubernetes, Source: HostsIngress, Context: ctx, Namespace: Sanitize(ns),
			Names: uniqSorted(names), TLSSecrets: secrets},
		Line: root.Line,
	}, true
}
