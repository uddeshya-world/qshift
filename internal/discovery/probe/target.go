package probe

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/url"
	"sort"
	"strings"
)

// DefaultPort is used when a target names no port.
const DefaultPort = "443"

// Target is a normalized host:port to probe.
type Target struct {
	Host string `json:"host"`
	Port string `json:"port"`
}

// String returns host:port, bracketing IPv6 literals.
func (t Target) String() string { return net.JoinHostPort(t.Host, t.Port) }

// ParseTarget accepts "host", "host:port", "[v6]:port" or a URL such as
// "https://host/path" and returns a normalized Target.
func ParseTarget(raw string) (Target, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Target{}, fmt.Errorf("empty target")
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return Target{}, fmt.Errorf("parse %q: %w", raw, err)
		}
		if u.Scheme != "https" {
			return Target{}, fmt.Errorf("target %q: only https:// URLs can be probed", raw)
		}
		s = u.Host
	} else if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}

	host, port := s, DefaultPort
	if h, p, err := net.SplitHostPort(s); err == nil {
		host, port = h, p
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		host = s[1 : len(s)-1]
	} else if strings.Count(s, ":") > 1 {
		host = s // bare IPv6 literal without port
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "" {
		return Target{}, fmt.Errorf("target %q: missing host", raw)
	}
	if port == "" {
		port = DefaultPort
	}
	return Target{Host: host, Port: port}, nil
}

// ReadTargets reads one target per line. Blank lines and lines starting with
// '#' are skipped; trailing "# comments" are stripped. Duplicates are removed
// and the result is sorted for deterministic output.
func ReadTargets(r io.Reader) ([]Target, error) {
	var raw []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		if strings.TrimSpace(line) != "" {
			raw = append(raw, line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return NormalizeTargets(raw)
}

// NormalizeTargets parses, de-duplicates and sorts raw target strings.
func NormalizeTargets(raw []string) ([]Target, error) {
	seen := map[string]bool{}
	var out []Target
	for _, r := range raw {
		t, err := ParseTarget(r)
		if err != nil {
			return nil, err
		}
		if seen[t.String()] {
			continue
		}
		seen[t.String()] = true
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out, nil
}
