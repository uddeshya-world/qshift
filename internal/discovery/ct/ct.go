// Package ct finds hostnames for a domain in Certificate Transparency logs,
// through the crt.sh JSON interface.
//
// This is the only code in qshift that contacts crt.sh. It sends one query
// for "%.domain" and one for the bare domain, and it identifies itself with
// the User-Agent "qshift/<version>" and nothing else.
package ct

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"
)

// DefaultURL is the public crt.sh endpoint.
const DefaultURL = "https://crt.sh/"

// DefaultMaxBytes caps one response body.
const DefaultMaxBytes = 64 << 20

// WildcardMode says what to do with "*.name" entries in targets.
type WildcardMode string

const (
	// WildcardDrop keeps wildcards out of the targets. The base name is kept
	// only if it appears in a certificate on its own.
	WildcardDrop WildcardMode = "drop"
	// WildcardBase also keeps the base name of every wildcard as a target.
	WildcardBase WildcardMode = "base"
)

// Client queries crt.sh. Use New to get safe defaults.
type Client struct {
	BaseURL   string        // crt.sh endpoint; tests point this at httptest
	UserAgent string        // "qshift/<version>"
	Timeout   time.Duration // per HTTP request
	MaxBytes  int64         // response size cap
	Backoff   time.Duration // wait before the single retry
	Log       io.Writer     // progress lines; nil means silent
	Now       func() time.Time
}

// New returns a Client with safe defaults.
func New(version string, timeout time.Duration) *Client {
	return &Client{
		BaseURL:   DefaultURL,
		UserAgent: "qshift/" + version,
		Timeout:   timeout,
		MaxBytes:  DefaultMaxBytes,
		Backoff:   3 * time.Second,
		Now:       time.Now,
	}
}

// Options control Discover.
type Options struct {
	IncludeExpired bool
	Wildcards      WildcardMode // default WildcardDrop
}

// CapRows is the most rows crt.sh returned for one query in live tests on
// 2026-12-28 (5000 for letsencrypt.org, with and without exclude=expired).
// crt.sh does not document a cap; a reply this size is treated as cut.
const CapRows = 5000

// Name is one hostname seen in certificates.
type Name struct {
	Name      string   `json:"name"`
	Wildcard  bool     `json:"wildcard"`
	FirstSeen string   `json:"first_seen"` // earliest not_before, RFC 3339 UTC
	LastSeen  string   `json:"last_seen"`  // latest not_after, RFC 3339 UTC
	Issuers   []string `json:"issuers"`
	CertCount int      `json:"cert_count"`
}

// Result is the outcome for one domain.
type Result struct {
	Domain    string   `json:"domain"`
	Source    string   `json:"source"`
	QueriedAt string   `json:"queried_at"`
	CertCount int      `json:"cert_count"`
	Issuers   []string `json:"issuers"`
	Names     []Name   `json:"names"`
	// Capped lists the queries whose reply reached CapRows: crt.sh probably
	// cut the list, so names can be missing.
	Capped []string `json:"capped,omitempty"`

	targets []string
}

// Targets returns the sorted hostnames to scan: no wildcards, deduplicated.
func (r *Result) Targets() []string { return append([]string(nil), r.targets...) }

// entry is the part of a crt.sh JSON row that qshift reads.
type entry struct {
	ID         json.Number `json:"id"`
	IssuerName string      `json:"issuer_name"`
	CommonName string      `json:"common_name"`
	NameValue  string      `json:"name_value"`
	NotBefore  string      `json:"not_before"`
	NotAfter   string      `json:"not_after"`
}

// NormalizeDomain lowercases and trims a domain argument and rejects values
// that are not plain DNS names.
func NormalizeDomain(s string) (string, error) {
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	d = strings.TrimPrefix(d, "*.")
	if !validHost(d) || !strings.Contains(d, ".") {
		return "", fmt.Errorf("invalid domain %q", s)
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return "", fmt.Errorf("invalid domain %q: IP address", s)
	}
	return d, nil
}

// Discover queries crt.sh for domain and returns the names found.
func (c *Client) Discover(ctx context.Context, domain string, opt Options) (*Result, error) {
	d, err := NormalizeDomain(domain)
	if err != nil {
		return nil, err
	}
	if opt.Wildcards == "" {
		opt.Wildcards = WildcardDrop
	}
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	var all []entry
	var capped []string
	for _, q := range []string{"%." + d, d} {
		rows, err := c.fetch(ctx, q, !opt.IncludeExpired)
		if err != nil {
			return nil, fmt.Errorf("crt.sh query %q: %w", q, err)
		}
		if c.Log != nil {
			fmt.Fprintf(c.Log, "qshift: crt.sh returned %d certificates for %q\n", len(rows), q)
		}
		if len(rows) >= CapRows {
			capped = append(capped, q)
			if c.Log != nil {
				fmt.Fprintf(c.Log, "qshift: warning: %d is the most crt.sh returns for one query, so the list for %q is probably cut and names can be missing; run discover ct on each subdomain\n", len(rows), q)
			}
		}
		all = append(all, rows...)
	}
	r := build(d, all, now, opt)
	r.Capped = capped
	return r, nil
}

// fetch runs one crt.sh query. With excludeExpired, crt.sh drops expired
// certificates itself: for a large domain it returns a capped list, oldest
// first, which can hold only expired certificates (seen live on 2026-12-28:
// 4797 rows for letsencrypt.org, all expired by 2019).
func (c *Client) fetch(ctx context.Context, q string, excludeExpired bool) ([]entry, error) {
	u, err := url.Parse(c.BaseURL)
	if err != nil {
		return nil, err
	}
	vals := u.Query()
	vals.Set("q", q)
	vals.Set("output", "json")
	if excludeExpired {
		vals.Set("exclude", "expired")
	}
	u.RawQuery = vals.Encode()
	if c.Log != nil {
		fmt.Fprintf(c.Log, "qshift: contacting %s for %q\n", u.Host, q)
	}
	for attempt := 0; ; attempt++ {
		body, status, err := c.get(ctx, u.String())
		if err != nil {
			return nil, err
		}
		if (status == http.StatusTooManyRequests || status >= 500) && attempt == 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(c.Backoff):
			}
			continue
		}
		if status != http.StatusOK {
			return nil, fmt.Errorf("unexpected HTTP status %d", status)
		}
		if len(strings.TrimSpace(string(body))) == 0 {
			return nil, nil
		}
		var rows []entry
		if err := json.Unmarshal(body, &rows); err != nil {
			return nil, fmt.Errorf("malformed JSON: %w", err)
		}
		return rows, nil
	}
}

func (c *Client) get(ctx context.Context, rawURL string) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", c.UserAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := (&http.Client{Timeout: c.Timeout}).Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	limit := c.MaxBytes
	if limit <= 0 {
		limit = DefaultMaxBytes
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, 0, err
	}
	if int64(len(body)) > limit {
		return nil, 0, fmt.Errorf("response larger than %d bytes", limit)
	}
	return body, resp.StatusCode, nil
}

type acc struct {
	wildcard bool
	first    time.Time
	last     time.Time
	issuers  map[string]bool
	certs    map[string]bool
}

func build(domain string, rows []entry, now time.Time, opt Options) *Result {
	names := map[string]*acc{}
	usedCerts := map[string]bool{}
	allIssuers := map[string]bool{}
	for i, e := range rows {
		nb, okB := parseTime(e.NotBefore)
		na, okA := parseTime(e.NotAfter)
		if !okB || !okA {
			continue
		}
		if !opt.IncludeExpired && !na.After(now) {
			continue
		}
		key := e.ID.String()
		if key == "" {
			key = fmt.Sprintf("row-%d", i)
		}
		cands := append(strings.Split(e.NameValue, "\n"), e.CommonName)
		for _, raw := range cands {
			n, wild, ok := cleanName(raw, domain)
			if !ok {
				continue
			}
			a := names[n]
			if a == nil {
				a = &acc{issuers: map[string]bool{}, certs: map[string]bool{}, wildcard: wild}
				names[n] = a
			}
			usedCerts[key] = true
			if a.certs[key] {
				continue
			}
			a.certs[key] = true
			if a.first.IsZero() || nb.Before(a.first) {
				a.first = nb
			}
			if na.After(a.last) {
				a.last = na
			}
			if e.IssuerName != "" {
				a.issuers[e.IssuerName] = true
				allIssuers[e.IssuerName] = true
			}
		}
	}

	res := &Result{
		Domain:    domain,
		Source:    "crt.sh",
		QueriedAt: now.UTC().Format(time.RFC3339),
		CertCount: len(usedCerts),
		Issuers:   sortedKeys(allIssuers),
		Names:     []Name{},
	}
	targetSet := map[string]bool{}
	for n, a := range names {
		res.Names = append(res.Names, Name{
			Name:      n,
			Wildcard:  a.wildcard,
			FirstSeen: a.first.UTC().Format(time.RFC3339),
			LastSeen:  a.last.UTC().Format(time.RFC3339),
			Issuers:   sortedKeys(a.issuers),
			CertCount: len(a.certs),
		})
		switch {
		case !a.wildcard:
			targetSet[n] = true
		case opt.Wildcards == WildcardBase:
			targetSet[strings.TrimPrefix(n, "*.")] = true
		}
	}
	sort.Slice(res.Names, func(i, j int) bool { return res.Names[i].Name < res.Names[j].Name })
	res.targets = sortedKeys(targetSet)
	return res
}

// cleanName lowercases and validates one name. It returns the name (with its
// "*." prefix kept for wildcards), whether it is a wildcard, and whether it
// belongs in the result at all.
func cleanName(raw, domain string) (string, bool, bool) {
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	base, wild := strings.CutPrefix(n, "*.")
	if !validHost(base) {
		return "", false, false
	}
	if _, err := netip.ParseAddr(base); err == nil {
		return "", false, false
	}
	if base != domain && !strings.HasSuffix(base, "."+domain) {
		return "", false, false
	}
	return n, wild, true
}

// validHost accepts letters, digits, '-' and '_' in non-empty dot-separated labels.
func validHost(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 {
			return false
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}

func parseTime(s string) (time.Time, bool) {
	for _, layout := range []string{"2006-01-02T15:04:05.999999999", time.RFC3339Nano, "2006-01-02 15:04:05"} {
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
