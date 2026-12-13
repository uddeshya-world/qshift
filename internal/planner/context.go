package planner

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/uddeshya-world/qshift/internal/discovery/tlsconf"
)

// maxContextSize bounds a business context file.
const maxContextSize = 1 << 20

// ContextMatch selects assets: a host pattern (endpoints, and findings tied to
// an endpoint by a high-confidence match) or a path pattern (scan findings).
type ContextMatch struct {
	Host string `yaml:"host"`
	Path string `yaml:"path"`
}

// ContextEntry gives matching assets a shelf life.
type ContextEntry struct {
	Match          ContextMatch `yaml:"match"`
	ShelfLifeYears *float64     `yaml:"shelf_life_years"`
	Label          string       `yaml:"label"`
}

// ContextDefault applies to assets no entry matches.
type ContextDefault struct {
	ShelfLifeYears *float64 `yaml:"shelf_life_years"`
}

// Context is the business-context file:
//
//	version: 1
//	default: {shelf_life_years: 5}        # optional
//	assets:
//	  - match: {host: "*.example.com"}    # or {path: "k8s/payments/**"}
//	    shelf_life_years: 10
//	    label: payments
//
// The first matching entry in file order wins.
type Context struct {
	Version int             `yaml:"version"`
	Default *ContextDefault `yaml:"default"`
	Assets  []ContextEntry  `yaml:"assets"`
}

// ParseContext strictly decodes and validates a context document: an unknown
// field, a second document or an invalid pattern is an error.
func ParseContext(data []byte) (*Context, error) {
	if len(data) > maxContextSize {
		return nil, fmt.Errorf("context file larger than %d bytes", maxContextSize)
	}
	var c Context
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("context file is empty")
		}
		return nil, fmt.Errorf("context: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("context: exactly one document is allowed")
	}
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("context: %w", err)
	}
	return &c, nil
}

// LoadContext reads and parses a context file.
func LoadContext(file string) (*Context, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxContextSize+1))
	if err != nil {
		return nil, err
	}
	return ParseContext(data)
}

func validYears(y float64) bool { return !math.IsNaN(y) && !math.IsInf(y, 0) && y >= 0 && y <= 1000 }

func (c *Context) validate() error {
	if c.Version != 1 {
		return fmt.Errorf("version must be 1, got %d", c.Version)
	}
	if c.Default != nil {
		if c.Default.ShelfLifeYears == nil || !validYears(*c.Default.ShelfLifeYears) {
			return errors.New("default needs shelf_life_years between 0 and 1000")
		}
	}
	for i, e := range c.Assets {
		if (e.Match.Host == "") == (e.Match.Path == "") {
			return fmt.Errorf("assets[%d]: match needs exactly one of host or path", i)
		}
		if e.ShelfLifeYears == nil || !validYears(*e.ShelfLifeYears) {
			return fmt.Errorf("assets[%d]: shelf_life_years must be between 0 and 1000", i)
		}
		if e.Match.Host != "" {
			if _, ok := tlsconf.NormalizeHost(e.Match.Host); !ok {
				return fmt.Errorf("assets[%d]: host pattern %q must be a host name or *.host (one label)", i, e.Match.Host)
			}
		}
		if e.Match.Path != "" {
			if err := validatePathPattern(e.Match.Path); err != nil {
				return fmt.Errorf("assets[%d]: path pattern %q: %v", i, e.Match.Path, err)
			}
		}
	}
	return nil
}

func validatePathPattern(p string) error {
	for _, seg := range strings.Split(p, "/") {
		if seg == "**" {
			continue
		}
		if _, err := path.Match(seg, ""); err != nil {
			return err
		}
	}
	return nil
}

// matchSegments matches pattern segments against path segments; "**" matches
// zero or more segments, any other segment is a path.Match pattern.
func matchSegments(pat, segs []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			for len(pat) > 1 && pat[1] == "**" {
				pat = pat[1:]
			}
			if len(pat) == 1 {
				return true
			}
			for i := 0; i <= len(segs); i++ {
				if matchSegments(pat[1:], segs[i:]) {
					return true
				}
			}
			return false
		}
		if len(segs) == 0 {
			return false
		}
		if ok, err := path.Match(pat[0], segs[0]); err != nil || !ok {
			return false
		}
		pat, segs = pat[1:], segs[1:]
	}
	return len(segs) == 0
}

// MatchPath reports whether a glob matches a file path. "*" and "?" match
// within one segment, "**" matches any number of segments. The pattern may
// match the whole path or any trailing part of it, so "k8s/payments/**" also
// matches "/work/repo/k8s/payments/ingress.yaml".
func MatchPath(pattern, p string) bool {
	segs := strings.FieldsFunc(strings.ReplaceAll(p, "\\", "/"), func(r rune) bool { return r == '/' })
	pat := strings.FieldsFunc(pattern, func(r rune) bool { return r == '/' })
	if len(pat) == 0 {
		return false
	}
	for i := 0; i < len(segs); i++ {
		if matchSegments(pat, segs[i:]) {
			return true
		}
	}
	return false
}

// Shelf is the shelf-life lookup result for one asset.
type Shelf struct {
	Provided bool     `json:"provided"`
	Years    *float64 `json:"years,omitempty"`
	Label    string   `json:"label,omitempty"`
	Source   string   `json:"source,omitempty"` // which context entry applied
}

// Lookup finds the shelf life for an asset. First matching entry in file
// order wins, then the default. A nil Context provides nothing.
func (c *Context) Lookup(a *Asset) Shelf {
	if c == nil {
		return Shelf{}
	}
	hosts := a.Hosts
	for i, e := range c.Assets {
		hit := false
		switch {
		case e.Match.Host != "":
			for _, h := range hosts {
				if tlsconf.MatchHost(e.Match.Host, h) {
					hit = true
					break
				}
			}
		case a.Path != "":
			hit = MatchPath(e.Match.Path, a.Path)
		}
		if hit {
			return Shelf{Provided: true, Years: e.ShelfLifeYears, Label: e.Label, Source: fmt.Sprintf("assets[%d]", i)}
		}
	}
	if c.Default != nil {
		return Shelf{Provided: true, Years: c.Default.ShelfLifeYears, Source: "default"}
	}
	return Shelf{}
}
