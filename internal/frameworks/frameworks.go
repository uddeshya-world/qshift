// Package frameworks loads and validates the regulatory framework files in
// knowledge/frameworks. Each file quotes controls and tags them with the kind
// of evidence that would answer them; `qshift evidence` uses the tags to say
// which pack files support a control, and which controls the pack does not
// cover.
//
// Schema (strict: unknown fields are rejected):
//
//	id: RBI-ITGRCA-2023        # unique, [A-Z0-9-]+
//	issuer: ...
//	title: ...
//	ref: ...
//	issued: 2023-11-07         # YYYY-MM-DD, or YYYY-MM when the document gives only a month
//	status: in-force           # draft | consultation | in-force | guidance
//	url: https://...           # https only
//	checked: 2026-12-27        # YYYY-MM-DD, date the source was read
//	controls:
//	  - id: "para 12.3"        # unique within the framework
//	    quote: "..."           # non-empty
//	    maps_to: [inventory]   # non-empty subset of Tags
package frameworks

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/uddeshya-world/qshift/knowledge"
)

// Evidence tags a control can map to.
const (
	TagInventory     = "inventory"
	TagKeyManagement = "key-management"
	TagTLSConfig     = "tls-config"
	TagCertLifecycle = "certificate-lifecycle"
	TagCryptoAgility = "crypto-agility"
	TagPQC           = "pqc"

	dateLayout = "2006-01-02"
	maxSource  = 4 << 20
)

// Tags lists the valid maps_to values.
var Tags = []string{TagInventory, TagKeyManagement, TagTLSConfig, TagCertLifecycle, TagCryptoAgility, TagPQC}

// Statuses lists the valid status values.
var Statuses = []string{"draft", "consultation", "in-force", "guidance"}

var idPattern = regexp.MustCompile(`^[A-Z0-9-]+$`)

// Control is one quoted requirement.
type Control struct {
	ID     string   `yaml:"id" json:"id"`
	Quote  string   `yaml:"quote" json:"quote"`
	MapsTo []string `yaml:"maps_to" json:"maps_to"`
}

// Framework is one regulatory or standards document.
type Framework struct {
	ID       string    `yaml:"id" json:"id"`
	Issuer   string    `yaml:"issuer" json:"issuer"`
	Title    string    `yaml:"title" json:"title"`
	Ref      string    `yaml:"ref" json:"ref"`
	Issued   string    `yaml:"issued" json:"issued"`
	Status   string    `yaml:"status" json:"status"`
	URL      string    `yaml:"url" json:"url"`
	Checked  string    `yaml:"checked" json:"checked"`
	Controls []Control `yaml:"controls" json:"controls"`
}

// Parse decodes and validates one framework document.
func Parse(data []byte) (Framework, error) {
	var f Framework
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return Framework{}, err
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return Framework{}, errors.New("more than one YAML document")
	}
	if err := f.Validate(); err != nil {
		return Framework{}, err
	}
	return f, nil
}

func contains(set []string, s string) bool {
	for _, x := range set {
		if x == s {
			return true
		}
	}
	return false
}

func checkDate(field, v string) error {
	if _, err := time.Parse(dateLayout, v); err != nil {
		return fmt.Errorf("%s %q: want YYYY-MM-DD", field, v)
	}
	return nil
}

// Validate enforces the schema.
func (f Framework) Validate() error {
	if !idPattern.MatchString(f.ID) {
		return fmt.Errorf("id %q: want uppercase letters, digits and '-'", f.ID)
	}
	for _, r := range []struct{ name, v string }{{"issuer", f.Issuer}, {"title", f.Title}, {"ref", f.Ref}} {
		if strings.TrimSpace(r.v) == "" {
			return fmt.Errorf("%s: %s is required", f.ID, r.name)
		}
	}
	if _, err := time.Parse("2006-01", f.Issued); err != nil {
		// A month alone is allowed: some documents give only "May 2026",
		// and a day would be invented.
		if err := checkDate("issued", f.Issued); err != nil {
			return fmt.Errorf("%s: %w (or YYYY-MM)", f.ID, err)
		}
	}
	if err := checkDate("checked", f.Checked); err != nil {
		return fmt.Errorf("%s: %w", f.ID, err)
	}
	if !contains(Statuses, f.Status) {
		return fmt.Errorf("%s: status %q: want one of %s", f.ID, f.Status, strings.Join(Statuses, ", "))
	}
	u, err := url.Parse(f.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("%s: url %q must be an https URL", f.ID, f.URL)
	}
	if len(f.Controls) == 0 {
		return fmt.Errorf("%s: no controls", f.ID)
	}
	seen := map[string]bool{}
	for i, c := range f.Controls {
		if strings.TrimSpace(c.ID) == "" {
			return fmt.Errorf("%s: control %d has no id", f.ID, i+1)
		}
		// One clause may be quoted more than once; the same clause and
		// quote twice is a copy error.
		key := c.ID + "\x00" + c.Quote
		if seen[key] {
			return fmt.Errorf("%s: duplicate control %q with the same quote", f.ID, c.ID)
		}
		seen[key] = true
		if strings.TrimSpace(c.Quote) == "" {
			return fmt.Errorf("%s: control %q has no quote", f.ID, c.ID)
		}
		if len(c.MapsTo) == 0 {
			return fmt.Errorf("%s: control %q has empty maps_to", f.ID, c.ID)
		}
		for _, t := range c.MapsTo {
			if !contains(Tags, t) {
				return fmt.Errorf("%s: control %q: unknown tag %q (valid: %s)", f.ID, c.ID, t, strings.Join(Tags, ", "))
			}
		}
	}
	return nil
}

// LoadFS reads every *.yaml file directly under dir, ignoring other files,
// and returns the frameworks sorted by ID. Framework IDs must be unique.
func LoadFS(fsys fs.FS, dir string) ([]Framework, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	var out []Framework
	from := map[string]string{}
	for _, e := range entries {
		if e.IsDir() || path.Ext(e.Name()) != ".yaml" {
			continue
		}
		p := path.Join(dir, e.Name())
		data, err := fs.ReadFile(fsys, p)
		if err != nil {
			return nil, err
		}
		if len(data) > maxSource {
			return nil, fmt.Errorf("%s: larger than %d MiB", p, maxSource>>20)
		}
		f, err := Parse(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if prev, dup := from[f.ID]; dup {
			return nil, fmt.Errorf("%s: id %s already defined in %s", p, f.ID, prev)
		}
		from[f.ID] = p
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Embedded loads the frameworks compiled into the binary. It returns an empty
// list when knowledge/frameworks holds no YAML file.
func Embedded() ([]Framework, error) {
	return LoadFS(knowledge.Frameworks, knowledge.FrameworksDir)
}

// IDs returns the IDs of all, in order.
func IDs(all []Framework) []string {
	ids := make([]string, len(all))
	for i, f := range all {
		ids[i] = f.ID
	}
	return ids
}

// Select returns the frameworks named by ids, sorted by ID without
// duplicates. An unknown id is an error that lists the available ids.
func Select(all []Framework, ids []string) ([]Framework, error) {
	byID := map[string]Framework{}
	for _, f := range all {
		byID[f.ID] = f
	}
	var out []Framework
	seen := map[string]bool{}
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" || seen[id] {
			continue
		}
		f, ok := byID[id]
		if !ok {
			avail := "none"
			if len(all) > 0 {
				avail = strings.Join(IDs(all), ", ")
			}
			return nil, fmt.Errorf("unknown framework %q; available: %s", id, avail)
		}
		seen[id] = true
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}
