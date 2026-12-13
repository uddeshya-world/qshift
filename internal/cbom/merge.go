package cbom

import (
	"sort"

	"github.com/uddeshya-world/qshift/internal/discovery/files"
	"github.com/uddeshya-world/qshift/internal/discovery/probe"
	"github.com/uddeshya-world/qshift/internal/reachability"
)

// Annotation is what `qshift correlate` learned about one scan-derived
// component, keyed by bom-ref.
type Annotation struct {
	Reachability reachability.Reachability
	// Correlations are "<match> <host:port>" strings, e.g.
	// "cert-sha256 api.example.com:443".
	Correlations []string
}

// FromCorrelation merges the probe and scan CBOMs into one document.
// Components are deduplicated by bom-ref (certificate refs are content
// hashes, so a probed certificate and the same file on disk are one
// component carrying both the endpoint relationship and the file evidence).
// Every component with scan evidence gets qshift:reachability (UNKNOWN unless
// ann says otherwise) and one qshift:correlation property per correlation.
// The timestamp is the probe report's, so output depends only on the inputs.
func FromCorrelation(pr probe.Report, sr files.Report, ann map[string]Annotation) BOM {
	pb := FromProbe(pr)
	sb := FromScan(sr, pr.GeneratedAt)

	byRef := map[string]*Component{}
	var order []string
	add := func(c Component) {
		if ex, ok := byRef[c.BOMRef]; ok {
			ex.Properties = mergeProps(ex.Properties, c.Properties)
			if c.Evidence != nil {
				if ex.Evidence == nil {
					ex.Evidence = &Evidence{}
				}
				ex.Evidence.Occurrences = mergeOcc(ex.Evidence.Occurrences, c.Evidence.Occurrences)
			}
			return
		}
		cc := c
		byRef[c.BOMRef] = &cc
		order = append(order, c.BOMRef)
	}
	for _, c := range pb.Components {
		add(c)
	}
	for _, c := range sb.Components {
		add(c)
	}

	scanEvidence := map[string]bool{}
	for _, c := range sb.Components {
		if c.Evidence != nil {
			scanEvidence[c.BOMRef] = true
		}
	}
	for ref := range scanEvidence {
		a, ok := ann[ref]
		r := reachability.Unknown
		if ok && a.Reachability.Valid() {
			r = a.Reachability
		}
		c := byRef[ref]
		c.Properties = mergeProps(c.Properties, []Property{{"qshift:reachability", string(r)}})
		for _, corr := range a.Correlations {
			c.Properties = mergeProps(c.Properties, []Property{{"qshift:correlation", corr}})
		}
	}

	sort.Strings(order)
	out := BOM{
		BOMFormat:   "CycloneDX",
		SpecVersion: SpecVersion,
		Version:     1,
		Metadata: Metadata{
			Timestamp: pb.Metadata.Timestamp,
			Tools:     pb.Metadata.Tools,
		},
	}
	props := []Property{{"qshift:source", "correlate"}}
	for _, p := range pb.Metadata.Properties {
		if p.Name != "qshift:source" {
			props = append(props, p)
		}
	}
	for _, p := range sb.Metadata.Properties {
		if p.Name != "qshift:source" {
			props = append(props, Property{"qshift:scan:" + p.Name[len("qshift:"):], p.Value})
		}
	}
	out.Metadata.Properties = props
	for _, ref := range order {
		out.Components = append(out.Components, *byRef[ref])
	}
	if out.Components == nil {
		out.Components = []Component{}
	}

	deps := map[string]map[string]bool{}
	for _, list := range [][]Dependency{pb.Dependencies, sb.Dependencies} {
		for _, d := range list {
			if deps[d.Ref] == nil {
				deps[d.Ref] = map[string]bool{}
			}
			for _, t := range d.DependsOn {
				deps[d.Ref][t] = true
			}
		}
	}
	froms := make([]string, 0, len(deps))
	for f := range deps {
		froms = append(froms, f)
	}
	sort.Strings(froms)
	for _, f := range froms {
		out.Dependencies = append(out.Dependencies, Dependency{Ref: f, DependsOn: sortedKeys(deps[f])})
	}
	return out
}

// mergeProps unions two property lists (by name and value) and sorts them by
// name then value.
func mergeProps(a, b []Property) []Property {
	seen := map[Property]bool{}
	var out []Property
	for _, list := range [][]Property{a, b} {
		for _, p := range list {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Value < out[j].Value
	})
	return out
}

func mergeOcc(a, b []Occurrence) []Occurrence {
	seen := map[Occurrence]bool{}
	var out []Occurrence
	for _, list := range [][]Occurrence{a, b} {
		for _, o := range list {
			if !seen[o] {
				seen[o] = true
				out = append(out, o)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Location != out[j].Location {
			return out[i].Location < out[j].Location
		}
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		return out[i].Offset < out[j].Offset
	})
	return out
}
