package correlate

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode"

	"github.com/uddeshya-world/qshift/internal/discovery/files"
	"github.com/uddeshya-world/qshift/internal/discovery/probe"
)

// MaxInput bounds an input document.
const MaxInput = 256 << 20

func readAll(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxInput+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxInput {
		return nil, fmt.Errorf("%s: larger than %d MiB", path, MaxInput>>20)
	}
	return data, nil
}

// LoadProbe reads a probe.Report as written by `qshift probe --json` or
// `qshift audit-2027 --json` (both write probe.Report).
func LoadProbe(path string) (probe.Report, error) {
	data, err := readAll(path)
	if err != nil {
		return probe.Report{}, err
	}
	return ParseProbe(data)
}

// ParseProbe decodes and validates probe JSON.
func ParseProbe(data []byte) (probe.Report, error) {
	var rep probe.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return rep, fmt.Errorf("probe report: %w", err)
	}
	if rep.Tool != "qshift" || rep.Results == nil {
		return rep, errors.New("probe report: not output of `qshift probe --json` or `qshift audit-2027 --json`")
	}
	return rep, nil
}

// LoadScan reads a files.Report as written by `qshift scan --json`.
func LoadScan(path string) (files.Report, error) {
	data, err := readAll(path)
	if err != nil {
		return files.Report{}, err
	}
	return ParseScan(data)
}

// ParseScan decodes and validates scan JSON.
func ParseScan(data []byte) (files.Report, error) {
	var rep files.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return rep, fmt.Errorf("scan report: %w", err)
	}
	if rep.Tool != "qshift scan" || rep.Findings == nil {
		return rep, errors.New("scan report: not output of `qshift scan --json`")
	}
	return rep, nil
}

// WriteJSON writes the report as indented JSON.
func (r Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// safe quotes s when it holds control or non-printable characters, so crafted
// input cannot inject terminal escape sequences.
func safe(s string) string {
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return strconv.Quote(s)
		}
	}
	return s
}

// WriteText writes a human-readable table.
func (r Report) WriteText(w io.Writer) error {
	var err error
	p := func(format string, a ...any) {
		if err == nil {
			_, err = fmt.Fprintf(w, format, a...)
		}
	}
	s := r.Summary
	p("qshift correlate: %d endpoints, %d scan findings\n", s.Endpoints, s.ScanFindings)
	for _, e := range r.Endpoints {
		head := safe(e.Target)
		if e.Error != "" {
			head += "  probe error: " + safe(e.Error)
		}
		if e.Mar2027 != "" {
			head += "  mar2027=" + e.Mar2027
		}
		if e.HybridSupported != nil {
			head += "  hybrid=" + strconv.FormatBool(*e.HybridSupported)
		}
		p("\n%s\n", head)
		if len(e.Correlations) == 0 {
			p("  (no match in scan)\n")
			continue
		}
		for _, c := range e.Correlations {
			what := c.Kind
			if len(c.Rules) > 0 {
				what += " " + strings.Join(c.Rules, ",")
			}
			if c.Directive != "" {
				what += " " + safe(c.Directive+"="+c.Value)
			}
			if c.Algorithm != "" {
				what += " " + safe(c.Algorithm)
			}
			p("  %-6s %-11s %s:%d  %s  [%s]\n", c.Confidence, c.Match, safe(c.Path), c.Line, what, c.Reachability)
			if c.MatchedName != "" {
				p("         name: %s\n", safe(c.MatchedName))
			}
			if c.ServedAs != "" {
				p("         served as: %s\n", c.ServedAs)
			}
			if c.Via != "" {
				p("         via: %s\n", safe(c.Via))
			}
			for _, n := range c.Notes {
				p("         note: %s\n", safe(n))
			}
		}
	}
	if len(r.Unmatched) > 0 {
		p("\nunmatched scan assets (reachability UNKNOWN): %d\n", len(r.Unmatched))
		for _, a := range r.Unmatched {
			what := a.Kind
			if len(a.Rules) > 0 {
				what += " " + strings.Join(a.Rules, ",")
			}
			if a.Algorithm != "" {
				what += " " + safe(a.Algorithm)
			}
			p("  %s:%d  %s\n", safe(a.Path), a.Line, what)
		}
	}
	if len(r.CodeAssets) > 0 {
		p("\ncode assets from --cbom-in (reachability REACHABLE_STATIC): %d, %d quantum-vulnerable\n", s.CodeAssets, s.CodeAssetsQuantumVulnerable)
		for _, a := range r.CodeAssets {
			what := safe(a.Name)
			if a.Role != "" {
				what += "  " + a.Role
			}
			if a.QuantumVulnerable {
				what += "  quantum-vulnerable"
			}
			where := "(no location)"
			if len(a.Occurrences) > 0 {
				where = safe(a.Occurrences[0].Path) + ":" + strconv.Itoa(a.Occurrences[0].Line)
				if n := len(a.Occurrences) - 1; n > 0 {
					where += " +" + strconv.Itoa(n) + " more"
				}
			}
			p("  %s  %s\n", where, what)
		}
	}
	p("\nendpoints: %d high, %d medium only, %d no match, %d probe errors\n",
		s.EndpointsHigh, s.EndpointsMediumOnly, s.EndpointsNoMatch, s.ProbeErrors)
	p("scan findings: %d high, %d medium only, %d unmatched\n", s.FindingsHigh, s.FindingsMediumOnly, s.FindingsUnmatched)
	return err
}

// LoadReport reads a correlation report written by `qshift correlate --json`.
func LoadReport(path string) (Report, error) {
	data, err := readAll(path)
	if err != nil {
		return Report{}, err
	}
	return ParseReport(data)
}

// ParseReport decodes and validates correlation JSON.
func ParseReport(data []byte) (Report, error) {
	var rep Report
	if err := json.Unmarshal(data, &rep); err != nil {
		return rep, fmt.Errorf("correlation report: %w", err)
	}
	if rep.Tool != "qshift correlate" || rep.Endpoints == nil {
		return rep, errors.New("correlation report: not output of `qshift correlate --json`")
	}
	for _, e := range rep.Endpoints {
		for _, c := range e.Correlations {
			if !c.Reachability.Valid() {
				return rep, fmt.Errorf("correlation report: invalid reachability %q", c.Reachability)
			}
		}
	}
	for _, a := range rep.Unmatched {
		if !a.Reachability.Valid() {
			return rep, fmt.Errorf("correlation report: invalid reachability %q", a.Reachability)
		}
	}
	for _, a := range rep.CodeAssets {
		if !a.Reachability.Valid() {
			return rep, fmt.Errorf("correlation report: invalid reachability %q", a.Reachability)
		}
	}
	return rep, nil
}
