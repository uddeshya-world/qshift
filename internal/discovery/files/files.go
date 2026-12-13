// Package files inventories cryptographic material (certificates, keys,
// keystores) on disk by content. It never reports key bytes, private
// exponents or passphrases: only algorithm, size, curve and public-key hashes.
package files

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"unicode"

	"github.com/uddeshya-world/qshift/internal/discovery/probe"
	"github.com/uddeshya-world/qshift/internal/discovery/tlsconf"
)

const (
	// MaxFileSize is the largest file that is read; bigger files are skipped.
	MaxFileSize = 10 << 20
	// maxDERSniff bounds blind DER parsing of files with no telling extension.
	maxDERSniff = 64 << 10
)

// Kinds of finding.
const (
	KindCertificate = "certificate"
	KindPrivateKey  = "private-key"
	KindPublicKey   = "public-key"
	KindKeystore    = "keystore"
	KindPEMUnknown  = "pem-unknown"
	KindTLSConfig   = "tls-config"
)

// Container formats.
const (
	FormatPEM     = "pem"
	FormatDER     = "der"
	FormatOpenSSH = "openssh"
	FormatPKCS12  = "pkcs12"
	FormatJKS     = "jks"
	FormatJCEKS   = "jceks"
)

// Skip reasons.
const (
	SkipTooLarge   = "too-large"
	SkipSymlink    = "symlink"
	SkipNotRegular = "not-regular-file"
	SkipUnreadable = "unreadable"
)

// skipDirs are never descended into (unless named explicitly as a root).
var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, "dist": true, "bin": true, ".terraform": true}

// Finding is one piece of cryptographic material found in a file.
type Finding struct {
	Path              string          `json:"path"`
	Line              int             `json:"line"`   // 1-based line of the PEM BEGIN marker; 0 otherwise
	Offset            int             `json:"offset"` // byte offset of the PEM block; 0 otherwise
	Kind              string          `json:"kind"`
	Format            string          `json:"format"`
	PEMType           string          `json:"pemType,omitempty"`
	Algorithm         string          `json:"algorithm,omitempty"`
	KeyBits           int             `json:"keyBits,omitempty"`
	Curve             string          `json:"curve,omitempty"`
	Encrypted         bool            `json:"encrypted"`
	Cipher            string          `json:"cipher,omitempty"`
	QuantumVulnerable bool            `json:"quantumVulnerable"`
	PublicKeySHA256   string          `json:"publicKeySha256,omitempty"` // SHA-256 of SubjectPublicKeyInfo
	Cert              *probe.CertInfo `json:"cert,omitempty"`
	P256CA            bool            `json:"p256CA"`
	P256Root          bool            `json:"p256Root,omitempty"` // self-signed P-256 CA
	Notes             []string        `json:"notes,omitempty"`
	Config            *tlsconf.Info   `json:"config,omitempty"` // kind tls-config only
	Secret            string          `json:"secret,omitempty"` // "namespace/name" of the Kubernetes Secret a certificate is embedded in
}

// HostEntry is a hostname declaration found in a configuration file (data for
// `qshift correlate`, not a finding).
type HostEntry struct {
	Path      string              `json:"path"`
	Line      int                 `json:"line"` // start of the server block / object
	Binding   tlsconf.HostBinding `json:"binding"`
	BlockPath []int               `json:"blockPath,omitempty"`
}

// Skip records a path that was not inspected and why.
type Skip struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
	Detail string `json:"detail,omitempty"`
}

// Summary counts the findings.
type Summary struct {
	FilesScanned      int            `json:"filesScanned"`
	Findings          int            `json:"findings"`
	ByKind            map[string]int `json:"byKind"`
	QuantumVulnerable int            `json:"quantumVulnerable"`
	P256CA            int            `json:"p256CA"`
	ByRule            map[string]int `json:"byRule"` // tls-config findings per rule ID
	UnparsedConfigs   int            `json:"unparsedConfigs"`
	DynamicValues     int            `json:"dynamicValues"` // IaC settings with non-literal values (no finding)
	Skipped           int            `json:"skipped"`
	SkippedByReason   map[string]int `json:"skippedByReason"`
	Unreadable        int            `json:"unreadable"`
}

// Report is the scan result. It carries no timestamp so repeated scans of the
// same tree are byte-identical.
type Report struct {
	Tool     string    `json:"tool"`
	Version  string    `json:"version"`
	Paths    []string  `json:"paths"`
	Summary  Summary   `json:"summary"`
	Findings []Finding `json:"findings"`
	// Hostnames are the names configuration files declare, with the block each
	// belongs to. They are not findings and are not counted in the summary.
	Hostnames []HostEntry `json:"hostnames,omitempty"`
	Skipped   []Skip      `json:"skipped"`
}

// Scan walks the given roots and inventories cryptographic material.
func Scan(ctx context.Context, version string, roots []string) (Report, error) {
	rep := Report{Tool: "qshift scan", Version: version, Paths: append([]string{}, roots...), Findings: []Finding{}, Skipped: []Skip{}}
	seen := map[string]bool{}
	var configs []configFile
	for _, root := range roots {
		root = filepath.Clean(root)
		if _, err := os.Lstat(root); err != nil {
			return rep, err
		}
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if cerr := ctx.Err(); cerr != nil {
				return cerr
			}
			if err != nil {
				rep.Skipped = append(rep.Skipped, Skip{Path: filepath.ToSlash(p), Reason: SkipUnreadable, Detail: shortErr(err)})
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			switch {
			case d.IsDir():
				if p != root && skipDirs[d.Name()] {
					return fs.SkipDir
				}
				return nil
			case d.Type()&fs.ModeSymlink != 0:
				rep.Skipped = append(rep.Skipped, Skip{Path: filepath.ToSlash(p), Reason: SkipSymlink})
				return nil
			case !d.Type().IsRegular():
				rep.Skipped = append(rep.Skipped, Skip{Path: filepath.ToSlash(p), Reason: SkipNotRegular})
				return nil
			}
			if seen[p] {
				return nil
			}
			seen[p] = true
			info, err := d.Info()
			if err != nil {
				rep.Skipped = append(rep.Skipped, Skip{Path: filepath.ToSlash(p), Reason: SkipUnreadable, Detail: shortErr(err)})
				return nil
			}
			if info.Size() > MaxFileSize {
				rep.Skipped = append(rep.Skipped, Skip{Path: filepath.ToSlash(p), Reason: SkipTooLarge,
					Detail: fmt.Sprintf("%d bytes > %d", info.Size(), MaxFileSize)})
				return nil
			}
			data, err := os.ReadFile(p)
			if err != nil {
				rep.Skipped = append(rep.Skipped, Skip{Path: filepath.ToSlash(p), Reason: SkipUnreadable, Detail: shortErr(err)})
				return nil
			}
			rep.Summary.FilesScanned++
			rep.Findings = append(rep.Findings, Inspect(filepath.ToSlash(p), data)...)
			if sw := configSoftware(p); sw != "" {
				configs = append(configs, configFile{path: p, kind: sw})
			}
			return nil
		})
		if err != nil {
			return rep, err
		}
	}
	rep.analyzeConfigs(configs)
	rep.finish()
	return rep, nil
}

func shortErr(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err.Error()
	}
	return err.Error()
}

func (r *Report) finish() {
	sort.SliceStable(r.Findings, func(i, j int) bool {
		a, b := r.Findings[i], r.Findings[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Offset != b.Offset {
			return a.Offset < b.Offset
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return configRule(a) < configRule(b)
	})
	sort.SliceStable(r.Hostnames, func(i, j int) bool {
		a, b := r.Hostnames[i], r.Hostnames[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return strings.Join(a.Binding.Names, ",") < strings.Join(b.Binding.Names, ",")
	})
	sort.SliceStable(r.Skipped, func(i, j int) bool {
		if r.Skipped[i].Path != r.Skipped[j].Path {
			return r.Skipped[i].Path < r.Skipped[j].Path
		}
		return r.Skipped[i].Reason < r.Skipped[j].Reason
	})
	s := &r.Summary
	s.Findings = len(r.Findings)
	s.ByKind = map[string]int{}
	s.ByRule = map[string]int{}
	s.SkippedByReason = map[string]int{}
	for _, f := range r.Findings {
		s.ByKind[f.Kind]++
		if f.Config != nil {
			s.ByRule[f.Config.RuleID]++
		}
		if f.QuantumVulnerable {
			s.QuantumVulnerable++
		}
		if f.P256CA {
			s.P256CA++
		}
	}
	for _, k := range r.Skipped {
		s.SkippedByReason[k.Reason]++
		if k.Reason == SkipUnreadable {
			s.Unreadable++
		}
	}
	s.Skipped = len(r.Skipped)
}

// Exit codes, mirroring probe: 0 nothing to act on, 1 runtime error (a path
// could not be read), 2 actionable finding (a P-256 CA certificate).
const (
	ExitOK         = probe.ExitOK
	ExitError      = probe.ExitError
	ExitActionable = probe.ExitNonCompliant
)

// ExitCode maps the report to the CLI contract: 2 beats 1 beats 0.
func (r Report) ExitCode() int {
	switch {
	case r.Summary.P256CA > 0:
		return ExitActionable
	case r.Summary.Unreadable > 0:
		return ExitError
	}
	return ExitOK
}

// WriteJSON writes the report as indented JSON.
func (r Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteText writes a sorted table followed by a summary.
func (r Report) WriteText(w io.Writer) error {
	if len(r.Findings) > 0 {
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "LOCATION\tKIND\tFORMAT\tALGORITHM\tENCRYPTED\tPQ-VULNERABLE\tFLAGS")
		for _, f := range r.Findings {
			loc := termSafe(f.Path)
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", loc, f.Line)
			}
			var flags []string
			if c := f.Config; c != nil {
				// Config fields come from untrusted files; they were sanitized when built.
				fmt.Fprintf(tw, "%s\t%s\t%s\t-\t-\t-\t%s %s %s=%s\n", loc, f.Kind, f.Format, c.RuleID, c.Severity, c.Directive, c.Value)
				continue
			}
			if f.P256CA {
				flags = append(flags, "P256-CA")
			}
			if f.P256Root {
				flags = append(flags, "P256-ROOT")
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%t\t%t\t%s\n", loc, f.Kind, f.Format, f.Algorithm, f.Encrypted, f.QuantumVulnerable, strings.Join(flags, ","))
		}
		if err := tw.Flush(); err != nil {
			return err
		}
		fmt.Fprintln(w)
	}
	s := r.Summary
	fmt.Fprintf(w, "scanned %d files: %d findings\n", s.FilesScanned, s.Findings)
	kinds := make([]string, 0, len(s.ByKind))
	for k := range s.ByKind {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		fmt.Fprintf(w, "  %-12s %d\n", k, s.ByKind[k])
	}
	fmt.Fprintf(w, "quantum-vulnerable: %d\n", s.QuantumVulnerable)
	fmt.Fprintf(w, "P-256 CA certificates: %d\n", s.P256CA)
	if s.UnparsedConfigs > 0 {
		fmt.Fprintf(w, "unparsed configs (templates, syntax errors): %d\n", s.UnparsedConfigs)
	}
	if s.DynamicValues > 0 {
		fmt.Fprintf(w, "dynamic IaC values (not resolved, no finding): %d\n", s.DynamicValues)
	}
	rules := make([]string, 0, len(s.ByRule))
	for k := range s.ByRule {
		rules = append(rules, k)
	}
	sort.Strings(rules)
	for _, k := range rules {
		fmt.Fprintf(w, "  config %-26s %d\n", k, s.ByRule[k])
	}
	fmt.Fprintf(w, "skipped: %d", s.Skipped)
	reasons := make([]string, 0, len(s.SkippedByReason))
	for k := range s.SkippedByReason {
		reasons = append(reasons, k)
	}
	sort.Strings(reasons)
	for i, k := range reasons {
		sep := ", "
		if i == 0 {
			sep = " ("
		}
		fmt.Fprintf(w, "%s%s %d", sep, k, s.SkippedByReason[k])
	}
	if len(reasons) > 0 {
		fmt.Fprint(w, ")")
	}
	_, err := fmt.Fprintln(w)
	return err
}

// termSafe quotes s when it holds control or non-printable characters, so a
// crafted file name cannot inject terminal escape sequences into the table.
func termSafe(s string) string {
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return strconv.Quote(s)
		}
	}
	return s
}
