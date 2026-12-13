package files

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/uddeshya-world/qshift/internal/discovery/tlsconf"
)

// configDirs are directory names under which extensionless files are treated
// as web-server configuration.
var configDirs = map[string]bool{"sites-available": true, "sites-enabled": true, "conf.d": true, "conf-enabled": true}

type configFile struct {
	path string // as walked (OS separators)
	kind string // "conf" (nginx + Apache text) or tlsconf.Envoy (JSON)
}

// configSoftware decides whether a file is a configuration candidate: .conf
// files, extensionless files under well-known config directories, and .json
// files (Envoy). The extension only selects candidates; content decides
// whether anything is reported.
func configSoftware(path string) string {
	switch ext := strings.ToLower(filepath.Ext(path)); ext {
	case ".conf":
		return "conf"
	case ".json":
		return tlsconf.Envoy
	case ".tf":
		return tlsconf.Terraform
	case ".yaml", ".yml":
		return "yaml"
	case "":
		for _, part := range strings.Split(filepath.ToSlash(filepath.Dir(path)), "/") {
			if configDirs[part] {
				return "conf"
			}
		}
	}
	return ""
}

func configRule(f Finding) string {
	if f.Config != nil {
		return f.Config.RuleID + "|" + f.Config.Directive
	}
	return ""
}

// analyzeConfigs runs after every file has been inspected so that certificate
// references can be linked to findings of this scan. It re-reads each
// candidate (bounded by MaxFileSize, as in the walk); it never opens a file
// that the walk did not reach.
func (r *Report) analyzeConfigs(cfgs []configFile) {
	if len(cfgs) == 0 {
		return
	}
	byPath := map[string][]tlsconf.LinkedCert{}
	for _, f := range r.Findings {
		abs, err := filepath.Abs(filepath.FromSlash(f.Path))
		if err != nil {
			continue
		}
		lc := tlsconf.LinkedCert{Path: f.Path, Line: f.Line, Kind: f.Kind, Algorithm: f.Algorithm, P256CA: f.P256CA}
		if f.Cert != nil {
			lc.SHA256 = f.Cert.SHA256
		}
		byPath[abs] = append(byPath[abs], lc)
	}
	for _, c := range cfgs {
		data, err := os.ReadFile(c.path)
		if err != nil || len(data) > MaxFileSize {
			r.Skipped = append(r.Skipped, Skip{Path: filepath.ToSlash(c.path), Reason: SkipUnreadable, Detail: "config re-read failed"})
			continue
		}
		var results []tlsconf.Result
		var hosts []tlsconf.HostResult
		switch c.kind {
		case tlsconf.Envoy:
			results = tlsconf.AnalyzeEnvoy(data)
		case tlsconf.Terraform, "yaml":
			var an tlsconf.Analysis
			if c.kind == tlsconf.Terraform {
				an = tlsconf.AnalyzeTerraform(c.path, data)
			} else {
				an = tlsconf.AnalyzeYAML(data)
			}
			results = an.Results
			hosts = an.Hosts
			r.Summary.DynamicValues += an.Dynamic
			if an.Unparsed {
				r.Summary.UnparsedConfigs++
			}
			r.Findings = append(r.Findings, secretCerts(filepath.ToSlash(c.path), an.Secrets)...)
		default:
			ng, ap := tlsconf.AnalyzeNginxDoc(data), tlsconf.AnalyzeApacheDoc(data)
			results = append(ng.Results, ap.Results...)
			hosts = append(ng.Hosts, ap.Hosts...)
		}
		for _, h := range hosts {
			r.Hostnames = append(r.Hostnames, HostEntry{Path: filepath.ToSlash(c.path), Line: h.Line, Binding: h.Binding, BlockPath: h.BlockPath})
		}
		for _, res := range results {
			info := res.Info
			f := Finding{Path: filepath.ToSlash(c.path), Line: res.Line, Kind: KindTLSConfig, Format: info.Software, Config: &info, Notes: res.Notes}
			if res.RefRaw != "" {
				linkCert(&f, filepath.Dir(c.path), res.RefRaw, byPath)
			}
			r.Findings = append(r.Findings, f)
		}
	}
}

func linkCert(f *Finding, cfgDir, raw string, byPath map[string][]tlsconf.LinkedCert) {
	if strings.Contains(raw, "$") {
		f.Notes = append(f.Notes, "dynamic path, not resolved")
		return
	}
	resolved := raw
	relative := !filepath.IsAbs(raw) && !strings.HasPrefix(raw, "/")
	if relative {
		resolved = filepath.Join(cfgDir, raw)
		f.Notes = append(f.Notes, "relative path resolved against the config file's directory; the server may resolve it against its own prefix instead")
	}
	abs, err := filepath.Abs(filepath.FromSlash(resolved))
	linked := byPath[abs]
	if err != nil || len(linked) == 0 {
		f.Notes = append(f.Notes, "referenced file not in scan roots or not found")
		return
	}
	linked = append([]tlsconf.LinkedCert(nil), linked...)
	sort.SliceStable(linked, func(i, j int) bool {
		if linked[i].Line != linked[j].Line {
			return linked[i].Line < linked[j].Line
		}
		return linked[i].Kind < linked[j].Kind
	})
	f.Config.LinkedCerts = linked
	for _, l := range linked {
		if l.P256CA {
			f.Notes = append(f.Notes, "referenced file holds a P-256 CA certificate (see linked finding)")
			break
		}
	}
}

// secretCerts runs the certificates embedded in Kubernetes TLS Secrets through
// the normal PEM path. Anything that is not a certificate is dropped on the
// spot: a Secret's key material is never reported.
func secretCerts(path string, secrets []tlsconf.SecretCert) []Finding {
	var out []Finding
	for _, sc := range secrets {
		where := sc.Name
		if sc.Namespace != "" {
			where = sc.Namespace + "/" + sc.Name
		}
		for _, f := range inspectPEM(path, sc.PEM) {
			if f.Kind != KindCertificate {
				continue
			}
			f.Line, f.Offset = sc.Line, 0
			f.Notes = append(f.Notes, "embedded in Secret "+tlsconf.Sanitize(where))
			f.Secret = tlsconf.Sanitize(where)
			out = append(out, f)
		}
	}
	return out
}
