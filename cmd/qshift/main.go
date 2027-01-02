// Command qshift is the Q-Shift post-quantum migration CLI.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/uddeshya-world/qshift/internal/cbom"
	"github.com/uddeshya-world/qshift/internal/correlate"
	"github.com/uddeshya-world/qshift/internal/deadlines"
	"github.com/uddeshya-world/qshift/internal/discovery/files"
	"github.com/uddeshya-world/qshift/internal/discovery/probe"
	"github.com/uddeshya-world/qshift/internal/planner"
	"github.com/uddeshya-world/qshift/internal/report"
	"github.com/uddeshya-world/qshift/internal/sarif"
	"github.com/uddeshya-world/qshift/internal/truststore"
)

var version = "v0.0.0-dev"

// exitError carries a process exit code out of a cobra command.
type exitError struct{ code int }

func (e exitError) Error() string { return fmt.Sprintf("exit %d", e.code) }

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	err := newRoot().ExecuteContext(ctx)
	stop()
	var ee exitError
	switch {
	case errors.As(err, &ee):
		os.Exit(ee.code)
	case err != nil:
		fmt.Fprintln(os.Stderr, "qshift:", err)
		os.Exit(probe.ExitError)
	}
}

func newRoot() *cobra.Command {
	root := &cobra.Command{
		Use:           "qshift",
		Short:         "Post-quantum cryptography migration CLI",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(newProbeCmd(), newAudit2027Cmd(), newScanCmd(), newCorrelateCmd(), newPlanCmd(), newDiscoverCmd(), newDiffCmd(), newEvidenceCmd(), newVersionCmd())
	return root
}

// probeFlags are shared by probe and audit-2027.
type probeFlags struct {
	hostsFile   string
	timeout     time.Duration
	concurrency int
	rootsFile   string
	trustStore  string
	quiet       bool
	publicOnly  bool
}

func (f *probeFlags) register(cmd *cobra.Command, hostsFlag, hostsHelp string) {
	cmd.Flags().StringVar(&f.hostsFile, hostsFlag, "", hostsHelp)
	cmd.Flags().DurationVar(&f.timeout, "timeout", 10*time.Second, "per-handshake timeout")
	cmd.Flags().IntVar(&f.concurrency, "concurrency", 16, "endpoints probed in parallel")
	cmd.Flags().StringVar(&f.trustStore, "trust-store", "chrome", "anchors for chain verification: chrome (embedded Chrome Root Store) or system (OS store)")
	cmd.Flags().StringVar(&f.rootsFile, "roots", "", "PEM bundle to use instead of --trust-store (e.g. private PKI)")
	cmd.Flags().BoolVarP(&f.quiet, "quiet", "q", false, "no progress logging on stderr")
	cmd.Flags().BoolVar(&f.publicOnly, "public-only", false, "refuse to connect to private, loopback and other non-public addresses, checked after the DNS lookup")
}

func (f *probeFlags) run(cmd *cobra.Command, args []string) (probe.Report, error) {
	log := slog.New(slog.NewJSONHandler(cmd.ErrOrStderr(), &slog.HandlerOptions{Level: slog.LevelInfo}))
	if f.quiet {
		log = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}

	raw := append([]string(nil), args...)
	targets, err := probe.NormalizeTargets(raw)
	if err != nil {
		return probe.Report{}, err
	}
	if f.hostsFile != "" {
		fh, err := os.Open(f.hostsFile)
		if err != nil {
			return probe.Report{}, err
		}
		fromFile, err := probe.ReadTargets(fh)
		_ = fh.Close()
		if err != nil {
			return probe.Report{}, fmt.Errorf("%s: %w", f.hostsFile, err)
		}
		var all []string
		for _, t := range append(targets, fromFile...) {
			all = append(all, t.String())
		}
		if targets, err = probe.NormalizeTargets(all); err != nil {
			return probe.Report{}, err
		}
	}
	if len(targets) == 0 {
		return probe.Report{}, errors.New("no targets: pass host[:port] arguments or a targets file")
	}

	opts := probe.Options{Timeout: f.timeout, PublicOnly: f.publicOnly}
	var trust string
	switch f.trustStore {
	case "chrome":
		pool, info, err := truststore.Chrome()
		if err != nil {
			return probe.Report{}, err
		}
		limits, err := truststore.ChromeConstraints()
		if err != nil {
			return probe.Report{}, err
		}
		opts.Roots, opts.AnchorLimits, trust = pool, limits, info.String()
	case "system":
		trust = "system (" + runtime.GOOS + ")"
	default:
		return probe.Report{}, fmt.Errorf("--trust-store must be chrome or system, got %q", f.trustStore)
	}
	if f.rootsFile != "" {
		pem, err := os.ReadFile(f.rootsFile)
		if err != nil {
			return probe.Report{}, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return probe.Report{}, fmt.Errorf("%s: no PEM certificates found", f.rootsFile)
		}
		opts.Roots, opts.AnchorLimits = pool, nil
		trust = "custom bundle " + f.rootsFile
	}

	log.Info("probing", "targets", len(targets), "concurrency", f.concurrency)
	start := time.Now()
	results := probe.ProbeAll(cmd.Context(), targets, opts, f.concurrency)
	for _, r := range results {
		if r.Error != "" {
			log.Warn("probe failed", "target", r.Target, "error", r.Error)
		}
	}
	rep := probe.NewReport(version, trust, start, deadlines.ChromeP256CADistrust, results)
	log.Info("done", "elapsed", time.Since(start).Round(time.Millisecond).String(),
		"fail", rep.Summary.Mar2027Fail, "warn", rep.Summary.Mar2027Warn, "hybrid", rep.Summary.HybridSupported)
	return rep, nil
}

func newProbeCmd() *cobra.Command {
	var (
		pf         probeFlags
		out        string
		mar2027    bool
		pqcHybrid  bool
		strictWarn bool
	)
	var extra extraOutputs
	cmd := &cobra.Command{
		Use:   "probe [host[:port] ...]",
		Short: "Probe TLS endpoints for hybrid PQC support and the March 2027 Chrome P-256 CA cutoff",
		Long: `Completes standard TLS handshakes against each endpoint and reports:
  - negotiated version, cipher suite and key-exchange group
  - support for X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024
  - whether a post-quantum ClientHello breaks a handshake that works classically
  - ClientHello size on the wire
  - whether the chain relies on an ECDSA P-256 CA key (Chrome distrust 2027-03-15)

Exit codes: 0 compliant, 1 a target could not be probed, 2 non-compliant.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			rep, err := pf.run(cmd, args)
			if err != nil {
				return err
			}
			if err := writeTo(out, cmd.OutOrStdout(), rep.WriteJSON); err != nil {
				return err
			}
			if err := extra.write(cmd, rep); err != nil {
				return err
			}
			g := probe.Gate{Mar2027: mar2027, StrictWarn: strictWarn, PQCHybrid: pqcHybrid}
			if code := g.ExitCode(rep.Results); code != 0 {
				return exitError{code}
			}
			return nil
		},
	}
	pf.register(cmd, "hosts-file", "file with one host[:port] or https:// URL per line")
	cmd.Flags().StringVarP(&out, "out", "o", "-", "write probe.json here (- for stdout)")
	cmd.Flags().BoolVar(&mar2027, "check-mar2027", true, "exit 2 if Chrome will reject the chain on 2027-03-15")
	cmd.Flags().BoolVar(&strictWarn, "strict", false, "with --check-mar2027, also exit 2 on WARN")
	cmd.Flags().BoolVar(&pqcHybrid, "check-pqc-hybrid", true, "exit 2 if no hybrid PQC group is accepted or the PQ ClientHello breaks the handshake")
	cmd.Flags().StringVar(&extra.cbom, "cbom", "", "also write a CycloneDX 1.7 CBOM here")
	cmd.Flags().StringVar(&extra.html, "html", "", "also write the HTML scorecard here")
	cmd.Flags().StringVar(&extra.md, "md", "", "also write a Markdown summary (worst 20 endpoints) here (- for stdout)")
	return cmd
}

func newAudit2027Cmd() *cobra.Command {
	var (
		pf      probeFlags
		out     string
		jsonOut string
		extra   extraOutputs
	)
	cmd := &cobra.Command{
		Use:   "audit-2027 [domain ...]",
		Short: "One-command March 2027 readiness scorecard (HTML) for a list of domains",
		Long: `Probes every domain and writes a self-contained HTML scorecard covering the
Chrome ECDSA P-256 CA distrust (2027-03-15) and hybrid post-quantum key
exchange support. The page has no external assets and no JavaScript.

Exit codes: 0 no endpoint fails the cutoff, 1 a target could not be probed,
2 at least one endpoint will be rejected by Chrome.`,
		Example: `  qshift audit-2027 --domains domains.txt
  qshift audit-2027 example.com api.example.com -o scorecard.html --json probe.json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			rep, err := pf.run(cmd, args)
			if err != nil {
				return err
			}
			if jsonOut != "" {
				if err := writeTo(jsonOut, cmd.OutOrStdout(), rep.WriteJSON); err != nil {
					return err
				}
			}
			if err := extra.write(cmd, rep); err != nil {
				return err
			}
			if err := writeTo(out, cmd.OutOrStdout(), func(w io.Writer) error { return report.WriteScorecard(w, rep) }); err != nil {
				return err
			}
			if out != "-" && !pf.quiet {
				fmt.Fprintf(cmd.ErrOrStderr(), "%s\nscorecard: %s\n", report.NewScorecard(rep).Headline, out)
			}
			g := probe.Gate{Mar2027: true}
			if code := g.ExitCode(rep.Results); code != 0 {
				return exitError{code}
			}
			return nil
		},
	}
	pf.register(cmd, "domains", "file with one domain, host:port or https:// URL per line")
	cmd.Flags().StringVarP(&out, "out", "o", "qshift-2027-scorecard.html", "write the HTML scorecard here (- for stdout); alias --html")
	cmd.Flags().StringVar(&jsonOut, "json", "", "also write probe.json here")
	cmd.Flags().StringVar(&extra.cbom, "cbom", "", "also write a CycloneDX 1.7 CBOM here")
	cmd.Flags().StringVar(&extra.md, "md", "", "also write a Markdown summary (worst 20 endpoints) here (- for stdout)")
	cmd.Flags().StringVar(&extra.csv, "csv", "", "also write one CSV row per endpoint here (- for stdout)")
	cmd.Flags().SetNormalizeFunc(func(_ *pflag.FlagSet, name string) pflag.NormalizedName {
		if name == "html" {
			name = "out"
		}
		return pflag.NormalizedName(name)
	})
	return cmd
}

// extraOutputs are optional side outputs shared by probe and audit-2027.
type extraOutputs struct{ cbom, html, md, csv string }

func (e extraOutputs) write(cmd *cobra.Command, rep probe.Report) error {
	if e.cbom != "" {
		if err := writeTo(e.cbom, cmd.OutOrStdout(), cbom.FromProbe(rep).WriteJSON); err != nil {
			return err
		}
	}
	if e.html != "" {
		if err := writeTo(e.html, cmd.OutOrStdout(), func(w io.Writer) error { return report.WriteScorecard(w, rep) }); err != nil {
			return err
		}
	}
	if e.md != "" {
		if err := writeTo(e.md, cmd.OutOrStdout(), func(w io.Writer) error { return report.WriteMarkdown(w, rep) }); err != nil {
			return err
		}
	}
	if e.csv != "" {
		if err := writeTo(e.csv, cmd.OutOrStdout(), func(w io.Writer) error { return report.WriteCSV(w, rep) }); err != nil {
			return err
		}
	}
	return nil
}

func newScanCmd() *cobra.Command {
	var (
		asJSON    bool
		cbomPath  string
		sarifPath string
	)
	cmd := &cobra.Command{
		Use:   "scan [path ...]",
		Short: "Inventory certificates, keys and keystores on disk (default path: .)",
		Long: `Walks each path (default ".") and identifies cryptographic material by content:
PEM, DER and OpenSSH certificates and keys, plus PKCS#12 / JKS / JCEKS keystores
(listed only; their contents are not inspected). Reports algorithm, key size,
whether a key is encrypted, whether it is quantum-vulnerable, and ECDSA P-256 CA
certificates (Chrome/Edge distrust 2027-03-15). Key bytes and passphrases are
never printed. Symlinks are not followed; .git, node_modules, vendor, dist and
bin are skipped, as are files over 10 MiB (counted as skipped).

It also reads web-server TLS configuration (*.conf, extensionless files under
sites-available, sites-enabled, conf.d, conf-enabled, and Envoy *.json) and
reports, with file:line, nginx, Apache and Envoy settings that disable TLS 1.3
or pin the key-exchange groups without a hybrid ML-KEM group. Severities:
high, medium, low, info. The analysis is static and per directive: includes are
not followed and inheritance between configuration levels is not resolved.
It additionally reads Terraform (*.tf), Kubernetes and Envoy YAML
(*.yaml, *.yml) and Envoy JSON: AWS ELB/CloudFront/KMS/ACM, GCP SSL policies,
Azure Application Gateway, tls_private_key, ingress-nginx, AWS Load Balancer
Controller annotations, cert-manager and Envoy TLS parameters. Only static
literals are evaluated (variables are counted as dynamic and not reported);
Helm templates and unparsable files are skipped and counted. Certificates in
Kubernetes TLS Secrets are reported like on-disk certificates; Secret keys are
never read.

Exit codes (same convention as probe): 0 nothing to act on, 1 a path could not
be read (runtime error), 2 at least one P-256 CA certificate was found (on disk
or in a Kubernetes TLS Secret). TLS configuration and IaC findings do not
change the exit code.

--sarif FILE also writes the TLS configuration, IaC and P-256 CA findings as
SARIF 2.1.0 for GitHub code scanning (- writes SARIF to stdout instead of the
text or JSON report); the exit code is unchanged.`,
		Example: `  qshift scan
  qshift scan ./deploy /etc/ssl --json
  qshift scan . --cbom cbom.json
  qshift scan . --sarif qshift.sarif`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				args = []string{"."}
			}
			rep, err := files.Scan(cmd.Context(), version, args)
			if err != nil {
				return err
			}
			if sarifPath != "-" {
				if asJSON {
					err = rep.WriteJSON(cmd.OutOrStdout())
				} else {
					err = rep.WriteText(cmd.OutOrStdout())
				}
				if err != nil {
					return err
				}
			}
			if sarifPath != "" {
				if err := writeTo(sarifPath, cmd.OutOrStdout(), sarif.FromScan(rep).WriteJSON); err != nil {
					return err
				}
			}
			if cbomPath != "" {
				doc := cbom.FromScan(rep, time.Now())
				if err := writeTo(cbomPath, cmd.OutOrStdout(), doc.WriteJSON); err != nil {
					return err
				}
			}
			if code := rep.ExitCode(); code != 0 {
				return exitError{code}
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "write the report as JSON on stdout instead of a table")
	cmd.Flags().StringVar(&cbomPath, "cbom", "", "also write a CycloneDX 1.7 CBOM here (- for stdout)")
	cmd.Flags().StringVar(&sarifPath, "sarif", "", "also write SARIF 2.1.0 here for GitHub code scanning (- for stdout)")
	return cmd
}

func newCorrelateCmd() *cobra.Command {
	var (
		probePath, scanPath, cbomPath string
		cbomIn                        []string
		asJSON                        bool
	)
	cmd := &cobra.Command{
		Use:   "correlate --probe probe.json --scan scan.json",
		Short: "Tie live endpoints to the certificates, keys and configuration that serve them",
		Long: `Correlates the endpoints in a probe report (qshift probe -o FILE, or
qshift audit-2027 --json FILE; both write the same document) with the assets in a
scan report (qshift scan --json). Matches are exact and deterministic:

  cert-sha256  high    a served certificate (leaf or any chain certificate) is a
                       scanned certificate, on disk or in a Kubernetes TLS Secret
  spki         high    a served certificate's public key is a scanned key file's,
                       or a different scanned certificate's (a renewal)
  config-cert  high    a server block loads the served certificate: nginx
                       ssl_certificate / Apache SSLCertificateFile resolves to a
                       scanned certificate the endpoint serves, or an Ingress's
                       tls secretName Secret holds it; that block's settings
                       become high. Dynamic or unresolved paths never qualify.
  hostname     medium  the probed host equals a name declared in the scan:
                       certificate DNS SANs, nginx server_name, Apache
                       ServerName/ServerAlias, Kubernetes Ingress hosts, Terraform
                       aws_acm_certificate names. A "*." wildcard covers exactly one
                       label (RFC 6125), never the apex; IP targets never match.

A hostname match also lists the TLS configuration findings in the same nginx
server block, Apache VirtualHost, Ingress object or Terraform resource, and
certificates in the Secret an Ingress names. Settings from an enclosing level of
the same file are listed with an "outer-level" note.

Reachability: a high match makes the scanned asset REACHABLE_PRODUCTION; every
other scanned asset, including hostname-only matches, is UNKNOWN.

--cbom-in FILE (repeatable) adds the source-code crypto findings of a CBOM
written by CBOMkit / PQCA sonar-cryptography (CycloneDX 1.6 or 1.7). They appear
as codeAssets with reachability REACHABLE_STATIC: found in source, never
observed at runtime. No rule ties them to an endpoint, so none is guessed.
"qshift plan" scores them from the correlate JSON.

--cbom writes one CycloneDX 1.7 CBOM merging the probe and scan components (and
the --cbom-in assets, with their source locations as evidence.occurrences),
with qshift:reachability and qshift:correlation properties on scan-derived
components. TLS configuration findings are reported here but not in the CBOM.

Exit codes: 0 done, 1 an input is unreadable or not a probe/scan report.
Whether anything matched does not change the exit code.`,
		Example: `  qshift probe -o probe.json example.com:443 && qshift scan ./deploy --json > scan.json
  qshift correlate --probe probe.json --scan scan.json
  qshift correlate --probe probe.json --scan scan.json --json --cbom cbom.json
  qshift correlate --probe probe.json --scan scan.json --cbom-in code.cbom.json --json > correlated.json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if probePath == "" || scanPath == "" {
				return errors.New("both --probe and --scan are required")
			}
			pr, err := correlate.LoadProbe(probePath)
			if err != nil {
				return err
			}
			sr, err := correlate.LoadScan(scanPath)
			if err != nil {
				return err
			}
			rep := correlate.Correlate(pr, sr)
			code, warns, err := correlate.LoadCode(cbomIn)
			if err != nil {
				return err
			}
			for _, w := range warns {
				fmt.Fprintln(cmd.ErrOrStderr(), "warning:", w)
			}
			rep = correlate.WithCode(rep, code)
			if cbomPath != "-" {
				if asJSON {
					err = rep.WriteJSON(cmd.OutOrStdout())
				} else {
					err = rep.WriteText(cmd.OutOrStdout())
				}
				if err != nil {
					return err
				}
			}
			if cbomPath != "" {
				doc := cbom.AddCode(cbom.FromCorrelation(pr, sr, rep.Annotations()), rep.CodeAssets)
				return writeTo(cbomPath, cmd.OutOrStdout(), doc.WriteJSON)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&probePath, "probe", "", "probe report (qshift probe -o FILE or audit-2027 --json FILE)")
	cmd.Flags().StringVar(&scanPath, "scan", "", "scan report (qshift scan --json)")
	cmd.Flags().StringArrayVar(&cbomIn, "cbom-in", nil, "CBOM from CBOMkit / sonar-cryptography to ingest as code assets (CycloneDX 1.6 or 1.7; repeatable)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "write the correlation report as JSON on stdout instead of a table")
	cmd.Flags().StringVar(&cbomPath, "cbom", "", "write a merged CycloneDX 1.7 CBOM here (- for stdout, which replaces the report)")
	return cmd
}

func newPlanCmd() *cobra.Command {
	var corrPath, probePath, scanPath, ctxPath, jsonPath, htmlPath string
	cmd := &cobra.Command{
		Use:   "plan (--correlate correlated.json | --probe probe.json --scan scan.json)",
		Short: "Prioritise post-quantum migration work from correlated probe and scan results",
		Long: `Scores every probed endpoint and every scanned finding that is quantum-vulnerable,
matches sourced interop rules (knowledge/interop_rules, embedded in the binary),
and groups the work into three tracks:

  immediate  under the Chrome/Edge 2027-03-15 P-256 CA or Windows 2027-02-23 P-256 root cutoff
  near-term  classical key exchange: hybrid TLS is missing (no TLS 1.3, pinned groups, no -PQ- policy)
  long-term  classical signatures and CAs, and dormant assets

Input is either the JSON from "qshift correlate --json" (--correlate), or a probe
report and a scan report (--probe and --scan), which are correlated first.

Score = 0.35*QV + 0.25*Reach + 0.20*Shelf + 0.20*Deadline, 0-100. QV is an
ordered tier: 100 for classical key exchange/KEM, 60 for classical signatures
and CAs. Reach is 100 for REACHABLE_PRODUCTION, 75 REACHABLE_STATIC, 10 UNKNOWN
or DORMANT_LIBRARY. Deadline is 100 under the P-256 cutoffs, else 70 for
anything quantum-vulnerable (NIST IR 8547: deprecated after 2030). Shelf comes
from --context; without a shelf life for an asset the Shelf term is dropped and
the other weights renormalized, never assumed.

--context takes a strict YAML file:

  version: 1
  default: {shelf_life_years: 5}            # optional
  assets:
    - match: {host: "*.example.com"}        # "*." covers one label; or
      shelf_life_years: 10                  # match: {path: "k8s/payments/**"}
      label: payments                       # first matching entry wins

Output is a table on stdout by default; --json and --html write files (use - for
stdout JSON). Output is deterministic and carries no timestamp of its own.

Exit codes: 0 done, 1 an input is missing or invalid. Nothing here is a gate.`,
		Example: `  qshift plan --correlate correlated.json
  qshift plan --probe probe.json --scan scan.json --context business_context.yaml --json plan.json --html plan.html`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var rep correlate.Report
			switch {
			case corrPath != "" && (probePath != "" || scanPath != ""):
				return errors.New("use either --correlate or --probe with --scan, not both")
			case corrPath != "":
				var err error
				if rep, err = correlate.LoadReport(corrPath); err != nil {
					return err
				}
			case probePath != "" && scanPath != "":
				pr, err := correlate.LoadProbe(probePath)
				if err != nil {
					return err
				}
				sr, err := correlate.LoadScan(scanPath)
				if err != nil {
					return err
				}
				rep = correlate.Correlate(pr, sr)
			default:
				return errors.New("give --correlate, or both --probe and --scan")
			}
			var bc *planner.Context
			if ctxPath != "" {
				var err error
				if bc, err = planner.LoadContext(ctxPath); err != nil {
					return err
				}
			}
			eng, err := planner.EmbeddedEngine()
			if err != nil {
				return err
			}
			plan := planner.Build(rep, planner.Options{Version: version, Context: bc, Engine: eng})
			if jsonPath != "-" {
				if err := plan.WriteText(cmd.OutOrStdout()); err != nil {
					return err
				}
			}
			if jsonPath != "" {
				if err := writeTo(jsonPath, cmd.OutOrStdout(), plan.WriteJSON); err != nil {
					return err
				}
			}
			if htmlPath != "" {
				return writeTo(htmlPath, cmd.OutOrStdout(), plan.WriteHTML)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&corrPath, "correlate", "", "correlation report (qshift correlate --json)")
	cmd.Flags().StringVar(&probePath, "probe", "", "probe report, with --scan")
	cmd.Flags().StringVar(&scanPath, "scan", "", "scan report, with --probe")
	cmd.Flags().StringVar(&ctxPath, "context", "", "business context YAML giving shelf lives")
	cmd.Flags().StringVar(&jsonPath, "json", "", "write the plan as JSON here (- for stdout, which replaces the table)")
	cmd.Flags().StringVar(&htmlPath, "html", "", "write a self-contained HTML plan here")
	return cmd
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the qshift version",
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "qshift %s (%s)\n", version, runtime.Version())
		},
	}
}

// writeTo writes via fn to path, or to stdout when path is "-". Files are
// written to a temp name and renamed so a failed run never leaves a partial file.
func writeTo(path string, stdout io.Writer, fn func(io.Writer) error) error {
	if path == "-" {
		return fn(stdout)
	}
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if err := fn(f); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
