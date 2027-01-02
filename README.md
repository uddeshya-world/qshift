# qshift

Post-quantum migration CLI. The current release covers live TLS endpoints:

- **March 2027 check.** Chrome and Microsoft Edge stop trusting chains with an ECDSA P-256 **CA** key on **2027-03-15** ([Chrome Root Program](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o), [Microsoft Trusted Root Program](https://github.com/TrustedRootProgram/Program-Requirements/blob/main/Announcements.md)). Windows removes trust in P-256 **root** certificates earlier, on **2027-02-23**; qshift flags chains whose root is P-256.
- **Chrome root term limits.** Chrome trusts 44 of its 95 roots only for certificates logged in CT on or before a set date. qshift reads the certificate's earliest SCT and reports chains Chrome already rejects, and renewals that will need a different root.
- **Hybrid PQ key exchange.** Which of `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` the endpoint accepts.
- **PQ ClientHello breakage.** Flags endpoints where a classical ClientHello works but the ~1.5 KB post-quantum one fails (middleboxes that mishandle a ClientHello split across TCP segments).

## Install
```sh
brew install --cask uddeshya-world/tap/qshift
docker run --rm ghcr.io/uddeshya-world/qshift audit-2027 -o - example.com > scorecard.html
go install github.com/uddeshya-world/qshift/cmd/qshift@latest
make build                                      # from source → bin/qshift (static, CGO-free; Go ≥ 1.26)
```
Release binaries for macOS, Linux and Windows (amd64/arm64) ship with cosign-signed checksums, SBOMs and build provenance.

## Use
```sh
# HTML scorecard for a list of domains (self-contained, no JS, works offline)
qshift audit-2027 --domains domains.txt --html scorecard.html --json probe.json --cbom cbom.json

# Machine-readable probe for CI
qshift probe api.example.com:443 --hosts-file targets.txt -o probe.json --cbom cbom.json
```
Target files take one `host`, `host:port` or `https://` URL per line. `#` starts a comment.

| Exit code | Meaning |
|---|---|
| 0 | compliant |
| 1 | at least one target could not be probed |
| 2 | non-compliant |

`probe` gates on both checks by default. `--check-mar2027=false` and `--check-pqc-hybrid=false` turn a check off, and `--strict` makes WARN fail too. `audit-2027` gates only on the March 2027 check.

`--public-only` (both commands) refuses private, loopback, link-local and other non-public addresses. The check runs after the DNS lookup, on the address about to be connected to, so a name cannot pass it and then resolve elsewhere. Use it when the target names come from someone else, for example in a hosted service. A refused target is reported as not probed (exit 1).

### Outputs
| Flag | Output |
|---|---|
| `-o` / `--html` | Self-contained HTML scorecard: worst endpoints first, with the fix and renewal cutoff for each |
| `--json` (audit) / `-o` (probe) | `probe.json`: every handshake result, chain, verdict and reason |
| `--md` | Markdown summary: counts by verdict, hybrid support, then the worst 20 endpoints in scorecard order with reason, fix and renewal cutoff. Text that comes from servers is escaped, so it is safe in a GitHub job summary (`>> "$GITHUB_STEP_SUMMARY"`). |
| `--csv` (audit) | One row per endpoint, worst first. Header: `target,verdict,reason,ca_key_types,leaf_not_after,renewal_cutoff,hybrid_groups,pq_clienthello_broken`. `verdict` is `ERROR` when the endpoint could not be probed; lists are `;`-separated; dates are `YYYY-MM-DD`. RFC 4180 quoting; a cell that starts with `=`, `+`, `-`, `@`, tab or CR gets a leading `'` so spreadsheets do not run it as a formula. |
| `--cbom` | CycloneDX **1.7** CBOM: a TLS protocol asset per endpoint, with cipher suite, `tlsGroups`, TLS 1.3 signature scheme and `relatedCryptographicAssets`, plus certificates, public keys and algorithms with OIDs and NIST quantum security levels. Output is sorted for clean diffs and validated in CI against the official 1.7.2 schema. |

### Verdicts (March 2027)
| Verdict | Meaning |
|---|---|
| FAIL | Every trusted path contains a P-256 CA key, and the current certificate is still valid on the cutoff: Chrome will reject the site before the certificate expires. Also used when every path ends at a root whose Chrome term limit the certificate misses: Chrome rejects it today. |
| WARN | A P-256 CA is involved, but the current certificate expires first: its renewal must come from a P-384 or RSA-3072+ CA. Also used when a clean alternative path exists, or when the root's Chrome term limit falls before the certificate expires. |
| PASS | No CA on any trusted path uses P-256. |
| UNKNOWN | The chain does not verify against the trust store (private PKI, misconfiguration). |

Leaf (subscriber) P-256 keys are **not** affected by Chrome's rule; the report says so explicitly. To fix a WARN or FAIL, see [docs/fix-warn.md](docs/fix-warn.md).

For affected chains the report gives a **renewal cutoff**: the cutoff minus the current certificate's lifetime. A same-CA renewal issued on or after that date is still valid on 2027-03-15, so Chrome will reject it. For a 90-day certificate the cutoff is 2026-12-15.

## Scan files for keys and certificates
```sh
qshift scan [path ...] [--json] [--cbom cbom.json] [--sarif qshift.sarif]   # default path: .
```
Identifies certificates, private and public keys (PEM, DER, OpenSSH) and keystores by content, not file name, and reports algorithm, key size, encryption, quantum vulnerability and ECDSA P-256 CA certificates (Chrome/Edge 2027-03-15; self-signed P-256 roots also Windows 2027-02-23). Key bytes are never printed. PKCS#12, JKS and JCEKS files are listed but not opened (parsing them needs a dependency). Symlinks are not followed, `.git`, `node_modules`, `vendor`, `dist` and `bin` are skipped, and files over 10 MiB are counted as skipped. `--cbom` emits certificates and keys with `evidence.occurrences[].location`; keystores are left out.

Exit codes: `0` nothing to act on, `1` a path could not be read, `2` a P-256 CA certificate was found. TLS configuration findings do not change the exit code.

`--sarif FILE` writes the problems (not the plain inventory) as SARIF 2.1.0 for GitHub code scanning: every `TLSCONF-*` and `IAC-*` finding, and every P-256 CA certificate as `QSHIFT-P256-CA-CERT`. Levels: `high` → `error`, `medium` → `warning`, `low` and `info` → `note`; P-256 CA certificates are `error`. Each result has its `file:line` and the rule's vendor documentation as `helpUri`. The output is validated in tests against the official SARIF 2.1.0 schema. `--sarif -` writes SARIF to stdout instead of the table.

`scan` also reads web-server TLS configuration (`*.conf`, extensionless files under `sites-available`, `sites-enabled`, `conf.d` and `conf-enabled`, and Envoy `*.json`; see below for IaC) and reports, with `file:line`, settings that block or weaken hybrid post-quantum key exchange. Each finding carries a rule ID, a severity (`high`: hybrid key exchange impossible; `medium`: hybrid overridden away from the default; `low`: classical weakness; `info`: inventory) and the vendor documentation URL it rests on.

| Rule | Check |
|---|---|
| `TLSCONF-TLS13-DISABLED` (high) | nginx `ssl_protocols` / `proxy_ssl_protocols`, Apache `SSLProtocol` / `SSLProxyProtocol` (effective set from `all`, `+X`, `-X`), Envoy `tls_maximum_protocol_version` below TLS 1.3. The hybrid groups are defined for TLS 1.3. |
| `TLSCONF-LEGACY-PROTOCOL` (low) | SSLv2, SSLv3, TLS 1.0 or TLS 1.1 enabled in the same directives. |
| `TLSCONF-GROUPS-NO-HYBRID` (medium) | A pinned group list with no ML-KEM group, or one that removes it: nginx `ssl_ecdh_curve`, `ssl_conf_command` / `proxy_ssl_conf_command` `Groups`/`Curves`, Apache `SSLOpenSSLConfCmd Groups`/`Curves`, Envoy `ecdh_curves`. `auto` and `DEFAULT` are not pinned. Worded conditionally: the scanner cannot know the linked OpenSSL version. |
| `TLSCONF-CERT-REF` (info) | Certificate files named by `ssl_certificate`, `proxy_ssl_certificate`, `SSLCertificateFile`, `SSLCertificateChainFile` and Envoy `certificate_chain.filename`, linked to the certificate findings of the same scan (SHA-256, algorithm, `p256CA`) when the file is among the scan roots. |

### Infrastructure as code and Kubernetes

`scan` also reads Terraform (`*.tf`), Kubernetes and Envoy YAML (`*.yaml`, `*.yml`, multi-document) and Envoy JSON. Terraform is parsed with HCL (`hclsyntax`) and only static literals are evaluated; a value that is a variable, reference or interpolation is counted as "dynamic" in the summary and yields no finding. Documented provider defaults apply only where the attribute is absent. Findings carry the resource (`resource.<type>.<name>` or `<Kind>/<namespace>/<name>`) as context.

| Source | What is checked |
|---|---|
| AWS ELB (`aws_lb_listener` / `aws_alb_listener` `ssl_policy`, ALB Ingress `alb.ingress.kubernetes.io/ssl-policy`, Service `...aws-load-balancer-ssl-negotiation-policy`) | Policy name against a table taken from the AWS ALB and NLB docs: no TLS 1.3 (`TLSCONF-TLS13-DISABLED`), TLS 1.3 without hybrid post-quantum groups (`TLSCONF-GROUPS-NO-HYBRID`, naming the `-PQ-` variant when the table has one), TLS 1.0/1.1 allowed (`TLSCONF-LEGACY-PROTOCOL`). Other `-PQ-` names count as hybrid; any other unknown name gets one info finding, `TLSCONF-POLICY-UNRECOGNISED`. A Terraform HTTPS/TLS listener with no `ssl_policy` gets the Terraform default `ELBSecurityPolicy-2016-08`; the ALB Ingress and Service defaults apply only when `certificate-arn` / `ssl-cert` is set. Nothing is claimed about resources created outside Terraform. |
| `aws_cloudfront_distribution` | Only `viewer_certificate.minimum_protocol_version` of `SSLv3`, `TLSv1`, `TLSv1_2016`, `TLSv1.1_2016` (legacy). Every CloudFront viewer policy supports TLS 1.3, so `TLSv1.2_*` is never flagged. |
| `google_compute_ssl_policy` | `min_tls_version` TLS_1_0, TLS_1_1 or unset (default TLS_1_0): legacy only, it does not disable TLS 1.3. `post_quantum_key_exchange = "DEFERRED"` withholds X25519MLKEM768. |
| `azurerm_application_gateway` `ssl_policy` (also inside `ssl_profile`) | Predefined `policy_name` table (no TLS 1.3 for the 2015, 2017 and 2017S policies; minimum 1.0/1.1), `disabled_protocols` containing `TLSv1_3`, `min_protocol_version` TLSv1_0/TLSv1_1. Azure documents no post-quantum option. |
| ingress-nginx | ConfigMap keys `ssl-protocols` and `ssl-ecdh-curve` (nginx syntax, `auto` is not pinned) and the Ingress annotation `nginx.ingress.kubernetes.io/proxy-ssl-protocols` (upstream side). |
| `IAC-CLASSICAL-KEY` (info) | `aws_kms_key` classical key specs (naming ML-DSA or ML-KEM by key usage), `aws_acm_certificate` `key_algorithm` (default RSA_2048 for requested certificates; no PQ option documented by ACM), `tls_private_key` (RSA, ECDSA, ED25519; the provider keeps the key unencrypted in state) and cert-manager `Certificate` `spec.privateKey` (an unset algorithm is reported as unknown). |
| Envoy YAML | The same `tls_params` checks as Envoy JSON, for documents with `static_resources`, `dynamic_resources` or an `envoy.extensions.transport_sockets.tls` `@type`. |
| Kubernetes TLS `Secret` | The certificates in `tls.crt` (base64 `data` or `stringData`) become ordinary certificate findings (P-256 CA flag, exit code 2, CBOM). `tls.key` and every other Secret key are never read. |

Helm templates (`{{`) and files that fail to parse are skipped and counted as "unparsed configs" in the summary; this never changes the exit code. `.terraform` directories are not scanned.

Limits: analysis is static and per setting. `include` is not followed, Terraform modules, variables and `for_each` are not evaluated, and inheritance between `http`/`server`/`location` is not resolved, so a finding describes one setting, not the effective configuration. YAML aliases are not followed, and documents deeper than 64 levels or with more than 100 aliases are skipped. `.tf.json` files are not read. The CBOM omits configuration and IaC findings (CycloneDX 1.7 has no exact place for a configured, unobserved protocol or group list) but includes certificates found in Kubernetes Secrets.

## CI: GitHub Action
```yaml
- uses: actions/checkout@v7
- uses: uddeshya-world/qshift@v0.4.0
  with:
    domains-file: domains.txt
    fail-on: fail          # fail | warn | none
```
The Action runs `audit-2027` in the pinned qshift image, adds the Markdown summary to the job summary, writes the HTML scorecard (`html-out`) and sets the outputs `scorecard-path` and `verdict-counts`. It needs a Linux runner with Docker and `jq`. Each Action release runs the qshift image of the same version. [docs/ci.md](docs/ci.md) has a full workflow (push, pull request and weekly schedule) and a `scan` job that uploads SARIF to code scanning.

To run qshift weekly and alert on drift (`qshift diff OLD NEW`, exit 2 on a regression), see [docs/monitoring.md](docs/monitoring.md).

## Correlate endpoints with the files that serve them
```sh
qshift probe -o probe.json example.com:443            # or: qshift audit-2027 --json probe.json ...
qshift scan ./deploy /etc/nginx --json > scan.json
qshift correlate --probe probe.json --scan scan.json [--json] [--cbom merged.json]
```
`probe` and `audit-2027` write the same `probe.Report`, so either feeds `correlate`. Each probed endpoint is matched to the scanned assets that explain it. Matching is exact; nothing is guessed.

| Match | Confidence | Rule |
|---|---|---|
| `cert-sha256` | high | A served certificate (leaf or any chain certificate) has the SHA-256 of a scanned certificate, on disk or in a Kubernetes TLS Secret. |
| `spki` | high | A served certificate's public key (SPKI SHA-256) is that of a scanned key file (private or public), or of a different scanned certificate (a renewal that kept its key). |
| `config-cert` | high | A server block loads the served certificate: nginx `ssl_certificate` or Apache `SSLCertificateFile` resolves (through the scan's `TLSCONF-CERT-REF` link, relative paths against the config's directory) to a scanned certificate the endpoint serves, or an Ingress's `tls.secretName` Secret holds it. Every finding in that block or Ingress, and the cert-ref finding itself, becomes high. No hostname match needed. Dynamic (`$`) and unresolved paths, `proxy_ssl_certificate` and Envoy never qualify. |
| `hostname` | medium | The probed host equals a hostname the scan found: certificate DNS SANs, nginx `server_name` (not `_`, regex or `$` names), Apache `ServerName` / `ServerAlias`, Ingress `rules[].host` and `tls[].hosts`, Terraform `aws_acm_certificate` `domain_name` and `subject_alternative_names` (literals only). Case-insensitive, trailing dot ignored. A `*.` wildcard covers exactly one leftmost label (RFC 6125 6.4.3): not two labels, not the apex. IP targets never match by name. |

A hostname match also lists the TLS configuration findings in the same nginx `server` block, Apache `VirtualHost`, Ingress object or Terraform resource (for example `api.example.com:443` to `k8s/ingress.yaml:7`, `ELBSecurityPolicy-2016-08`). Settings from an enclosing level of the same file (nginx `http`, Apache server config) stay medium and are listed, only alongside a hostname match, with the note `outer-level setting; may be overridden in the block`. An Ingress's `secretName` links the host to the certificate in that Secret when both are in the scan and the namespaces agree. Includes are not followed.

Reachability uses the single enum `REACHABLE_PRODUCTION | REACHABLE_STATIC | DORMANT_LIBRARY | UNKNOWN`. A high match makes the scanned asset `REACHABLE_PRODUCTION`; everything else, including hostname-only matches and unmatched assets, is `UNKNOWN`. `REACHABLE_STATIC` is produced only for code findings ingested with `--cbom-in` (see below); `DORMANT_LIBRARY` is not produced yet.

`--json` prints one entry per endpoint (target, Mar-2027 status, hybrid support, correlations with `path`, `line`, `kind`, `rules`, `match`, `confidence`, `reachability`), the unmatched scan assets and a summary. Output is sorted and carries no timestamp beyond the probe report's own. `--cbom` writes one CycloneDX 1.7 BOM merging the probe and scan components, deduplicated by `bom-ref`; scan-derived components get `qshift:reachability` and one `qshift:correlation` property per matching endpoint (`cert-sha256 api.example.com:443`). Configuration findings stay out of the CBOM. Exit codes: `0` done (matching nothing is not an error), `1` an input is missing or not a probe/scan report.

## Code findings from CBOMkit
qshift does not scan Java, Python or Go source itself. [CBOMkit](https://github.com/cbomkit/cbomkit) and [sonar-cryptography](https://github.com/cbomkit/sonar-cryptography) (PQCA, Apache-2.0) do, and write a CycloneDX CBOM. How to run them is in their documentation; qshift reads the CBOM they produce.
```sh
qshift correlate --probe probe.json --scan scan.json --cbom-in code.cbom.json [--cbom-in other.json] --json > correlated.json
qshift plan --correlate correlated.json
```
`--cbom-in` is repeatable and accepts CycloneDX 1.6 and 1.7. For each algorithm asset qshift keeps the name, primitive, algorithm family, parameter set, curve, OID and security levels exactly as the file states them, plus every `evidence.occurrences` location (file, line, offset); a property the file does not have stays empty. Key size is taken from a related-crypto-material asset that points at the algorithm. Certificates, protocols and unknown asset types are skipped, and a repeated `bom-ref` keeps the first component and prints a warning on stderr.

Classification follows the rules qshift uses for its own assets: RSA, ECDSA, ECDH, DH, DSA, EdDSA and X25519 are quantum-vulnerable; ML-KEM, ML-DSA and SLH-DSA are not; hashes and AES (AES-128 included) are never flagged. The report lists these as `codeAssets` with reachability `REACHABLE_STATIC`: found in source, with no evidence that anything runs. qshift has no rule that ties a source finding to a served endpoint, so none is guessed and `REACHABLE_PRODUCTION` is never set for them.

`qshift plan` scores each quantum-vulnerable code finding per source location with the usual formula: key exchange, KEM and public-key encryption go to the near-term track (QV 100), signatures to the long-term track (QV 60). A JWT/JOSE signature (a JWS algorithm id such as `RS256`, or an occurrence whose API signature names JWT/JOSE) gets ML-DSA as its target ([RFC 9964](https://datatracker.ietf.org/doc/rfc9964/), May 2026), with a reminder to check library support on every issuer and verifier. With `--cbom`, the ingested assets are written into qshift's CycloneDX 1.7 CBOM with `evidence.occurrences`; a value outside the 1.7 enums (a free-text 1.6 curve, the 1.6 family `RSA`) is left out of the CBOM and stays in the JSON.

## Plan the migration
```sh
qshift plan --correlate correlated.json [--context business_context.yaml] [--json plan.json] [--html plan.html]
qshift plan --probe probe.json --scan scan.json ...          # correlates first
```
Scores every probed endpoint and every scanned finding that is quantum-vulnerable, matches sourced interop rules and sorts the work into three tracks: **immediate** (under the 2027 P-256 CA or root cutoffs), **near-term** (classical key exchange: no TLS 1.3, pinned groups, no `-PQ-` policy) and **long-term** (classical signatures and CAs, dormant assets). Each asset carries its score, the component values and a reason for each, the endpoints that evidence it (`path:line` to endpoint), the matched interop rules with mitigation and sources, and one recommended action from a fixed table. Where no viable post-quantum replacement exists (X.509 web PKI signatures) the action says "agility wrapper only". Findings that are not scored (legacy protocols, certificate references, unreachable endpoints) are listed in an appendix. The default output is a table; `--json` and `--html` write files (`--json -` prints only the JSON). Exit codes: `0` done, `1` an input is missing or invalid. There is no gate.

`Score = 0.35*QV + 0.25*Reach + 0.20*Shelf + 0.20*Deadline`, rounded half away from zero to 0-100.
- **QV** is an ordered tier, first match wins: 100 for classical key exchange or KEM (an endpoint with no hybrid group, `TLSCONF-TLS13-DISABLED`, `TLSCONF-GROUPS-NO-HYBRID`, a KMS key used for `ENCRYPT_DECRYPT` or `KEY_AGREEMENT`, which is also the default when `key_usage` is unset); 60 for classical signatures and CAs (certificates and keys, a probed chain, ACM, `tls_private_key`, cert-manager, KMS `SIGN_VERIFY`); otherwise the asset is not scored. AES-128 is informational only.
- **Reach**: `REACHABLE_PRODUCTION` 100, `REACHABLE_STATIC` 75, `UNKNOWN` 10, `DORMANT_LIBRARY` 10 (one table in `internal/planner/hndl_scorer.go`).
- **Deadline**: 100 for assets under the Chrome/Edge 2027-03-15 or Windows 2027-02-23 P-256 cutoffs (endpoint Mar-2027 FAIL or WARN, a P-256 CA or root certificate, a certificate served on such a chain); 70 for every other quantum-vulnerable asset (NIST IR 8547: deprecated after 2030). The 40 tier ("disallowed after 2035 only") exists in the table but nothing maps to it: the final IR 8547 deprecates every such algorithm after 2030 as well.
- **Shelf** comes from `--context`: at least 10 years 100, 3 to under 10 years 50, 1 to under 3 years 25, under 1 year 10. The blueprint gives more than 10, 3 to 10 and under 1; the 1-to-3-year band is our interpolation. With no context, or no matching entry and no default, the Shelf term is dropped and the other weights are divided by 0.80. A shelf life is never assumed, and each asset says whether it had one.

`--context` is strict YAML (unknown fields are an error, exit 1):
```yaml
version: 1
default: {shelf_life_years: 5}            # optional
assets:
  - match: {host: "*.example.com"}        # "*." covers exactly one label; or {path: "k8s/payments/**"}
    shelf_life_years: 10
    label: payments
```
The first matching entry in file order wins. Host patterns match endpoints, and findings tied to an endpoint by a high-confidence match; path patterns use `*`/`?` within a segment and `**` across segments, and may match any trailing part of the path.

Interop rules are YAML files in `knowledge/interop_rules/`, embedded in the binary. Each has a severity, a matcher over signals qshift already produces (scan rule IDs with software, directive and value conditions, probe fields, P-256 flags), a failure mode, mitigations, at least one https source with its checked date, and `verified_by` (`harness`, `vendor` or `field`). The loader rejects unknown fields; a test rejects any rule without sources, without `verified_by`, with a duplicate id, or that cannot fire. The plan lists the rule IDs, titles, mitigations and sources of every rule that matched an asset. Limitation: a groups list that contains `DEFAULT` but is not flagged by the scanner (for example `DEFAULT:secp384r1`) produces no finding, so CVE-2026-2673 is reported only when the scanner already flagged the list.

## Find your hostnames from CT logs
```sh
qshift discover ct example.com -o targets.txt
qshift audit-2027 --domains targets.txt --html scorecard.html
```
Certificate Transparency logs are public lists of every certificate issued. `discover ct` asks [crt.sh](https://crt.sh) which hostnames under your domain have a certificate, and writes them one per line. It contacts crt.sh only, prints that host to stderr, and sends the User-Agent `qshift/<version>` and nothing else.

- By default only certificates that are still valid count. Use `--include-expired` to add old ones.
- Wildcard names (`*.example.com`) are not hosts, so they stay out of the targets file. `--wildcards=base` adds their base name (`example.com`).
- Names outside the domain and IP addresses are dropped. The list is sorted and has no duplicates.
- `--json FILE` writes the same data with first and last dates and issuers per name, including wildcards.
- `--timeout` sets the time for each request (default 30s). A 429 or 5xx reply is tried once more.
- No names found: nothing is printed to stdout, a note goes to stderr, and the exit code is 0. Errors exit 1.

CT shows names that have certificates. It does not show that a host is up, and it can miss hosts without public certificates.
For a large domain crt.sh returns a capped list (about 5,000 certificates in tests on 28 Dec 2026), so names can be missing. qshift prints the count crt.sh returned for each query to stderr. A reply of 5,000 or more gets a warning, and `--json` lists that query under `capped`. Then run `discover ct` again on each subdomain.

## Evidence pack for auditors

`qshift evidence` assembles existing outputs into one directory (and optionally a zip) you can hand to an auditor:

```sh
qshift audit-2027 --domains domains.txt --json probe.json
qshift scan ./deploy --json > scan.json
qshift evidence --probe probe.json --scan scan.json --out pack --zip pack.zip --org "Example Bank"
qshift evidence verify pack        # exit 0 ok, 2 a file changed, 1 error
```

The pack holds `cbom.json` (CycloneDX 1.7), the scorecard as HTML, Markdown and CSV, `plan.json` and `plan.html` (with `--correlate`, or `--probe` and `--scan`), byte-for-byte copies of the inputs in `inputs/`, a plain-text `README.txt` cover (input hashes, trust store, deadlines with sources, verdict counts, and what the pack does not show) and `MANIFEST.sha256`. `--out` must not exist or must be empty. At least `--probe` or `--scan` is required.

`--framework ID[,ID]` adds `frameworks.md`: each control's quoted text and the pack files that hold evidence for it. A control the pack has no evidence for is marked "not covered by this pack"; the mapping points to evidence and does not state compliance. Unknown IDs list the available ones. The embedded frameworks (RBI, SEBI, IRDAI, IFSCA, CERT-In, DST, CCA, TEC) and their status, draft or in force, are described in [docs/india-regulators.md](docs/india-regulators.md). Only `README.txt` carries the generation time; set `SOURCE_DATE_EPOCH` for a reproducible pack. The manifest detects changes but is not a signature.

## Limitations
- Paths are verified against an embedded copy of the **Chrome Root Store** by default (`--trust-store chrome`; refresh with `make update-chrome-roots`). Use `--trust-store system` for the OS store, or `--roots bundle.pem` for private PKI. Chrome's per-anchor term limits are applied only with the Chrome store, as current Chrome (M153+) applies them. SCT signatures are not verified; the timestamp is used only to place the certificate against the limit.
- Edge and Windows verdicts reuse the Chrome Root Store. Edge's own root store may differ, and Microsoft has not said whether Windows will also reject P-256 intermediates.
- The ClientHello is Go's, not Chrome's: Chrome's is somewhat larger (GREASE, extra extensions).
- TCP only; QUIC/HTTP3 is not probed.

## Development
```sh
make test lint    # race tests (incl. CycloneDX 1.7 schema validation) + gofmt/vet/staticcheck
QSHIFT_CBOM=$PWD/cbom.json go test ./internal/cbom -run TestValidateFile   # validate any CBOM file
make interop      # probe a real OpenSSL 3.5 s_server in a container (Docker/Podman)
make smoke        # live run against testdata/smoke-domains.txt → dist/
```
Tests use a local PKI with P-256/P-384/RSA CAs, TLS servers with restricted groups, and a fake middlebox that drops large ClientHellos (`internal/testutil/tlstest`). They make no network calls outside 127.0.0.1.
