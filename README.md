# qshift

Post-quantum migration CLI. The current release covers live TLS endpoints:

- **March 2027 check.** Chrome and Microsoft Edge stop trusting chains with an ECDSA P-256 **CA** key on **2027-03-15** ([Chrome Root Program](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o), [Microsoft Trusted Root Program](https://github.com/TrustedRootProgram/Program-Requirements/blob/main/Announcements.md)). Windows removes trust in P-256 **root** certificates earlier, on **2027-02-23**; qshift flags chains whose root is P-256.
- **Chrome root term limits.** Chrome trusts 44 of its 95 roots only for certificates logged in CT on or before a set date. qshift reads the certificate's earliest SCT and reports chains Chrome already rejects, and renewals that will need a different root.
- **Hybrid PQ key exchange.** Which of `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` the endpoint accepts.
- **PQ ClientHello breakage.** Flags endpoints where a classical ClientHello works but the ~1.5 KB post-quantum one fails (middleboxes that mishandle a ClientHello split across TCP segments).

## Install
```sh
brew install uddeshya-world/tap/qshift          # after the first release
docker run --rm ghcr.io/uddeshya-world/qshift audit-2027 -o - example.com > scorecard.html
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

### Outputs
| Flag | Output |
|---|---|
| `-o` / `--html` | Self-contained HTML scorecard: worst endpoints first, with the fix and renewal cutoff for each |
| `--json` (audit) / `-o` (probe) | `probe.json`: every handshake result, chain, verdict and reason |
| `--cbom` | CycloneDX **1.7** CBOM: a TLS protocol asset per endpoint, with cipher suite, `tlsGroups`, TLS 1.3 signature scheme and `relatedCryptographicAssets`, plus certificates, public keys and algorithms with OIDs and NIST quantum security levels. Output is sorted for clean diffs and validated in CI against the official 1.7.2 schema. |

### Verdicts (March 2027)
| Verdict | Meaning |
|---|---|
| FAIL | Every trusted path contains a P-256 CA key, and the current certificate is still valid on the cutoff: Chrome will reject the site before the certificate expires. Also used when every path ends at a root whose Chrome term limit the certificate misses: Chrome rejects it today. |
| WARN | A P-256 CA is involved, but the current certificate expires first: its renewal must come from a P-384 or RSA-3072+ CA. Also used when a clean alternative path exists, or when the root's Chrome term limit falls before the certificate expires. |
| PASS | No CA on any trusted path uses P-256. |
| UNKNOWN | The chain does not verify against the trust store (private PKI, misconfiguration). |

Leaf (subscriber) P-256 keys are **not** affected by Chrome's rule; the report says so explicitly.

For affected chains the report gives a **renewal cutoff**: the cutoff minus the current certificate's lifetime. A same-CA renewal issued on or after that date is still valid on 2027-03-15, so Chrome will reject it. For a 90-day certificate the cutoff is 2026-12-15.

## Scan files for keys and certificates
```sh
qshift scan [path ...] [--json] [--cbom cbom.json]   # default path: .
```
Identifies certificates, private and public keys (PEM, DER, OpenSSH) and keystores by content, not file name, and reports algorithm, key size, encryption, quantum vulnerability and ECDSA P-256 CA certificates (Chrome/Edge 2027-03-15; self-signed P-256 roots also Windows 2027-02-23). Key bytes are never printed. PKCS#12, JKS and JCEKS files are listed but not opened (parsing them needs a dependency). Symlinks are not followed, `.git`, `node_modules`, `vendor`, `dist` and `bin` are skipped, and files over 10 MiB are counted as skipped. `--cbom` emits certificates and keys with `evidence.occurrences[].location`; keystores are left out.

Exit codes: `0` nothing to act on, `1` a path could not be read, `2` a P-256 CA certificate was found. TLS configuration findings do not change the exit code.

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

Reachability uses the single enum `REACHABLE_PRODUCTION | REACHABLE_STATIC | DORMANT_LIBRARY | UNKNOWN`. A high match makes the scanned asset `REACHABLE_PRODUCTION`; everything else, including hostname-only matches and unmatched assets, is `UNKNOWN`. `REACHABLE_STATIC` and `DORMANT_LIBRARY` are reserved for code-level analysis and are not produced yet.

`--json` prints one entry per endpoint (target, Mar-2027 status, hybrid support, correlations with `path`, `line`, `kind`, `rules`, `match`, `confidence`, `reachability`), the unmatched scan assets and a summary. Output is sorted and carries no timestamp beyond the probe report's own. `--cbom` writes one CycloneDX 1.7 BOM merging the probe and scan components, deduplicated by `bom-ref`; scan-derived components get `qshift:reachability` and one `qshift:correlation` property per matching endpoint (`cert-sha256 api.example.com:443`). Configuration findings stay out of the CBOM. Exit codes: `0` done (matching nothing is not an error), `1` an input is missing or not a probe/scan report.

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
