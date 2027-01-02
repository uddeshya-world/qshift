# AGENTS.md — instructions for coding agents working on qshift

Read this before writing code. Where any design spec, ticket or prompt you are given conflicts with this file, **this file wins**.

## Build, test, lint
```sh
make build      # bin/qshift, CGO_ENABLED=0
make test       # go test -race ./... — local PKI only, no network beyond 127.0.0.1
make lint       # gofmt, go vet, staticcheck v0.8.2
make interop    # real OpenSSL 3.5 s_server in a container (build tag `interop`)
```
A change is done when `make test lint` passes and new behaviour has a test. Do not add a stub, placeholder command or TODO path to make a ticket look finished: absent beats fake.

## Hard rules
- **Go ≥ 1.26.** It is required for `SecP256r1MLKEM768` / `SecP384r1MLKEM1024`. Do not lower `go.mod`.
- **CGO-free, single static binary.** No Tree-sitter Go bindings (they need CGO). Use `go/ast` + `golang.org/x/tools` for Go, and Tree-sitter grammars compiled to WASM run under `wazero` for other languages.
- **Dependencies:** runtime dependencies are Cobra (CLI), `github.com/hashicorp/hcl/v2` (`hclsyntax` only) and `go.yaml.in/yaml/v3` (static IaC parsing for `qshift scan`: Terraform and Kubernetes/Envoy YAML; owner-approved 2026-12-13; use `go.yaml.in/yaml/v3`, never `gopkg.in/yaml.v3`). hcl/v2 is MPL-2.0 and is credited in `THIRD_PARTY_NOTICES.md`. Any other new one needs a stated reason in the PR. Test-only deps (e.g. the JSON-schema validator) must not be linked into the binary.
- **Never invent data.** A CBOM field with no exact CycloneDX 1.7 value is omitted, not approximated. A date, version range or vendor behaviour without a primary source is not shipped.
- **Deterministic output.** Sort everything that reaches JSON, CBOM or HTML, so runs diff cleanly.
- **No secrets, no strategy docs in the repo.** `docs/private/` is git-ignored; keep it that way.

## Spec corrections (these override the design spec)
1. **PQ ClientHello breakage is a TCP-segmentation bug, not MTU.** A ~1.5 KB post-quantum ClientHello is split across TCP segments; buggy middleboxes read only the first. Do not build netem/MTU-based tests. Use `tlstest.StartBrokenMiddlebox` and split-ClientHello peers. QUIC Initial packets are a separate, later case.
2. **CVE-2026-2673** is an OpenSSL TLS 1.3 group-selection bug (fixed in 3.5.6 / 3.6.2), not an MTU issue. Do not cite it for fragmentation.
3. **Interop rules need provenance.** Every rule carries `sources: [{url, checked: YYYY-MM-DD}]` and `verified_by: harness|vendor|field`. Schema validation fails without both. No unsourced version ranges (the spec's nginx/F5 ranges have none).
4. **OpenSSL 3.5 defaults enable only `X25519MLKEM768`.** `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` need explicit `-groups`. Interop rules must not assume otherwise.
5. **Risk score: ordered tiers, not an OR clause.** The spec's `100 if KEX OR nistQSL == 0` makes the signature tier unreachable. Use: classical key exchange/KEM → 100; classical signature → 60; everything else from the table.
6. **AES-128 is informational only.** NIST treats it as category 1; flagging it adds noise.
7. **One reachability enum:** `REACHABLE_PRODUCTION | REACHABLE_STATIC | DORMANT_LIBRARY | UNKNOWN`, defined once and used everywhere.
8. **CycloneDX 1.7.2 is the contract.** `algorithmFamily` has no `"RSA"` (use `RSASSA-PKCS1`, `RSASSA-PSS`, `RSAES-*`, or omit it for a bare key). `tlsGroups` / `tlsSignatureSchemes` live on `protocolProperties.cipherSuites[]`. Use `relatedCryptographicAssets`, not the deprecated `cryptoRefArray`. `nistQuantumSecurityLevel` is 0–6. `internal/cbom` tests validate against the vendored schema; keep them passing.
9. **Refactor targets are per primitive.** "Hybrid X25519MLKEM768" applies to key exchange only. Signatures (e.g. JWT RS256) need ML-DSA. JOSE/COSE has it since RFC 9964 (May 2026), so a JWT finding gets that as its target, with a library-support check. Where no viable PQ replacement exists yet, the output is "agility wrapper only", stated explicitly.
10. **Do not rebuild what CBOMkit already does** (PQCA `sonar-cryptography`, Apache-2.0: Java, Python, Go source → CBOM) without an owner decision. The path is to ingest its CBOM and add correlation, reachability, interop rules and verified remediation. Ingest exists: `qshift correlate --cbom-in` (`internal/cbomin`, CycloneDX 1.6/1.7) yields `REACHABLE_STATIC` code assets that `qshift plan` scores; no rule ties them to an endpoint.

## Trust and deadlines
- Verdicts use the embedded **Chrome Root Store** by default (`internal/truststore`, refreshed by `make update-chrome-roots`). Chrome anchor term limits (SCT dates) are applied only with that store.
- External cutoffs live in `internal/deadlines` with a primary-source URL and checked date. Add new ones there; never hardcode a date elsewhere.
  - Chrome and Edge: P-256 CA keys anywhere in the chain, 2027-03-15.
  - Windows: P-256 **root** certificates, 2027-02-23 (intermediates not addressed by Microsoft).
  - NIST IR 8547 (final): quantum-vulnerable public-key algorithms deprecated after 2030, disallowed after 2035; US federal (EO 14412 / OMB M-26-15) key establishment 2030-12-31, signatures 2031-12-31, TLS 1.3 by 2030-01-02. CNSA 2.0 dates are not shipped: the NSA PDFs could not be read, so they have no primary source.
- Interop rules live in `knowledge/interop_rules/*.yaml` (embedded via `knowledge/`), one rule per file. The schema and strict loader are in `internal/planner/rules.go`; `TestEmbeddedRulesAreValid` and `TestRuleSchemaRejects` fail any rule without `sources` (https url + checked date), `verified_by`, a matcher that can fire, or with an unknown field or duplicate id.
