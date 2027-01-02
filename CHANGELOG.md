# Changelog

## v0.4.0 (2027-01-02)

### Added
- `--public-only` for `probe` and `audit-2027` refuses to connect to private, loopback, link-local and other non-public addresses. It checks the address after the DNS lookup and before connecting, for every handshake.

### Fixed
- `qshift plan` said JOSE has no standardized ML-DSA algorithm. RFC 9964 (May 2026) registers ML-DSA-44, ML-DSA-65 and ML-DSA-87, and JWT findings now name it.

### Changed
- The GitHub Action and the CI examples pin `ghcr.io/uddeshya-world/qshift:0.4.0`.

## v0.3.0 (2026-12-30)

### Added
- `qshift discover ct DOMAIN` lists hostnames under a domain from Certificate Transparency (crt.sh) and writes a targets file for `audit-2027 --domains`. It contacts crt.sh only. `--json` adds first and last dates and issuers per name. crt.sh cuts large replies (5,000 certificates in tests), so qshift warns when a reply is that large and lists the query under `capped` in `--json`.
- `qshift diff OLD NEW` compares two probe reports. It reports added, removed and changed endpoints, and exits 2 on a regression: a worse March 2027 verdict, a lost hybrid group, a new PQ ClientHello break or lost TLS 1.3. Output as text, `--json` or `--md`. See [docs/monitoring.md](docs/monitoring.md) for a weekly workflow.
- `qshift evidence` builds an evidence pack for auditors: CBOM, scorecard (HTML, Markdown, CSV), plan, copies of the inputs, a plain-text cover and `MANIFEST.sha256`. `qshift evidence verify DIR` checks it. `--framework` adds `frameworks.md`, which points each quoted control to the pack files that hold evidence for it.
- Embedded framework data for Indian regulators and agencies (RBI, SEBI, IRDAI, IFSCA, CERT-In, DST, CCA, TEC), each with its source URL, date checked and status. See [docs/india-regulators.md](docs/india-regulators.md). No Indian regulator has set a binding PQC date; the dated milestones from DST and the RBI Q-SAFE committee are shipped with status `guidance`.
- `qshift correlate --cbom-in FILE` ingests a CycloneDX 1.6 or 1.7 CBOM from CBOMkit / sonar-cryptography. Its source-code assets appear as `REACHABLE_STATIC` code assets, and `qshift plan` scores them. The role (key exchange or signature) comes from the use the scanner saw; an RSA key with no stated use has no role and is scored at the signature tier. Tested on a real cbomkit-action v2.4.0 scan.
- Print styles for the HTML scorecard and plan (A4, no background fills, link URLs shown).

### Changed
- The GitHub Action and the CI examples pin `ghcr.io/uddeshya-world/qshift:0.3.0`.
- `Deadline` has an optional `status` field (`draft`, `in-force`, `guidance`).
- In qshift's own CBOM, `primitive` and `nistQuantumSecurityLevel` are left out when unknown, instead of being written empty.

## v0.2.0 (2026-12-27)

### Added
- `--md` Markdown summary for `probe` and `audit-2027`, safe for GitHub job summaries.
- `--csv` per-endpoint output for `audit-2027`, with formula-injection quoting.
- `scan --sarif` writes SARIF 2.1.0 for GitHub code scanning.
- GitHub Action (`uses: uddeshya-world/qshift@v0.2.0`) with job summary and outputs.
- [docs/ci.md](docs/ci.md) and [docs/fix-warn.md](docs/fix-warn.md).

## v0.1.0 (2026-12-13)

First public release: `audit-2027`, `probe`, `scan`, `correlate`, `plan`, CycloneDX 1.7 CBOM output, signed release binaries, SBOMs, build provenance and a container image.
