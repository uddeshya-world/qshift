# How to fix a WARN or FAIL from `qshift audit-2027`

This guide is for an engineer whose endpoint got WARN or FAIL from `qshift audit-2027`. You do not need PKI expertise. All source checks below were made on 2026-12-27.

## What WARN means

Chrome plans to reject a TLS server certificate when any CA certificate on its chain to a Chrome Root Store root has an ECDSA P-256 key. Enforcement starts at 00:00:00 UTC on 2027-03-15, in Chrome 164 and higher. Site (leaf) keys are not affected. Source: [Chrome Root Program announcement](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o) (checked 2026-12-27).

Microsoft announced on 2026-12-04 that it will remove trust in ECDSA P-256 *root* certificates. The date is 2027-02-23 for Windows and 2027-03-15 for Microsoft Edge. Microsoft did not address intermediates in that announcement. Source: [Microsoft Trusted Root Program announcements](https://github.com/TrustedRootProgram/Program-Requirements/blob/main/Announcements.md) (checked 2026-12-27).

An *intermediate certificate* is the CA certificate between your site's certificate and the root. Your server sends it along with your certificate.

qshift gives WARN in two cases:

1. **Every trusted path has a P-256 CA key, and your current certificate expires before 2027-03-15.** Today's certificate is fine. Its renewal is the problem, because a renewal from the same CA can outlive the cutoff.
2. **A P-256 CA key appears in the chain you serve, or on some trusted paths, but a clean path also exists.** Serve the clean chain, so Chrome does not depend on alternative path building.

| Verdict | Meaning in qshift |
|---|---|
| PASS | No CA certificate on any trusted path has a P-256 key. |
| WARN | A P-256 CA is involved, but either the current certificate expires before 2027-03-15 (case 1) or a clean path also exists (case 2). |
| FAIL | Every trusted path has a P-256 CA key, and the current certificate is still valid on 2027-03-15. Chrome will reject the site before the certificate expires. |
| UNKNOWN | The chain did not verify against the trust store qshift used (the embedded Chrome Root Store by default). |

If the root itself has a P-256 key, qshift adds a note that Windows removes trust in P-256 roots on 2027-02-23, earlier than Chrome and Edge. A P-256 key on your own site certificate is not a problem.

## Why renewing from the same CA still fails

qshift computes a *renewal cutoff*: the deadline minus the lifetime of your current certificate.

Worked example for a 90-day certificate:

- Deadline: 2027-03-15 00:00 UTC.
- Cutoff: 2027-03-15 minus 90 days = 2026-12-15.
- A 90-day certificate issued on or after 2026-12-15 is still valid on 2027-03-15. If a P-256 CA issued it, Chrome rejects it.

The cutoff for a 90-day certificate was 2026-12-15. From that date, every 90-day certificate renewed from a P-256 intermediate outlives the cutoff. Such a renewal turns a WARN into a FAIL on the next probe.

A shorter-lived certificate has a later cutoff, but you still cannot rely on the P-256 CA past 2027-03-15. The fix is a different chain, not different timing.

## How to move to a P-384 or RSA-3072+ chain

Chrome asked CAs to issue from chains whose CAs use P-384 or RSA with a modulus of at least 3072 bits, and to make those chains the default, including for ACME (the automated certificate protocol). Your leaf key may stay P-256. Source: the [Chrome Root Program announcement](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o) (checked 2026-12-27).

### (a) See which intermediate you are served today

Run qshift and read the JSON. Under `results[].chain.served` each certificate shows `subject`, `issuer` and `keyAlgorithm` (for example `ECDSA-P256`). Under `results[].mar2027`, `p256CAs` lists the P-256 CA certificates found, and `renewalCutoff` shows the date from the previous section.

```sh
qshift probe example.com -o probe.json
```

For a generic check, list the chain the server sends:

```sh
openssl s_client -connect example.com:443 -servername example.com -showcerts </dev/null
```

Save each certificate block and run `openssl x509 -noout -text` on it. The `Public Key Algorithm` and `ASN1 OID` or `NIST CURVE` lines name the key type and curve. The intermediate is usually the second certificate in the output.

### (b) Choose a CA chain

This guide describes only CAs whose published hierarchy could be confirmed on the CA's own pages.

**Let's Encrypt.** The [Let's Encrypt certificates page](https://letsencrypt.org/certificates/) lists these active intermediates:

| Intermediate | Key | Signed by |
|---|---|---|
| YE1, YE2 | ECDSA P-384 | Root YE |
| YR1, YR2 | RSA 2048 | Root YR |

Its backup intermediates are YE3 (ECDSA P-384) and YR3 (RSA 2048). The retired E5 to E9 are ECDSA P-384, and the retired R10 to R14 are RSA 2048. The page lists no P-256 CA key. The 2027-03-15 rule covers P-256 CA keys only, so a chain through an RSA 2048 intermediate such as YR1 gets PASS from qshift. The page also says:

- An ECDSA leaf is issued from the ECDSA intermediates (YE1, YE2). An RSA leaf is issued from the RSA intermediates (YR1, YR2). So your leaf key type decides which intermediate family signs it.
- The default chains for YE1, YE2, YR1 and YR2 end at ISRG Root X1. Alternate chains end at ISRG Root X2 or at Root YE or Root YR.
- Chains ending at X1 are the largest but the most compatible with older clients. Chains ending at X2 are smaller but need a trust store updated around 2022 or later. Chains ending at Root YE or Root YR are not expected to work with major trust stores yet.

**Google Trust Services and Sectigo.** Their intermediate key types could not be confirmed from their own pages, so this guide makes no claim about them. Read your CA's own hierarchy page, or ask the CA, and look for the key type of each intermediate.

### (c) How an ACME client picks a chain

Some CAs offer more than one chain for the same certificate. An ACME client can choose among them. **A preferred-chain setting only selects among chains the CA offers. It cannot create a chain the CA does not offer.** cert-manager says what happens when nothing matches: the server "will return whatever it considers to be its default certificate."

| Client | Setting | What its docs say |
|---|---|---|
| certbot | `--preferred-chain "CN"` | If the CA offers several chains, prefer the chain whose topmost certificate was issued from this Subject Common Name. ([docs](https://eff-certbot.readthedocs.io/en/stable/using.html)) |
| acme.sh | `--preferred-chain` | Selects one chain when the CA provides several. It matches part of a chain's name, ignoring case. Without it, acme.sh uses the CA's default chain. ([wiki](https://github.com/acmesh-official/acme.sh/wiki/Preferred-Chain)) |
| Caddy | `preferred_chains` with `smallest`, `root_common_name` or `any_common_name` | Chooses the first chain whose root (or any issuer) matches a listed common name. ([docs](https://caddyserver.com/docs/caddyfile/directives/tls)) |
| cert-manager | `preferredChain` on the ACME issuer | Set it to the common name of the chain you want. ([docs](https://cert-manager.io/docs/configuration/acme/)) |

The leaf key type matters too. Let's Encrypt picks the intermediate family from the leaf key (see above). certbot's `--key-type` sets the leaf key type; its documented default is `ecdsa`, and `--elliptic-curve` defaults to `secp384r1`. Change the leaf key type to reach another intermediate family only for a CA that documents this link. For any other CA, do not assume it.

After any change, probe the endpoint (next section). Do not trust the config alone.

### (d) Managed platforms

If a cloud or CDN issues your certificates, check that provider's documentation for the CA and chain it uses. This guide links no provider pages, because none were confirmed. If the provider offers no chain choice, open a support case and cite the Chrome date.

## Confirm the fix with qshift

Audit one domain and write the HTML scorecard:

```sh
qshift audit-2027 example.com -o scorecard.html
```

Audit a list (one domain, `host:port` or `https://` URL per line) and also write the JSON:

```sh
qshift audit-2027 --domains domains.txt --json probe.json
```

Check a single host with `qshift probe`:

```sh
qshift probe example.com
```

A fixed endpoint shows PASS. In the JSON, `mar2027.status` is `PASS` and the reason reads "no CA certificate on any trusted path uses a P-256 key". `p256CAs` and `renewalCutoff` are absent.

Exit codes for `audit-2027`:

| Code | Meaning |
|---|---|
| 0 | No endpoint fails the cutoff. |
| 1 | A target could not be probed. |
| 2 | At least one endpoint is a FAIL: Chrome will reject it. |

WARN alone does not change the exit code of `audit-2027`. If a pipeline must stop on WARN, use the GitHub Action with `fail-on: warn` (see [ci.md](ci.md)), or `qshift probe --strict --check-pqc-hybrid=false`. Without `--check-pqc-hybrid=false`, `probe` also exits 2 when an endpoint accepts no hybrid post-quantum group.

(qshift 0.2.0 and later also write Markdown with `--md`.)

## Sources

- Chrome Root Program, ECDSA P-256 CA announcement (CCADB public list): https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o - checked 2026-12-27
- Microsoft Trusted Root Program, announcements (2026-12-04): https://github.com/TrustedRootProgram/Program-Requirements/blob/main/Announcements.md - checked 2026-12-27
- Let's Encrypt, certificates: https://letsencrypt.org/certificates/ - checked 2026-12-27
- Certbot user guide (`--preferred-chain`, `--key-type`, `--elliptic-curve`): https://eff-certbot.readthedocs.io/en/stable/using.html - checked 2026-12-27
- acme.sh wiki, Preferred-Chain: https://github.com/acmesh-official/acme.sh/wiki/Preferred-Chain - checked 2026-12-27
- Caddy docs, `tls` directive (`preferred_chains`): https://caddyserver.com/docs/caddyfile/directives/tls - checked 2026-12-27
- cert-manager docs, ACME issuers (`preferredChain`): https://cert-manager.io/docs/configuration/acme/ - checked 2026-12-27
