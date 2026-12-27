# site

The static landing page for qshift. It has no JavaScript and makes no request to
another origin. `tools/samplelab/site_test.go` keeps it that way and runs with
`make test`.

| File | What it is |
|---|---|
| `index.html`, `style.css` | The page. Motion is CSS only, and `prefers-reduced-motion` shows the end state. |
| `sample-scorecard.html` | Real `qshift audit-2027` output from a local test lab. Regenerate it with `make site-sample`. |
| `fonts/` | Bricolage Grotesque (headings), SIL Open Font License 1.1, see `fonts/OFL.txt`. |

## Before you publish

1. Replace `CONTACT_EMAIL` in `index.html` (2 places in the contact section). The Pages workflow refuses to deploy while the placeholder is there.
2. In the repository settings, set Pages > Source to "GitHub Actions".
3. Run the `pages` workflow from the Actions tab. It runs only when started by hand.

## The sample scorecard

`make site-sample` builds qshift and runs `tools/samplelab`. The lab creates a
throwaway PKI, serves six `*.lab.localhost` endpoints on 127.0.0.1 (ports 8443
and 9443), and runs `qshift audit-2027 --roots` against them. The endpoints are:

| Endpoint | Chain | Expected verdict |
|---|---|---|
| `checkout` | P-256 root and intermediate, certificate valid past 2027-03-15 | FAIL |
| `login` | P-256 root and intermediate, 90-day certificate that expires 21 days before the cutoff | WARN |
| `www` | P-384 root and intermediate | PASS, hybrid |
| `api` | RSA-3072 root and intermediate, classical groups only | PASS, no hybrid |
| `edge` | P-384 chain behind a middlebox that drops a first record over 1,200 bytes | PASS, PQ ClientHello fails |
| `intranet` | Root not in the bundle | UNKNOWN |

The excerpt table and the chain figure in `index.html` quote this output. If you
change the lab, update them to match.
