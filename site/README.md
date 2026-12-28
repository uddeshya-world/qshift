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

1. The contact address is `uddeshya350q+qshift@gmail.com` in `index.html` (2 places in the contact section) and in `llms.txt` (1 place). The Pages workflow refuses to deploy if either file has the placeholder `CONTACT_EMAIL` again.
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

The excerpt table and the 3D certificate stacks in `index.html` quote this output. If you
change the lab, update them to match.

## Motion

All CSS, no JavaScript. Both 3D scenes are stacks of `.plate` elements in a
`perspective` + `transform-style: preserve-3d` context. Plate thickness comes from
the `::before` and `::after` edges, so keep `overflow`, `filter`, `mask` and
`opacity` off any element between `.stack` and `.plate`. Style rules use classes
only (the CSP has no `'unsafe-inline'` for styles).

- **Hero** (`.deck`): plates drop in from depth with `translate` (staggered 130 ms),
  the FAIL tag stamps in, the stack sways (`--rx` and `--rz` are registered
  `@property` angles, and the tag counter-rotates with them so it keeps facing the
  viewer). Hovering the stage spreads the plates in Z.
- **Sequence** (`.seq`): 340vh tall with a sticky 100svh pin. `view-timeline: --seq`
  on the section drives every child (`animation-range: contain 0% contain 100%`).
  0-20% the stack explodes, 28-48% the two P-256 CA plates fall away, 46-70% the
  P-384 plates slide in, 70-86% it closes up, 80-92% the verdict card flips from
  FAIL to PASS. Captions crossfade. Declare `animation-timeline` after any
  `animation` shorthand, because the shorthand resets it.
- **Fallbacks**: the whole sequence lives inside
  `@supports (animation-timeline: view())` and `prefers-reduced-motion: no-preference`.
  Without them the page shows the end state: new plates in place, PASS, and the three
  captions as a plain list. The old P-256 plates are `display: none` there.
- **Checking it**: `qlmanage -t` (QuickLook WebKit) does not depth-sort preserve-3d
  scenes or honour `backface-visibility`, and has no scroll timelines. Use it for
  layout and type only. Check the 3D and the scroll range in Safari 26 or Chrome.

## Plain-text page for agents

`llms.txt` is a Markdown copy of the landing page facts in the [llms.txt](https://llmstxt.org) format, for AI agents and other programs that do not render the page. `index.html` links it in the head (`rel="alternate"`) and in the footer. When a fact, a command or the Action version changes on the landing page, change it in `llms.txt` too.
