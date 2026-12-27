# Monitor drift on a schedule

Run qshift every week. Compare each run with the last one. Alert when something gets worse.

`qshift diff OLD NEW` does the comparison. It reads two probe reports. A probe report is the JSON file from `qshift probe -o FILE` or `qshift audit-2027 --json FILE`.

## What `diff` reports

`diff` matches endpoints by target (`host:port`). Each endpoint is one of:

- **added**: the target is only in NEW.
- **removed**: the target is only in OLD.
- **changed**: the target is in both and a field below differs.
- **unchanged**: nothing below differs. These are counted, not listed.

For changed endpoints, `diff` checks these fields:

- The March 2027 verdict (`PASS`, `WARN`, `UNKNOWN`, `FAIL`, or `ERROR` when the probe failed).
- Hybrid key-exchange groups the server accepts. Each group that is gained or lost is one change.
- PQ ClientHello breakage (new or fixed).
- The negotiated TLS version.
- The leaf certificate: fingerprint, `notAfter` date and issuer. A new fingerprint means the certificate was renewed.
- The CA key types in the served chain.
- The renewal cutoff date.

A server can send any text in errors and certificate names. `diff` removes control characters in text output. It escapes Markdown and HTML in `--md` output, so the output is safe in a GitHub job summary.

### What counts as a regression

- The verdict got worse. The order, best to worst, is `PASS`, `WARN`, `UNKNOWN`, `FAIL`.
- A reachable endpoint is now `ERROR`.
- An endpoint that was `ERROR` is now `FAIL` or `WARN`.
- The server lost a hybrid group.
- The PQ ClientHello now breaks the handshake.
- TLS 1.3 is no longer negotiated.
- A new endpoint is `FAIL` or `WARN`.

An improvement is the reverse: a better verdict, a gained group, a fixed ClientHello, TLS 1.3 gained, or an `ERROR` endpoint that is now `PASS`.

If one endpoint has both a regression and an improvement, it counts as a regression. Everything else is a plain change: renewals, removed endpoints, CA key type changes and so on.

## Exit codes and flags

| Exit code | Meaning |
| --- | --- |
| 0 | No regression (or no trigger for your `--fail-on` choice). |
| 2 | At least one regression, or any change with `--fail-on any`. |
| 1 | Error: unreadable input, or a file that is not a qshift probe report. |

| Flag | Meaning |
| --- | --- |
| `--fail-on regression` | Default. Exit 2 on a regression. |
| `--fail-on any` | Exit 2 on any added, removed or changed endpoint. |
| `--fail-on none` | Always exit 0 unless there is an error. Use it to report only. |
| `--json FILE` | Write the diff as JSON. Use `-` for stdout. The output is sorted, so it diffs cleanly. |
| `--md FILE` | Write a Markdown summary. Use `-` for stdout. |

By default `diff` prints a text summary: counts first, then regressions, then improvements, then other changes. Each section is sorted by target. If you use `--json -` or `--md -`, the text summary is not printed.

```sh
qshift diff last-week/probe.json probe.json
echo $?   # 0, 1 or 2
```

## GitHub Actions: weekly run

This workflow runs every Monday. It probes your domains and compares with last week. It keeps `probe.json` as an artifact. The next run downloads the artifact from the last successful run.

Put your hosts in `domains.txt`, one `host[:port]` per line.

```yaml
name: qshift-drift
on:
  schedule:
    - cron: "0 6 * * 1"   # Mondays 06:00 UTC
  workflow_dispatch:

permissions:
  contents: read
  actions: read           # needed to find and download last week's artifact

jobs:
  drift:
    runs-on: ubuntu-latest
    env:
      QSHIFT_IMAGE: ghcr.io/uddeshya-world/qshift:0.2.0
      GH_TOKEN: ${{ github.token }}
    steps:
      - uses: actions/checkout@v7

      - name: Probe
        run: |
          # audit-2027 exits 2 when an endpoint fails the cutoff. That is not an error here.
          docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -w /work "$QSHIFT_IMAGE" \
            audit-2027 --domains domains.txt -o scorecard.html --json probe.json || test $? -eq 2

      - name: Find last successful run
        id: last
        run: |
          id=$(gh run list --workflow qshift-drift --status success --limit 1 \
                 --json databaseId --jq '.[0].databaseId // empty')
          echo "run-id=$id" >> "$GITHUB_OUTPUT"

      - name: Download last week's probe.json
        if: steps.last.outputs.run-id != ''
        uses: actions/download-artifact@v8
        with:
          name: qshift-probe
          path: baseline
          run-id: ${{ steps.last.outputs.run-id }}
          github-token: ${{ github.token }}

      - name: Diff
        if: steps.last.outputs.run-id != ''
        run: |
          set +e
          docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -w /work "$QSHIFT_IMAGE" \
            diff baseline/probe.json probe.json --json drift.json --md drift.md
          code=$?
          cat drift.md >> "$GITHUB_STEP_SUMMARY"
          exit $code      # 2 = regression: the job fails and GitHub emails you

      - name: Keep this week's report
        if: always()
        uses: actions/upload-artifact@v7
        with:
          name: qshift-probe
          path: |
            probe.json
            scorecard.html
            drift.json
            drift.md
          retention-days: 30
```

Notes:

- The first run has no baseline. It skips the diff and saves `probe.json`.
- Artifacts expire. Keep `retention-days` above the gap between runs. If a run fails, the "last successful run" is an older one. The diff then spans more than one week.
- The Diff step fails the job on a regression. GitHub notifies the people who watch the workflow. To post to Slack or open an issue, add a step with `if: failure()` that reads `drift.json`.
- The upload step runs with `if: always()`, so a failed diff still saves this week's report as the next baseline. If you want a regression to stay the baseline until someone fixes it, remove `if: always()`.
- Scheduled workflows run only on the default branch. GitHub disables them after 60 days without repository activity.

### Alternative: keep the baseline in a branch

If you want a history, commit `probe.json` to a branch such as `qshift-baseline`. Then `git log` shows every change. Use `actions/checkout@v7` with `ref: qshift-baseline` and `path: baseline`. After the diff, copy the new `probe.json` into that checkout and push it. This needs `contents: write`.

## Cron: discover, audit, diff

On a server you can chain the steps in a shell script. `qshift discover ct` is being added in parallel. It is not in a released version yet. Until it lands, write `domains.txt` by hand.

```sh
#!/usr/bin/env bash
# /opt/qshift/weekly.sh
set -u
cd /var/lib/qshift || exit 1
mkdir -p current previous

# 1. Discover: list domains from certificate transparency (new command)
qshift discover ct example.com -o domains.txt

# 2. Audit: probe every domain
qshift audit-2027 --domains domains.txt -o current/scorecard.html --json current/probe.json
rc=$?
[ "$rc" -le 2 ] || exit 1   # 2 = a failing endpoint, which is expected

# 3. Diff against last week
if [ -f previous/probe.json ]; then
  qshift diff previous/probe.json current/probe.json --json current/drift.json --md current/drift.md
  code=$?
  if [ "$code" -eq 2 ]; then
    mail -s "qshift: drift regression" you@example.com < current/drift.md
  elif [ "$code" -ne 0 ]; then
    mail -s "qshift: diff error" you@example.com < /dev/null
  fi
fi

# 4. Rotate: this week becomes the baseline
mv current/probe.json previous/probe.json
```

Run it every Monday at 06:00:

```cron
0 6 * * 1 /opt/qshift/weekly.sh >> /var/log/qshift.log 2>&1
```

## Tips

- Probe from the same network each time. A different egress path can change results, for example when a middlebox breaks the PQ ClientHello.
- Use the same `--trust-store` each time. A different store changes verdicts.
- Use `--fail-on any` for a strict inventory, for example when a domain list should never change.
- Start with `--fail-on none` for a few weeks. Read the output. Then switch to the default.
- For one-off checks in pull requests, see [ci.md](ci.md).
