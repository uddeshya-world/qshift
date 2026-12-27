# Run qshift in CI

This page shows how to run qshift in GitHub Actions.
You get a job summary, an HTML scorecard and SARIF results in code scanning.

## The audit-2027 action

The action probes the hosts in a file.
It checks each one against the 2027 P-256 CA cutoffs.
It writes a Markdown summary to the job summary.
It saves an HTML scorecard.
It fails the job when the verdicts say so.

The action is a composite action.
It runs a bash script on the runner.
The script runs the pinned image with `docker run`.
The image has no shell, so the script cannot run inside it.

Requirements:

- A Linux runner. `ubuntu-latest` works. macOS and Windows runners are not supported.
- Docker on the runner. GitHub-hosted Linux runners have it.
- `jq` on the runner. GitHub-hosted runners have it.

The action pins the image `ghcr.io/uddeshya-world/qshift:0.2.0`.
Version 0.2.0 is the next release. Version 0.1.0 has no `--md` flag.
**The action works only once the 0.2.0 tag and image are published.**

### Inputs

| Input | Required | Default | Meaning |
|---|---|---|---|
| `domains-file` | yes | none | Relative path of a file with one `host[:port]` per line. |
| `fail-on` | no | `fail` | `fail`: fail the job if any endpoint FAILs. `warn`: fail on any FAIL or WARN. `none`: never fail on verdicts. |
| `html-out` | no | `qshift-scorecard.html` | Relative path for the HTML scorecard. |

Both paths must stay inside the workspace.
Absolute paths and `..` are rejected.

### Outputs

| Output | Meaning |
|---|---|
| `scorecard-path` | Path of the HTML scorecard. |
| `verdict-counts` | One-line JSON, for example `{"fail":1,"warn":2,"pass":3,"unknown":0,"errors":0}`. |

### Exit behavior

- A target that cannot be probed gives a warning. The job goes on.
- If qshift writes no results, the job fails.
- With `fail-on: none`, verdicts never fail the job. Runtime errors still do.

## Copy-paste workflow

Checked 2026-12-27: `actions/upload-artifact` is at v7, `actions/checkout` at v7 and `github/codeql-action` at v4.
Check the repos again before you pin.

```yaml
name: qshift
on:
  push:
  pull_request:
  schedule:
    - cron: "17 5 * * 1" # weekly, Monday 05:17 UTC

permissions:
  contents: read

jobs:
  audit-2027:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - id: qshift
        uses: uddeshya-world/qshift@v0.2.0
        with:
          domains-file: domains.txt
          fail-on: fail
      - uses: actions/upload-artifact@v7
        if: always()
        with:
          name: qshift-scorecard
          path: ${{ steps.qshift.outputs.scorecard-path }}

  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v7
      - name: Scan the repo for quantum-vulnerable crypto
        run: |
          # scan exits 2 when it finds a P-256 CA certificate.
          # Accept 2 so the SARIF file still uploads.
          docker run --rm -v "$PWD:/work" -w /work --user "$(id -u):$(id -g)" \
            ghcr.io/uddeshya-world/qshift:0.2.0 scan . --sarif qshift.sarif || test $? -eq 2
      - uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: qshift.sarif
```

## Notes

- A `pull_request` from a fork gets a read-only token.
  It cannot write `security-events`.
  The SARIF upload fails there.
  Skip the upload for forks, or run the scan only on `push`.
- `scan` exits 1 on a runtime error. Only exit code 2 is accepted above.
- The `domains-file` is read from your checkout.
  Add `actions/checkout` before the action.
