package main

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/spf13/cobra"

	"github.com/uddeshya-world/qshift/internal/evidence"
	"github.com/uddeshya-world/qshift/internal/frameworks"
)

// evidenceNow returns the generation time: --now, else SOURCE_DATE_EPOCH, else
// the clock. Only README.txt (and a scan-only CBOM) carries it.
func evidenceNow(flag string) (time.Time, error) {
	if flag != "" {
		t, err := time.Parse(time.RFC3339, flag)
		if err != nil {
			return time.Time{}, fmt.Errorf("--now: want RFC 3339, got %q", flag)
		}
		return t.UTC(), nil
	}
	if s := os.Getenv("SOURCE_DATE_EPOCH"); s != "" {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return time.Time{}, fmt.Errorf("SOURCE_DATE_EPOCH: want integer seconds, got %q", s)
		}
		return time.Unix(n, 0).UTC(), nil
	}
	return time.Now().UTC().Truncate(time.Second), nil
}

func newEvidenceCmd() *cobra.Command {
	var (
		probePath, scanPath, corrPath string
		out, zipPath, org, nowFlag    string
		fw                            []string
	)
	cmd := &cobra.Command{
		Use:   "evidence (--probe probe.json | --scan scan.json) --out DIR",
		Short: "Build an auditor-ready evidence pack from probe, scan and correlation outputs",
		Long: `Writes a directory (and optionally a zip) holding:

  cbom.json            CycloneDX 1.7 CBOM (merged when both probe and scan are given)
  scorecard.html/.md/.csv   with --probe
  plan.json, plan.html      with --correlate, or --probe and --scan
  inputs/              the input files, copied byte for byte
  frameworks.md        with --framework: each control's quote and the pack files that hold evidence for it
  README.txt           cover: inputs and their sha256, trust store, deadlines with sources,
                       verdict counts, and what the pack does not show
  MANIFEST.sha256      sha256sum-compatible hashes of every other file

--out must not exist or must be empty. Controls whose evidence tag has no
matching file in the pack are marked "not covered by this pack". Only README.txt
carries a timestamp; use SOURCE_DATE_EPOCH for reproducible packs.

"qshift evidence verify DIR" re-hashes a pack: exit 0 ok, 2 mismatch, 1 error.`,
		Example: `  qshift audit-2027 --domains domains.txt --json probe.json
  qshift scan ./deploy --json > scan.json
  qshift evidence --probe probe.json --scan scan.json --out pack --zip pack.zip --framework RBI-ITGRCA-2023 --org "Example Bank"
  qshift evidence verify pack`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			now, err := evidenceNow(nowFlag)
			if err != nil {
				return err
			}
			var selected []frameworks.Framework
			if len(fw) > 0 {
				all, err := frameworks.Embedded()
				if err != nil {
					return err
				}
				if selected, err = frameworks.Select(all, fw); err != nil {
					return err
				}
			}
			if err := evidence.Build(evidence.Options{
				ProbePath: probePath, ScanPath: scanPath, CorrelatePath: corrPath,
				OutDir: out, ZipPath: zipPath, Frameworks: selected, Org: org,
				Now: now, Version: version,
			}); err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "evidence pack: %s\n", out)
			if zipPath != "" {
				fmt.Fprintf(cmd.ErrOrStderr(), "evidence zip:  %s\n", zipPath)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&probePath, "probe", "", "probe report (probe -o FILE or audit-2027 --json FILE)")
	cmd.Flags().StringVar(&scanPath, "scan", "", "scan report (qshift scan --json)")
	cmd.Flags().StringVar(&corrPath, "correlate", "", "correlation report (qshift correlate --json)")
	cmd.Flags().StringVar(&out, "out", "", "pack directory (must not exist or be empty)")
	cmd.Flags().StringVar(&zipPath, "zip", "", "also write the pack as a zip here")
	cmd.Flags().StringSliceVar(&fw, "framework", nil, "framework ID(s) to map controls for, comma-separated")
	cmd.Flags().StringVar(&org, "org", "", "organisation label printed on the cover")
	cmd.Flags().StringVar(&nowFlag, "now", "", "generation time, RFC 3339 (for reproducible packs; default SOURCE_DATE_EPOCH or the clock)")
	_ = cmd.Flags().MarkHidden("now")

	cmd.AddCommand(&cobra.Command{
		Use:   "verify DIR",
		Short: "Re-hash an evidence pack against its MANIFEST.sha256",
		Long:  "Exit codes: 0 every file matches, 2 a file changed, is missing or is not in the manifest, 1 the manifest or directory could not be read.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			bad, n, err := evidence.Verify(args[0])
			if err != nil {
				return err
			}
			if len(bad) > 0 {
				for _, m := range bad {
					fmt.Fprintln(cmd.OutOrStdout(), "FAILED", m)
				}
				return exitError{2}
			}
			fmt.Fprintf(cmd.OutOrStdout(), "ok: %d files match %s\n", n, evidence.ManifestName)
			return nil
		},
	})
	cmd.PreRunE = func(*cobra.Command, []string) error {
		if probePath == "" && scanPath == "" {
			return errors.New("give --probe, --scan or both (or use `evidence verify DIR`)")
		}
		return nil
	}
	return cmd
}
