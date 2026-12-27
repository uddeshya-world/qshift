package main

import (
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/uddeshya-world/qshift/internal/correlate"
	"github.com/uddeshya-world/qshift/internal/drift"
)

func newDiffCmd() *cobra.Command {
	var failOn, jsonOut, mdOut string
	cmd := &cobra.Command{
		Use:   "diff OLD NEW",
		Short: "Compare two probe reports and report drift",
		Long: `Compare two probe reports (probe.json from "qshift probe -o" or
"qshift audit-2027 --json") and report endpoints that were added, removed or
changed. Exit 0: no regression. Exit 2: at least one regression (or any change
with --fail-on any). Exit 1: unreadable input or schema mismatch.`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if failOn != "regression" && failOn != "any" && failOn != "none" {
				return fmt.Errorf("--fail-on must be regression, any or none, got %q", failOn)
			}
			if jsonOut == "-" && mdOut == "-" {
				return errors.New("--json - and --md - cannot both write to stdout")
			}
			oldR, err := correlate.LoadProbe(args[0])
			if err != nil {
				return fmt.Errorf("%s: %w", args[0], err)
			}
			newR, err := correlate.LoadProbe(args[1])
			if err != nil {
				return fmt.Errorf("%s: %w", args[1], err)
			}
			d := drift.Compare(oldR, newR)
			out := cmd.OutOrStdout()
			if jsonOut != "" {
				if err := writeTo(jsonOut, out, func(w io.Writer) error { return drift.WriteJSON(w, d) }); err != nil {
					return err
				}
			}
			if mdOut != "" {
				if err := writeTo(mdOut, out, func(w io.Writer) error { return drift.WriteMarkdown(w, d) }); err != nil {
					return err
				}
			}
			if jsonOut != "-" && mdOut != "-" {
				if err := drift.WriteText(out, d); err != nil {
					return err
				}
			}
			code, err := d.ExitCode(failOn)
			if err != nil {
				return err
			}
			if code != 0 {
				return exitError{code}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&failOn, "fail-on", "regression", "exit 2 on: regression, any (any change) or none")
	cmd.Flags().StringVar(&jsonOut, "json", "", "write the diff as JSON here (- for stdout)")
	cmd.Flags().StringVar(&mdOut, "md", "", "write a Markdown summary here (- for stdout)")
	return cmd
}
