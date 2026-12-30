package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/uddeshya-world/qshift/internal/discovery/ct"
)

func newDiscoverCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "discover",
		Short: "Find hostnames to scan",
	}
	cmd.AddCommand(newDiscoverCTCmd())
	return cmd
}

func newDiscoverCTCmd() *cobra.Command {
	var (
		out      string
		jsonPath string
		timeout  time.Duration
		expired  bool
		wildcard string
		ctURL    string
	)
	cmd := &cobra.Command{
		Use:   "ct DOMAIN [DOMAIN...]",
		Short: "List hostnames for domains from Certificate Transparency (crt.sh)",
		Long: `Ask crt.sh (a public Certificate Transparency search) for every hostname
that has a certificate under each DOMAIN. This command contacts crt.sh and
nothing else; the host is printed to stderr before each query. The User-Agent
is "qshift/<version>" with no other details.

Output is one host per line, ready for:
  qshift audit-2027 --domains FILE
  qshift probe --hosts-file FILE

By default only certificates that are still valid are used. Wildcard names
("*.example.com") are not written to the targets list; with --wildcards=base
their base name is. An empty result prints nothing and exits 0 (a note goes
to stderr). Exit codes: 0 ok, 1 error.`,
		Example: `  qshift discover ct example.com -o targets.txt
  qshift discover ct example.com example.org --json ct.json`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mode := ct.WildcardMode(wildcard)
			if mode != ct.WildcardDrop && mode != ct.WildcardBase {
				return fmt.Errorf("--wildcards must be drop or base, got %q", wildcard)
			}
			if timeout <= 0 {
				return errors.New("--timeout must be positive")
			}
			c := ct.New(version, timeout)
			c.Log = cmd.ErrOrStderr()
			if ctURL != "" {
				c.BaseURL = ctURL
			}
			var results []*ct.Result
			seen := map[string]bool{}
			var targets []string
			for _, d := range args {
				res, err := c.Discover(cmd.Context(), d, ct.Options{IncludeExpired: expired, Wildcards: mode})
				if err != nil {
					return err
				}
				results = append(results, res)
				for _, t := range res.Targets() {
					if !seen[t] {
						seen[t] = true
						targets = append(targets, t)
					}
				}
			}
			sort.Strings(targets)
			if len(targets) == 0 {
				fmt.Fprintln(cmd.ErrOrStderr(), "qshift: no hostnames found")
			}
			if jsonPath != "" {
				doc := struct {
					Results []*ct.Result `json:"results"`
				}{results}
				err := writeFileAtomic(jsonPath, cmd.OutOrStdout(), func(w io.Writer) error {
					enc := json.NewEncoder(w)
					enc.SetIndent("", "  ")
					return enc.Encode(doc)
				})
				if err != nil {
					return err
				}
			}
			if len(targets) == 0 && out == "-" {
				return nil
			}
			return writeFileAtomic(out, cmd.OutOrStdout(), func(w io.Writer) error {
				_, err := io.WriteString(w, strings.Join(targets, "\n")+suffixNL(targets))
				return err
			})
		},
	}
	f := cmd.Flags()
	f.StringVarP(&out, "output", "o", "-", "write the targets file here (\"-\" = stdout)")
	f.StringVar(&jsonPath, "json", "", "also write a JSON document with dates and issuers (\"-\" = stdout)")
	f.DurationVar(&timeout, "timeout", 30*time.Second, "timeout for each crt.sh request")
	f.BoolVar(&expired, "include-expired", false, "include names from expired certificates")
	f.StringVar(&wildcard, "wildcards", "drop", "wildcard handling in targets: drop or base")
	f.StringVar(&ctURL, "ct-url", "", "override the crt.sh URL (tests)")
	_ = f.MarkHidden("ct-url")
	return cmd
}

func suffixNL(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return "\n"
}

// writeFileAtomic writes through fn to path. "-" means stdout. Existing
// non-regular files (such as /dev/null) are written directly; everything else
// goes to a temp file in the same directory and is renamed into place.
func writeFileAtomic(path string, stdout io.Writer, fn func(io.Writer) error) error {
	if path == "-" {
		return fn(stdout)
	}
	if fi, err := os.Stat(path); err == nil && !fi.Mode().IsRegular() {
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		if err := fn(f); err != nil {
			_ = f.Close()
			return err
		}
		return f.Close()
	}
	var buf bytes.Buffer
	if err := fn(&buf); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, err = tmp.Write(buf.Bytes())
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(name, 0o644)
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		_ = os.Remove(name)
	}
	return err
}
