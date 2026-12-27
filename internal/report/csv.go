package report

import (
	"encoding/csv"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/uddeshya-world/qshift/internal/discovery/probe"
)

var csvHeader = []string{"target", "verdict", "reason", "ca_key_types", "leaf_not_after", "renewal_cutoff", "hybrid_groups", "pq_clienthello_broken"}

// WriteCSV writes one row per endpoint, worst first (the HTML scorecard's
// order), with RFC 4180 quoting from encoding/csv. An absent value is an empty
// cell. Reasons and errors come from remote servers, so to stop spreadsheet
// formula injection any cell that starts with = + - @ TAB or CR gets a leading
// single quote ('); a spreadsheet then shows it as text.
func WriteCSV(w io.Writer, r probe.Report) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(csvHeader); err != nil {
		return err
	}
	for _, res := range NewScorecard(r).Sorted {
		var renewal, leaf string
		if m := res.Mar2027; m != nil {
			if m.RenewalCutoff != nil {
				renewal = isoDate(*m.RenewalCutoff)
			}
			if !m.LeafNotAfter.IsZero() {
				leaf = isoDate(m.LeafNotAfter)
			}
		}
		if leaf == "" && res.Chain != nil && len(res.Chain.Served) > 0 && !res.Chain.Served[0].NotAfter.IsZero() {
			leaf = isoDate(res.Chain.Served[0].NotAfter)
		}
		broken := ""
		if res.PQC != nil {
			broken = strconv.FormatBool(res.PQC.PQHelloBreaks)
		}
		row := []string{
			res.Target, verdictCSV(res), verdictReason(res), caKeyTypes(res.Chain), leaf, renewal,
			strings.Join(groupsOK(res.PQC), ";"), broken,
		}
		for i, c := range row {
			row[i] = csvSafe(c)
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// verdictCSV is verdict() with an empty cell instead of an en dash.
func verdictCSV(r probe.Result) string {
	if v := verdict(r); v != dash {
		return v
	}
	return ""
}

// caKeyTypes lists the distinct key types of served CA certificates, sorted.
// CertInfo.KeyAlgorithm already carries the size (ECDSA-P256, RSA-2048).
func caKeyTypes(c *probe.Chain) string {
	if c == nil {
		return ""
	}
	var kt []string
	for _, ci := range c.Served {
		if ci.IsCA && ci.KeyAlgorithm != "" && !slices.Contains(kt, ci.KeyAlgorithm) {
			kt = append(kt, ci.KeyAlgorithm)
		}
	}
	slices.Sort(kt)
	return strings.Join(kt, ";")
}

func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}
