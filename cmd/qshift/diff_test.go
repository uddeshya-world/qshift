package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uddeshya-world/qshift/internal/deadlines"
	"github.com/uddeshya-world/qshift/internal/discovery/probe"
)

func writeProbe(t *testing.T, dir, name string, st probe.Mar2027Status) string {
	t.Helper()
	rs := []probe.Result{{Target: "a.example:443", Mar2027: &probe.Mar2027{Status: st}}}
	rep := probe.NewReport("v1", "chrome", time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC), deadlines.ChromeP256CADistrust, rs)
	var b bytes.Buffer
	if err := rep.WriteJSON(&b); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// runDiff returns stdout and the exit code (0, exitError code, or 1 for a plain error).
func runDiff(t *testing.T, args ...string) (string, int) {
	t.Helper()
	cmd := newRoot()
	cmd.SetArgs(append([]string{"diff"}, args...))
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	err := cmd.ExecuteContext(context.Background())
	var ee exitError
	switch {
	case err == nil:
		return out.String(), 0
	case errors.As(err, &ee):
		return out.String(), ee.code
	}
	return out.String(), 1
}

func TestDiffExitCodes(t *testing.T) {
	dir := t.TempDir()
	pass := writeProbe(t, dir, "pass.json", probe.StatusPass)
	fail := writeProbe(t, dir, "fail.json", probe.StatusFail)
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"tool":"other"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		args []string
		want int
	}{
		{[]string{pass, pass}, 0},
		{[]string{pass, fail}, 2},
		{[]string{fail, pass}, 0},
		{[]string{fail, pass, "--fail-on", "any"}, 2},
		{[]string{pass, fail, "--fail-on", "none"}, 0},
		{[]string{pass, fail, "--fail-on", "bogus"}, 1},
		{[]string{pass, bad}, 1},
		{[]string{pass, filepath.Join(dir, "missing.json")}, 1},
		{[]string{pass}, 1},
	} {
		if _, got := runDiff(t, c.args...); got != c.want {
			t.Errorf("%v: exit %d want %d", c.args, got, c.want)
		}
	}
}

func TestDiffOutputs(t *testing.T) {
	dir := t.TempDir()
	pass := writeProbe(t, dir, "pass.json", probe.StatusPass)
	fail := writeProbe(t, dir, "fail.json", probe.StatusFail)

	out, code := runDiff(t, pass, fail)
	if code != 2 || !strings.Contains(out, "Regressions (1)") {
		t.Errorf("text: code %d\n%s", code, out)
	}
	out, _ = runDiff(t, pass, fail, "--json", "-")
	if !strings.Contains(out, `"tool": "qshift diff"`) || strings.Contains(out, "Regressions (") {
		t.Errorf("json stdout:\n%s", out)
	}
	md := filepath.Join(dir, "d.md")
	if _, code := runDiff(t, pass, fail, "--md", md); code != 2 {
		t.Errorf("md exit %d", code)
	}
	if b, err := os.ReadFile(md); err != nil || !strings.Contains(string(b), "## Q-Shift drift") {
		t.Errorf("md file: %v %s", err, b)
	}
	if _, code := runDiff(t, pass, fail, "--json", "-", "--md", "-"); code != 1 {
		t.Errorf("both stdout: exit %d", code)
	}
}
