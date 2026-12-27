package evidence

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uddeshya-world/qshift/internal/frameworks"
)

var testNow = time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)

const probeFixture = "../../action/testdata/probe-warn.json"

func testFrameworks(t *testing.T) []frameworks.Framework {
	t.Helper()
	all, err := frameworks.LoadFS(os.DirFS("../frameworks/testdata"), ".")
	if err != nil {
		t.Fatal(err)
	}
	return all
}

func opts(t *testing.T, out string) Options {
	return Options{ProbePath: probeFixture, OutDir: out, Now: testNow, Version: "v9.9.9", Org: "Example Org"}
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestBuildProbeOnlyWithFrameworks(t *testing.T) {
	out := filepath.Join(t.TempDir(), "pack")
	o := opts(t, out)
	o.Frameworks = testFrameworks(t)
	o.ZipPath = filepath.Join(t.TempDir(), "pack.zip")
	if err := Build(o); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"cbom.json", "scorecard.html", "scorecard.md", "scorecard.csv", "inputs/probe.json", "README.txt", "frameworks.md", "MANIFEST.sha256"} {
		if _, err := os.Stat(filepath.Join(out, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	for _, f := range []string{"plan.json", "plan.html", "inputs/scan.json"} {
		if _, err := os.Stat(filepath.Join(out, f)); err == nil {
			t.Errorf("%s must not exist without the inputs for it", f)
		}
	}
	if string(mustRead(t, probeFixture)) != read(t, filepath.Join(out, "inputs/probe.json")) {
		t.Error("input copy is not byte-identical")
	}

	fw := read(t, filepath.Join(out, "frameworks.md"))
	// Sorted by id: TEST-FW-0 before TEST-FW-1.
	if strings.Index(fw, "## TEST-FW-0") > strings.Index(fw, "## TEST-FW-1") || !strings.Contains(fw, "## TEST-FW-1") {
		t.Errorf("frameworks not sorted:\n%s", fw)
	}
	for _, want := range []string{
		"- inventory: cbom.json, scorecard.html",
		"- key-management: not covered by this pack",
		"- crypto-agility: not covered by this pack",
		"- tls-config: scorecard.html",
		"- certificate-lifecycle: scorecard.html (renewal cutoffs)",
		"- pqc: scorecard.html (hybrid key-exchange columns)",
		"> Maintain an inventory of cryptographic assets.",
		"- URL: https://example.org/fw1",
		"- Checked: 2026-12-27",
	} {
		if !strings.Contains(fw, want) {
			t.Errorf("frameworks.md lacks %q:\n%s", want, fw)
		}
	}

	rd := read(t, filepath.Join(out, "README.txt"))
	for _, want := range []string{
		"Organisation: Example Org", "2026-12-27T10:00:00Z", "qshift v9.9.9",
		"sha256: " + sha([]byte(mustRead(t, probeFixture))), "original name: probe-warn.json",
		"CHROME-P256-CA-2027", "https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o",
		"WARN     2", "PASS     3", "What this pack does not show",
		"not listed in inputs/probe.json", "Application source code was not scanned", /* absent: scan-only text */
	} {
		if want == "Application source code was not scanned" {
			if strings.Contains(rd, want) {
				t.Errorf("README claims a scan that was not given")
			}
			continue
		}
		if !strings.Contains(rd, want) {
			t.Errorf("README lacks %q:\n%s", want, rd)
		}
	}
	if !strings.Contains(rd, "No file scan was given") || !strings.Contains(rd, "No migration plan is included") {
		t.Errorf("README must state missing scan and plan:\n%s", rd)
	}

	bad, n, err := Verify(out)
	if err != nil || len(bad) != 0 || n != 7 {
		t.Fatalf("verify: %v %v %d", bad, err, n)
	}

	zr, err := zip.OpenReader(o.ZipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	if len(zr.File) != 8 || !strings.HasPrefix(zr.File[0].Name, "pack/") {
		t.Errorf("zip entries: %d first %s", len(zr.File), zr.File[0].Name)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestOnlyReadmeCarriesTheTimestamp(t *testing.T) {
	a, b := filepath.Join(t.TempDir(), "a"), filepath.Join(t.TempDir(), "b")
	oa, ob := opts(t, a), opts(t, b)
	ob.Now = testNow.Add(48 * time.Hour)
	if err := Build(oa); err != nil {
		t.Fatal(err)
	}
	if err := Build(ob); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(a)
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if e.Name() == "README.txt" || e.Name() == ManifestName {
			continue // the manifest hashes the README
		}
		if read(t, filepath.Join(a, e.Name())) != read(t, filepath.Join(b, e.Name())) {
			t.Errorf("%s differs between builds with different --now", e.Name())
		}
	}
	if read(t, filepath.Join(a, "README.txt")) == read(t, filepath.Join(b, "README.txt")) {
		t.Error("README should carry the time")
	}
}

func TestRefusals(t *testing.T) {
	dir := t.TempDir()
	if err := Build(Options{OutDir: filepath.Join(dir, "x"), Now: testNow}); err == nil {
		t.Error("no inputs must fail")
	}
	full := filepath.Join(dir, "full")
	if err := os.MkdirAll(full, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(full, "keep"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := Build(opts(t, full)); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Errorf("non-empty out: %v", err)
	}
	empty := filepath.Join(dir, "empty")
	if err := os.MkdirAll(empty, 0o755); err != nil {
		t.Fatal(err)
	}
	o := opts(t, empty)
	o.ZipPath = filepath.Join(empty, "in.zip")
	if err := Build(o); err == nil || !strings.Contains(err.Error(), "inside --out") {
		t.Errorf("zip inside out: %v", err)
	}
	o = opts(t, empty)
	o.ProbePath = filepath.Join(dir, "missing.json")
	if err := Build(o); err == nil {
		t.Error("missing input must fail")
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"tool":"other"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	o.ProbePath = bad
	if err := Build(o); err == nil {
		t.Error("non-probe input must fail")
	}
	if entries, _ := os.ReadDir(empty); len(entries) != 0 {
		t.Error("a failed build must leave --out empty")
	}
}

func TestVerifyDetectsTamperingMissingAndExtra(t *testing.T) {
	out := filepath.Join(t.TempDir(), "pack")
	if err := Build(opts(t, out)); err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		bad, _, err := Verify(out)
		if err != nil || len(bad) != 1 || !strings.Contains(bad[0], want) {
			t.Fatalf("want %q, got %v %v", want, bad, err)
		}
	}
	p := filepath.Join(out, "cbom.json")
	orig := mustRead(t, p)
	if err := os.WriteFile(p, append(orig, ' '), 0o644); err != nil {
		t.Fatal(err)
	}
	check("cbom.json: hash mismatch")
	if err := os.WriteFile(p, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	extra := filepath.Join(out, "extra.txt")
	if err := os.WriteFile(extra, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	check("extra.txt: not in manifest")
	_ = os.Remove(extra)
	if err := os.Remove(filepath.Join(out, "scorecard.csv")); err != nil {
		t.Fatal(err)
	}
	check("scorecard.csv: missing")

	if err := os.WriteFile(filepath.Join(out, ManifestName), []byte("garbage\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Verify(out); err == nil {
		t.Error("malformed manifest must be an error")
	}
	if err := os.WriteFile(filepath.Join(out, ManifestName), []byte(strings.Repeat("a", 64)+"  ../etc/passwd\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Verify(out); err == nil {
		t.Error("path escape must be an error")
	}
	if _, _, err := Verify(t.TempDir()); err == nil {
		t.Error("missing manifest must be an error")
	}
}

func TestManifestIsSha256sumFormatAndSorted(t *testing.T) {
	out := filepath.Join(t.TempDir(), "pack")
	if err := Build(opts(t, out)); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(read(t, filepath.Join(out, ManifestName))), "\n")
	prev := ""
	for _, l := range lines {
		if len(l) < 67 || l[64:66] != "  " {
			t.Fatalf("bad line %q", l)
		}
		if name := l[66:]; name <= prev || name == ManifestName {
			t.Errorf("unsorted or self-listed: %q after %q", name, prev)
		} else {
			prev = name
		}
	}
}
