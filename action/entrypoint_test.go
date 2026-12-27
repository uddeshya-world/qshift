package action

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// fakeQshift mimics the flags the entry script passes. FAKE_EXIT sets its exit code,
// FAKE_PROBE names the fixture to copy; FAKE_PROBE=none writes no probe file.
const fakeQshift = `#!/usr/bin/env bash
while [ $# -gt 0 ]; do
  case "$1" in
    --json) json=$2; shift ;;
    --md) md=$2; shift ;;
    -o) html=$2; shift ;;
  esac
  shift
done
if [ "$FAKE_PROBE" != none ]; then cp "$FAKE_PROBE" "$json"; fi
echo "## fake summary" > "$md"
echo "<html></html>" > "$html"
exit "${FAKE_EXIT:-0}"
`

type result struct {
	code    int
	out     string
	summary string
	outputs string
	dir     string
}

func run(t *testing.T, env map[string]string) result {
	t.Helper()
	for _, tool := range []string{"bash", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not on PATH", tool)
		}
	}
	script, err := filepath.Abs("entrypoint.sh")
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	ws := filepath.Join(tmp, "ws")
	if err := os.Mkdir(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ws, "domains.txt"), []byte("example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fake := filepath.Join(tmp, "fake-qshift")
	if err := os.WriteFile(fake, []byte(fakeQshift), 0o755); err != nil {
		t.Fatal(err)
	}
	summary := filepath.Join(tmp, "summary.md")
	outputs := filepath.Join(tmp, "output.txt")

	cmd := exec.Command("bash", script)
	cmd.Env = append(os.Environ(),
		"GITHUB_WORKSPACE="+ws,
		"GITHUB_STEP_SUMMARY="+summary,
		"GITHUB_OUTPUT="+outputs,
		"QSHIFT_CMD="+fake,
		"INPUT_DOMAINS_FILE=domains.txt",
		"INPUT_FAIL_ON=fail",
		"INPUT_HTML_OUT=qshift-scorecard.html",
	)
	for k, v := range env {
		if k == "FAKE_PROBE" && v != "none" {
			v, _ = filepath.Abs(filepath.Join("testdata", v))
		}
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	code := 0
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
	return result{code, buf.String(), read(summary), read(outputs), ws}
}

func TestFailOnMatrix(t *testing.T) {
	fixtures := map[string]struct {
		file   string
		counts string
		// expected exit code per fail-on
		fail, warn, none int
	}{
		"fail": {"probe-fail.json", `{"fail":1,"warn":2,"pass":3,"unknown":0,"errors":1}`, 1, 1, 0},
		"warn": {"probe-warn.json", `{"fail":0,"warn":2,"pass":3,"unknown":0,"errors":0}`, 0, 1, 0},
		"pass": {"probe-pass.json", `{"fail":0,"warn":0,"pass":4,"unknown":0,"errors":0}`, 0, 0, 0},
	}
	for name, f := range fixtures {
		for mode, want := range map[string]int{"fail": f.fail, "warn": f.warn, "none": f.none} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				exit := "0"
				if name == "fail" {
					exit = "2"
				}
				r := run(t, map[string]string{"FAKE_PROBE": f.file, "FAKE_EXIT": exit, "INPUT_FAIL_ON": mode})
				if r.code != want {
					t.Fatalf("exit %d, want %d\n%s", r.code, want, r.out)
				}
				if want == 1 && !strings.Contains(r.out, "::error::") {
					t.Errorf("no ::error:: line:\n%s", r.out)
				}
				if !strings.Contains(r.summary, "## fake summary") {
					t.Errorf("step summary missing: %q", r.summary)
				}
				if !strings.Contains(r.outputs, "scorecard-path=qshift-scorecard.html\n") ||
					!strings.Contains(r.outputs, "verdict-counts="+f.counts+"\n") {
					t.Errorf("outputs wrong: %q", r.outputs)
				}
				if _, err := os.Stat(filepath.Join(r.dir, "qshift-scorecard.html")); err != nil {
					t.Errorf("scorecard missing: %v", err)
				}
				left, _ := filepath.Glob(filepath.Join(r.dir, ".qshift-*"))
				if len(left) != 0 {
					t.Errorf("temp files left: %v", left)
				}
			})
		}
	}
}

func TestInvalidInputs(t *testing.T) {
	cases := map[string]map[string]string{
		"bad fail-on":          {"INPUT_FAIL_ON": "sometimes"},
		"absolute domains":     {"INPUT_DOMAINS_FILE": "/etc/passwd"},
		"traversal domains":    {"INPUT_DOMAINS_FILE": "../domains.txt"},
		"nested traversal":     {"INPUT_DOMAINS_FILE": "a/../../x"},
		"traversal html":       {"INPUT_HTML_OUT": "../out.html"},
		"missing domains file": {"INPUT_DOMAINS_FILE": "nope.txt"},
	}
	for name, env := range cases {
		t.Run(name, func(t *testing.T) {
			env["FAKE_PROBE"] = "probe-pass.json"
			r := run(t, env)
			if r.code != 1 || !strings.Contains(r.out, "::error::") {
				t.Fatalf("exit %d, want 1 with ::error::\n%s", r.code, r.out)
			}
			if r.outputs != "" {
				t.Errorf("outputs written on invalid input: %q", r.outputs)
			}
		})
	}
}

func TestMissingProbeJSON(t *testing.T) {
	r := run(t, map[string]string{"FAKE_PROBE": "none", "FAKE_EXIT": "1"})
	if r.code != 1 || !strings.Contains(r.out, "::error::qshift wrote no probe results") {
		t.Fatalf("exit %d\n%s", r.code, r.out)
	}
}

func TestUnreachableTargetsWarnOnly(t *testing.T) {
	r := run(t, map[string]string{"FAKE_PROBE": "probe-pass.json", "FAKE_EXIT": "1"})
	if r.code != 0 {
		t.Fatalf("exit %d, want 0\n%s", r.code, r.out)
	}
	if !strings.Contains(r.out, "::warning::") {
		t.Errorf("no ::warning:: line:\n%s", r.out)
	}
	if !strings.Contains(r.outputs, "verdict-counts=") {
		t.Errorf("outputs missing: %q", r.outputs)
	}
}

func TestUnexpectedExitCode(t *testing.T) {
	r := run(t, map[string]string{"FAKE_PROBE": "probe-pass.json", "FAKE_EXIT": "7"})
	if r.code != 1 || !strings.Contains(r.out, "::error::") {
		t.Fatalf("exit %d\n%s", r.code, r.out)
	}
}

type actionFile struct {
	Inputs  map[string]any `yaml:"inputs"`
	Outputs map[string]any `yaml:"outputs"`
	Runs    struct {
		Using string `yaml:"using"`
		Steps []struct {
			Run string            `yaml:"run"`
			Env map[string]string `yaml:"env"`
		} `yaml:"steps"`
	} `yaml:"runs"`
}

func TestActionYAMLMatchesDocs(t *testing.T) {
	raw, err := os.ReadFile("../action.yml")
	if err != nil {
		t.Fatal(err)
	}
	var a actionFile
	if err := yaml.Unmarshal(raw, &a); err != nil {
		t.Fatal(err)
	}
	if a.Runs.Using != "composite" {
		t.Errorf("runs.using = %q, want composite", a.Runs.Using)
	}
	docBytes, err := os.ReadFile("../docs/ci.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(docBytes)
	if len(a.Inputs) == 0 || len(a.Outputs) == 0 {
		t.Fatal("action.yml has no inputs or outputs")
	}
	for name := range a.Inputs {
		if !strings.Contains(doc, "`"+name+"`") {
			t.Errorf("input %q not documented in docs/ci.md", name)
		}
	}
	for name := range a.Outputs {
		if !strings.Contains(doc, "`"+name+"`") {
			t.Errorf("output %q not documented in docs/ci.md", name)
		}
	}

	// No ${{ }} inside run: bodies (script-injection hardening).
	for _, s := range a.Runs.Steps {
		if strings.Contains(s.Run, "${{") {
			t.Errorf("run script interpolates expressions: %q", s.Run)
		}
	}

	// The image tag appears once in action.yml and matches docs/ci.md.
	re := regexp.MustCompile(`ghcr\.io/uddeshya-world/qshift:[0-9][^\s"'` + "`" + `]*`)
	found := re.FindAllString(string(raw), -1)
	if len(found) != 1 {
		t.Fatalf("want exactly one pinned image in action.yml, got %v", found)
	}
	docTags := re.FindAllString(doc, -1)
	if len(docTags) == 0 {
		t.Fatal("docs/ci.md mentions no image tag")
	}
	for _, d := range docTags {
		if d != found[0] {
			t.Errorf("docs/ci.md tag %q != action.yml %q", d, found[0])
		}
	}
}
