package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func ctServer(t *testing.T, body string) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s
}

func runDiscover(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	root := newRoot()
	var out, errb bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errb)
	root.SetArgs(append([]string{"discover", "ct"}, args...))
	err := root.Execute()
	return out.String(), errb.String(), err
}

func TestDiscoverCTOutputs(t *testing.T) {
	fx, err := os.ReadFile("../../internal/discovery/ct/testdata/crtsh_example.json")
	if err != nil {
		t.Fatal(err)
	}
	s := ctServer(t, string(fx))
	dir := t.TempDir()
	targets := filepath.Join(dir, "targets.txt")
	js := filepath.Join(dir, "ct.json")
	stdout, stderr, err := runDiscover(t, "--ct-url", s.URL, "--include-expired", "-o", targets, "--json", js, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if stdout != "" || !strings.Contains(stderr, "contacting") {
		t.Errorf("stdout=%q stderr=%q", stdout, stderr)
	}
	b, _ := os.ReadFile(targets)
	want := "api.example.com\nexample.com\nold.example.com\nwww.example.com\n"
	if string(b) != want {
		t.Errorf("targets = %q", b)
	}
	var doc struct {
		Results []struct {
			Domain string `json:"domain"`
			Names  []struct {
				Name string `json:"name"`
			} `json:"names"`
		} `json:"results"`
	}
	jb, _ := os.ReadFile(js)
	if err := json.Unmarshal(jb, &doc); err != nil || len(doc.Results) != 1 || doc.Results[0].Domain != "example.com" || len(doc.Results[0].Names) != 6 {
		t.Errorf("json: %v %s", err, jb)
	}
}

func TestDiscoverCTStdoutAndDevNull(t *testing.T) {
	s := ctServer(t, `[{"id":1,"issuer_name":"X","common_name":"a.example.com","name_value":"a.example.com","not_before":"2026-01-01T00:00:00","not_after":"2999-01-01T00:00:00"}]`)
	out, _, err := runDiscover(t, "--ct-url", s.URL, "example.com")
	if err != nil || out != "a.example.com\n" {
		t.Fatalf("out=%q err=%v", out, err)
	}
	if _, _, err := runDiscover(t, "--ct-url", s.URL, "-o", os.DevNull, "--json", os.DevNull, "example.com"); err != nil {
		t.Fatalf("/dev/null: %v", err)
	}
}

func TestDiscoverCTEmptyAndErrors(t *testing.T) {
	s := ctServer(t, `[]`)
	out, errs, err := runDiscover(t, "--ct-url", s.URL, "example.com")
	if err != nil || out != "" || !strings.Contains(errs, "no hostnames found") {
		t.Fatalf("out=%q err=%q %v", out, errs, err)
	}
	if _, _, err := runDiscover(t, "--ct-url", s.URL, "--wildcards=x", "example.com"); err == nil {
		t.Error("bad --wildcards accepted")
	}
	if _, _, err := runDiscover(t, "--ct-url", s.URL, "nodots"); err == nil {
		t.Error("bad domain accepted")
	}
	bad := ctServer(t, "oops")
	if _, _, err := runDiscover(t, "--ct-url", bad.URL, "example.com"); err == nil {
		t.Error("malformed JSON accepted")
	}
}
