package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The landing page in site/ must stay static: no scripts, no frames and no
// request to another origin, and every local reference must exist.
var (
	external = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(src|srcset|poster|data)\s*=\s*["']?\s*(https?:)?//`),
		regexp.MustCompile(`(?i)url\(\s*["']?\s*(https?:)?//`),
		regexp.MustCompile(`(?i)<link\b[^>]*\bhref\s*=\s*["']?\s*(https?:)?//`),
		regexp.MustCompile(`(?i)@import\b`),
	}
	forbidden = regexp.MustCompile(`(?i)<\s*(script|iframe|object|embed)\b|\son[a-z]+\s*=`)
	localRef  = regexp.MustCompile(`(?i)(?:\b(?:href|src)\s*=\s*"|url\(\s*")([^"#?]+)`)
)

func siteFiles(t *testing.T) map[string]string {
	t.Helper()
	root := filepath.Join("..", "..", "site")
	files := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ext := filepath.Ext(p); !d.IsDir() && (ext == ".html" || ext == ".css") {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			files[p] = string(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"index.html", "style.css", "sample-scorecard.html"} {
		if _, ok := files[filepath.Join(root, want)]; !ok {
			t.Fatalf("site/%s is missing", want)
		}
	}
	return files
}

func TestSiteIsStatic(t *testing.T) {
	for p, body := range siteFiles(t) {
		if m := forbidden.FindString(body); m != "" {
			t.Errorf("%s: scripts and inline handlers are not allowed: %q", p, m)
		}
		for _, re := range external {
			if m := re.FindString(body); m != "" {
				t.Errorf("%s: external request: %q", p, m)
			}
		}
	}
}

func TestSiteLocalReferencesExist(t *testing.T) {
	for p, body := range siteFiles(t) {
		for _, m := range localRef.FindAllStringSubmatch(body, -1) {
			ref := m[1]
			if ref == "" || strings.Contains(ref, ":") || strings.HasPrefix(ref, "//") {
				continue // other schemes (https:, mailto:) are links, not requests
			}
			if ref == "./" {
				ref = "index.html"
			}
			if _, err := os.Stat(filepath.Join(filepath.Dir(p), ref)); err != nil {
				t.Errorf("%s: %q does not exist", p, m[1])
			}
		}
	}
}

func TestIndexHasCSP(t *testing.T) {
	body := siteFiles(t)[filepath.Join("..", "..", "site", "index.html")]
	if !strings.Contains(body, `http-equiv="Content-Security-Policy" content="default-src 'none';`) {
		t.Error("site/index.html must keep its default-src 'none' Content-Security-Policy")
	}
}

// llms.txt is the plain-text page for agents: Markdown in the llms.txt
// format, linked from the landing page, with the same key facts.
func TestLLMSTxt(t *testing.T) {
	root := filepath.Join("..", "..", "site")
	b, err := os.ReadFile(filepath.Join(root, "llms.txt"))
	if err != nil {
		t.Fatal(err)
	}
	body := string(b)
	if !strings.HasPrefix(body, "# qshift\n\n> ") {
		t.Error("llms.txt must start with an H1 and a blockquote summary")
	}
	for _, fact := range []string{"2027-03-15", "2027-02-23", "2026-12-15", "brew install --cask uddeshya-world/tap/qshift", "Exit codes"} {
		if !strings.Contains(body, fact) {
			t.Errorf("llms.txt is missing %q", fact)
		}
	}
	if strings.Contains(body, "<script") {
		t.Error("llms.txt must stay plain text")
	}
	index := siteFiles(t)[filepath.Join(root, "index.html")]
	if !strings.Contains(index, `rel="alternate" type="text/markdown" href="llms.txt"`) {
		t.Error("index.html must link llms.txt with rel=alternate")
	}
}
