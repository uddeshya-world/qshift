package ct

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

func fixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/crtsh_example.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func client(url string) *Client {
	c := New("v-test", 5*time.Second)
	c.BaseURL = url
	c.Backoff = time.Millisecond
	c.Now = func() time.Time { return testNow }
	return c
}

func serve(t *testing.T, body []byte) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(s.Close)
	return s
}

func TestDedupeSortForeignAndExpired(t *testing.T) {
	s := serve(t, fixture(t))
	res, err := client(s.URL).Discover(context.Background(), "Example.COM.", Options{})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"api.example.com", "example.com", "www.example.com"}
	if !reflect.DeepEqual(res.Targets(), want) {
		t.Fatalf("targets = %v, want %v", res.Targets(), want)
	}
	var names []string
	for _, n := range res.Names {
		names = append(names, n.Name)
	}
	wantNames := []string{"*.dev.example.com", "*.example.com", "api.example.com", "example.com", "www.example.com"}
	if !reflect.DeepEqual(names, wantNames) {
		t.Fatalf("names = %v, want %v", names, wantNames)
	}
	// 1001 appears twice in the fixture and the server answers both queries
	// with it; it is counted once.
	if res.CertCount != 4 {
		t.Errorf("cert count = %d, want 4", res.CertCount)
	}
	www := res.Names[4]
	if www.CertCount != 2 || www.FirstSeen != "2026-10-01T00:00:00Z" || www.LastSeen != "2027-03-01T00:00:00Z" {
		t.Errorf("www = %+v", www)
	}
	if len(www.Issuers) != 1 {
		t.Errorf("issuers = %v", www.Issuers)
	}
	if ex := res.Names[3]; len(ex.Issuers) != 2 || ex.Issuers[0] > ex.Issuers[1] {
		t.Errorf("issuers not sorted unique: %v", ex.Issuers)
	}
	if res.QueriedAt != "2026-12-27T12:00:00Z" || res.Source != "crt.sh" {
		t.Errorf("meta = %+v", res)
	}
}

func TestExpired(t *testing.T) {
	s := serve(t, fixture(t))
	res, err := client(s.URL).Discover(context.Background(), "example.com", Options{IncludeExpired: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(res.Targets(), ","), "old.example.com") {
		t.Fatalf("expired name missing: %v", res.Targets())
	}
}

func TestWildcards(t *testing.T) {
	s := serve(t, fixture(t))
	res, err := client(s.URL).Discover(context.Background(), "example.com", Options{Wildcards: WildcardBase})
	if err != nil {
		t.Fatal(err)
	}
	// dev.example.com appears only as a wildcard; base mode adds it.
	want := []string{"api.example.com", "dev.example.com", "example.com", "www.example.com"}
	if !reflect.DeepEqual(res.Targets(), want) {
		t.Fatalf("targets = %v, want %v", res.Targets(), want)
	}
	for _, n := range res.Names {
		if n.Wildcard != strings.HasPrefix(n.Name, "*.") {
			t.Errorf("wildcard flag wrong for %s", n.Name)
		}
	}
}

func TestMalformedJSON(t *testing.T) {
	s := serve(t, []byte(`<html>not json`))
	_, err := client(s.URL).Discover(context.Background(), "example.com", Options{})
	if err == nil || !strings.Contains(err.Error(), "malformed JSON") {
		t.Fatalf("err = %v", err)
	}
}

func TestRetryOn429(t *testing.T) {
	var n atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "qshift/v-test" {
			t.Errorf("User-Agent = %q", r.Header.Get("User-Agent"))
		}
		if n.Add(1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`[]`))
	}))
	defer s.Close()
	if _, err := client(s.URL).Discover(context.Background(), "example.com", Options{}); err != nil {
		t.Fatal(err)
	}
	if n.Load() != 3 { // 429 + retry for the first query, one call for the second
		t.Fatalf("requests = %d, want 3", n.Load())
	}
}

func TestGivesUpAfterOneRetry(t *testing.T) {
	var n atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer s.Close()
	_, err := client(s.URL).Discover(context.Background(), "example.com", Options{})
	if err == nil || !strings.Contains(err.Error(), "502") {
		t.Fatalf("err = %v", err)
	}
	if n.Load() != 2 {
		t.Fatalf("requests = %d, want 2", n.Load())
	}
}

func TestOversize(t *testing.T) {
	s := serve(t, bytes.Repeat([]byte(" "), 4096))
	c := client(s.URL)
	c.MaxBytes = 1024
	_, err := c.Discover(context.Background(), "example.com", Options{})
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("err = %v", err)
	}
}

func TestEmpty(t *testing.T) {
	for _, body := range []string{`[]`, ``} {
		s := serve(t, []byte(body))
		res, err := client(s.URL).Discover(context.Background(), "example.com", Options{})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Targets()) != 0 || res.Names == nil || res.CertCount != 0 {
			t.Fatalf("res = %+v", res)
		}
	}
}

func TestNormalizeDomain(t *testing.T) {
	for _, bad := range []string{"", "localhost", "10.0.0.1", "a b.com", "exa$mple.com"} {
		if _, err := NormalizeDomain(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if d, err := NormalizeDomain("*.Example.com."); err != nil || d != "example.com" {
		t.Errorf("got %q, %v", d, err)
	}
}

func TestQueryExcludesExpired(t *testing.T) {
	for _, include := range []bool{false, true} {
		var got []string
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got = append(got, r.URL.Query().Get("q")+"|"+r.URL.Query().Get("exclude"))
			_, _ = w.Write([]byte("[]"))
		}))
		if _, err := client(s.URL).Discover(context.Background(), "example.com", Options{IncludeExpired: include}); err != nil {
			t.Fatal(err)
		}
		s.Close()
		want := []string{"%.example.com|expired", "example.com|expired"}
		if include {
			want = []string{"%.example.com|", "example.com|"}
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("include=%v: queries = %v, want %v", include, got, want)
		}
	}
}

func TestCappedReplyIsReported(t *testing.T) {
	var b strings.Builder
	b.WriteString("[")
	for i := 0; i < CapRows; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"id":%d,"name_value":"h%d.example.com","issuer_name":"CN=X","not_before":"2026-10-01T00:00:00","not_after":"2027-06-01T00:00:00"}`, i+1, i)
	}
	b.WriteString("]")
	s := serve(t, []byte(b.String()))
	c := client(s.URL)
	var log strings.Builder
	c.Log = &log
	res, err := c.Discover(context.Background(), "example.com", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(res.Capped, []string{"%.example.com", "example.com"}) {
		t.Errorf("capped = %v", res.Capped)
	}
	if !strings.Contains(log.String(), "probably cut") {
		t.Errorf("no warning on stderr: %s", log.String())
	}
	small := serve(t, fixture(t))
	if res, err := client(small.URL).Discover(context.Background(), "example.com", Options{}); err != nil || res.Capped != nil {
		t.Errorf("small reply marked capped: %v %v", res.Capped, err)
	}
}
