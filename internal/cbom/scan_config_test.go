package cbom

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/uddeshya-world/qshift/internal/discovery/files"
)

// Config findings have no exact CycloneDX 1.7.2 representation (a protocol
// asset needs a concrete endpoint and negotiated version; configured groups
// have no home outside cipherSuites), so they are omitted and counted.
func TestFromScanOmitsTLSConfigFindings(t *testing.T) {
	dir := t.TempDir()
	conf := "ssl_protocols TLSv1.2;\nssl_ecdh_curve X25519;\nssl_certificate a.crt;\n"
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := files.Scan(context.Background(), "test", []string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Summary.ByKind[files.KindTLSConfig] != 3 {
		t.Fatalf("setup: %+v", rep.Summary)
	}
	b := FromScan(rep, time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC))
	doc := render(t, b)
	validate(t, schema(t), doc)
	checkRefs(t, b)
	if len(b.Components) != 0 {
		t.Errorf("components = %d, want 0", len(b.Components))
	}
	omitted := ""
	for _, p := range b.Metadata.Properties {
		if p.Name == "qshift:summary:omitted-from-cbom" {
			omitted = p.Value
		}
	}
	if omitted != "3" {
		t.Errorf("omitted = %q, want 3", omitted)
	}
	if strings.Contains(string(doc), "TLSCONF") {
		t.Error("config rule leaked into CBOM")
	}
}
