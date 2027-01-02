package probe

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/uddeshya-world/qshift/internal/testutil/tlstest"
)

func TestIsPublic(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{"8.8.8.8", true},
		{"9.255.255.255", true}, {"10.0.0.0", false}, {"10.255.255.255", false}, {"11.0.0.0", true},
		{"100.63.255.255", true}, {"100.64.0.0", false}, {"100.127.255.255", false}, {"100.128.0.0", true},
		{"172.15.255.255", true}, {"172.16.0.0", false}, {"172.31.255.255", false}, {"172.32.0.0", true},
		{"192.168.1.1", false}, {"127.0.0.1", false}, {"0.0.0.0", false}, {"169.254.169.254", false},
		{"198.17.255.255", true}, {"198.18.0.0", false}, {"198.19.255.255", false}, {"198.20.0.0", true},
		{"223.255.255.255", true}, {"224.0.0.1", false}, {"255.255.255.255", false},
		{"2606:4700:4700::1111", true}, {"2001:4860:4860::8888", true},
		{"::1", false}, {"::", false}, {"fe80::1", false}, {"fd00::1", false}, {"ff02::1", false},
		{"fe80::1%eth0", false}, {"2606:4700:4700::1111%eth0", false},
		{"64:ff9b::a00:1", false}, {"2002:a00:1::", false}, {"2001::1", false}, {"2001:db8::1", false},
		{"::ffff:10.0.0.1", false}, {"::ffff:8.8.8.8", true},
	}
	for _, tc := range tests {
		if got := isPublic(netip.MustParseAddr(tc.addr)); got != tc.want {
			t.Errorf("isPublic(%s) = %v, want %v", tc.addr, got, tc.want)
		}
	}
	if isPublic(netip.Addr{}) {
		t.Error("the zero address is public")
	}
}

// The target is a name, so this covers the lookup as well as literal addresses.
func TestPublicOnlyNeverConnects(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	for _, host := range []string{"127.0.0.1", "localhost"} {
		r := Probe(context.Background(), Target{Host: host, Port: port}, Options{Timeout: 2 * time.Second, PublicOnly: true})
		if !strings.Contains(r.Error, ErrNotPublic.Error()) {
			t.Errorf("%s: error = %q", host, r.Error)
		}
		if r.TLS != nil || r.Chain != nil || r.PQC != nil {
			t.Errorf("%s: a refused target has results: %+v", host, r)
		}
	}
	if n := accepted.Load(); n != 0 {
		t.Fatalf("%d connections reached the private listener", n)
	}

	// Without the option the same listener is contacted.
	Probe(context.Background(), Target{Host: "127.0.0.1", Port: port}, Options{Timeout: 2 * time.Second})
	if accepted.Load() == 0 {
		t.Fatal("the control run never connected, so this test proves nothing")
	}
}

func TestPublicOnlyRefusesCustomDial(t *testing.T) {
	called := false
	dial := func(context.Context, string, string) (net.Conn, error) {
		called = true
		return nil, errors.New("dialed")
	}
	r := Probe(context.Background(), Target{Host: "example.invalid", Port: "443"}, Options{PublicOnly: true, Dial: dial})
	if called || !strings.Contains(r.Error, "custom Dial") {
		t.Fatalf("called=%v error=%q", called, r.Error)
	}
}

// A name can turn private between handshakes. That must void the whole result,
// not look like post-quantum breakage or a missing hybrid group.
func TestRefusalDuringProbeVoidsResult(t *testing.T) {
	root := tlstest.NewCA(t, "Test Root", "p384", nil)
	leaf, key := tlstest.NewLeaf(t, root, time.Now().Add(24*time.Hour))
	addr := tlstest.StartTLS(t, []*x509.Certificate{leaf}, key, nil)

	// Handshakes: 1 classical, 2 post-quantum, 3 to 5 one hybrid group each.
	for refuseAt := 1; refuseAt <= 5; refuseAt++ {
		calls := 0
		dial := func(ctx context.Context, network, a string) (net.Conn, error) {
			calls++
			if calls == refuseAt {
				return nil, &net.OpError{Op: "dial", Net: network, Err: ErrNotPublic}
			}
			return (&net.Dialer{}).DialContext(ctx, network, a)
		}
		r := Probe(context.Background(), mustTarget(t, addr), Options{
			Timeout: 3 * time.Second, Roots: tlstest.Pool(root.Cert), Dial: dial,
		})
		if !strings.Contains(r.Error, ErrNotPublic.Error()) || r.TLS != nil || r.PQC != nil || r.Chain != nil {
			t.Errorf("refusal at handshake %d: %+v", refuseAt, r)
		}
	}
}
