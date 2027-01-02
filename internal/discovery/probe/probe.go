// Package probe performs active TLS handshakes against an endpoint to record
// its negotiated parameters, its post-quantum hybrid key-exchange support and
// its exposure to the Chrome P-256 CA distrust of 2027-03-15.
//
// The probe only completes standard TLS handshakes, the same traffic a browser
// sends, and closes the connection. It sends no application data.
package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"sort"
	"sync"
	"time"

	"github.com/uddeshya-world/qshift/internal/deadlines"
	"github.com/uddeshya-world/qshift/internal/truststore"
)

// Hybrid groups probed individually. Order is the report order.
var HybridGroups = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
}

// classicalGroups is what a pre-PQC client offers.
var classicalGroups = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}

// Options configures a probe run.
type Options struct {
	Timeout time.Duration
	// Roots replaces the system trust store when non-nil.
	Roots *x509.CertPool
	// AnchorLimits holds Chrome Root Store term limits keyed by anchor SHA-256.
	// Set it only with the Chrome store: paths ending at a limited anchor are
	// distrusted when the leaf's earliest SCT is after the limit.
	AnchorLimits map[string]truststore.Constraint
	// Deadline defaults to deadlines.ChromeP256CADistrust.At.
	Deadline time.Time
	// Now defaults to time.Now.
	Now func() time.Time
	// Dial defaults to a net.Dialer with Timeout.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// PublicOnly refuses to connect to any address that is not public unicast.
	// It applies to the default dialer and cannot be combined with Dial.
	PublicOnly bool
}

func (o Options) withDefaults() Options {
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	if o.Deadline.IsZero() {
		o.Deadline = deadlines.ChromeP256CADistrust.At
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	switch {
	case o.Dial == nil:
		d := &net.Dialer{Timeout: o.Timeout}
		if o.PublicOnly {
			d.ControlContext = publicOnlyControl
		}
		o.Dial = d.DialContext
	case o.PublicOnly:
		o.Dial = refuseCustomDial
	}
	return o
}

// GroupResult records whether the server completed a TLS 1.3 handshake when
// the client offered exactly one key-exchange group.
type GroupResult struct {
	Group     string `json:"group"`
	ID        uint16 `json:"id"`
	Supported bool   `json:"supported"`
	Error     string `json:"error,omitempty"`
}

// TLSInfo describes the handshake a modern PQC-capable client gets.
type TLSInfo struct {
	Version                   string `json:"version"`
	CipherSuite               string `json:"cipherSuite"`
	CipherSuiteID             uint16 `json:"cipherSuiteId"`
	NegotiatedGroup           string `json:"negotiatedGroup"`
	ClassicalGroup            string `json:"classicalNegotiatedGroup,omitempty"`
	HelloRetryRequest         bool   `json:"helloRetryRequest"`
	ClientHelloBytes          int    `json:"clientHelloBytes"`
	ClassicalClientHelloBytes int    `json:"classicalClientHelloBytes"`
}

// PQC summarizes post-quantum key-exchange readiness.
type PQC struct {
	HybridSupported bool          `json:"hybridSupported"`
	Groups          []GroupResult `json:"groups"`
	// PQHelloBreaks is set when a classical ClientHello succeeds but the
	// larger PQC-capable one fails: the signature of a middlebox or server that
	// mishandles a ClientHello split across TCP segments.
	PQHelloBreaks bool   `json:"pqHelloBreaksHandshake"`
	PQHelloError  string `json:"pqHelloError,omitempty"`
}

// Chain describes the served certificate chain and its verification.
type Chain struct {
	Served        []CertInfo `json:"served"`
	Verified      bool       `json:"verified"`
	VerifyError   string     `json:"verifyError,omitempty"`
	VerifiedPaths [][]string `json:"verifiedPaths,omitempty"` // SHA-256 fingerprints, leaf first
	Roots         []CertInfo `json:"roots,omitempty"`
}

// Result is the outcome of probing one target.
type Result struct {
	Target  string   `json:"target"`
	Host    string   `json:"host"`
	Port    string   `json:"port"`
	Error   string   `json:"error,omitempty"`
	TLS     *TLSInfo `json:"tls,omitempty"`
	PQC     *PQC     `json:"pqc,omitempty"`
	Chain   *Chain   `json:"chain,omitempty"`
	Mar2027 *Mar2027 `json:"mar2027,omitempty"`
}

type handshake struct {
	state      tls.ConnectionState
	helloBytes int
	err        error
}

// refused reports that PublicOnly stopped the connection. The name's addresses
// can change between handshakes, so one refusal voids the whole probe.
func (h handshake) refused() bool { return errors.Is(h.err, ErrNotPublic) }

// Probe runs every check against one target. Network failures are recorded
// in Result.Error rather than returned.
func Probe(ctx context.Context, t Target, opts Options) Result {
	o := opts.withDefaults()
	r := Result{Target: t.String(), Host: t.Host, Port: t.Port}

	classical := o.handshake(ctx, t, classicalGroups, tls.VersionTLS10)
	modern := o.handshake(ctx, t, nil, tls.VersionTLS10) // Go default: hybrid PQC shares
	if classical.err == nil && modern.err != nil && !modern.refused() {
		// Retry once so a transient failure is not reported as PQC breakage.
		modern = o.handshake(ctx, t, nil, tls.VersionTLS10)
	}
	for _, h := range []handshake{classical, modern} {
		if h.refused() {
			r.Error = h.err.Error()
			return r
		}
	}
	base := modern
	if base.err != nil {
		base = classical
	}
	if base.err != nil {
		r.Error = base.err.Error()
		return r
	}

	st := base.state
	r.TLS = &TLSInfo{
		Version:                   tls.VersionName(st.Version),
		CipherSuite:               tls.CipherSuiteName(st.CipherSuite),
		CipherSuiteID:             st.CipherSuite,
		NegotiatedGroup:           groupName(st.CurveID),
		HelloRetryRequest:         st.HelloRetryRequest,
		ClientHelloBytes:          modern.helloBytes,
		ClassicalClientHelloBytes: classical.helloBytes,
	}

	if classical.err == nil {
		r.TLS.ClassicalGroup = groupName(classical.state.CurveID)
	}

	pqc := &PQC{}
	if classical.err == nil && modern.err != nil {
		pqc.PQHelloBreaks = true
		pqc.PQHelloError = modern.err.Error()
	}
	for _, g := range HybridGroups {
		h := o.handshake(ctx, t, []tls.CurveID{g}, tls.VersionTLS13)
		if h.refused() {
			return Result{Target: r.Target, Host: r.Host, Port: r.Port, Error: h.err.Error()}
		}
		gr := GroupResult{Group: g.String(), ID: uint16(g), Supported: h.err == nil && h.state.CurveID == g}
		if h.err != nil {
			gr.Error = h.err.Error()
		}
		pqc.HybridSupported = pqc.HybridSupported || gr.Supported
		pqc.Groups = append(pqc.Groups, gr)
	}
	r.PQC = pqc

	r.Chain, r.Mar2027 = o.analyzeChain(t, st.PeerCertificates, st.SignedCertificateTimestamps)
	return r
}

func (o Options) analyzeChain(t Target, peers []*x509.Certificate, tlsSCTs [][]byte) (*Chain, *Mar2027) {
	c := &Chain{}
	for _, p := range peers {
		c.Served = append(c.Served, DescribeCert(p))
	}
	var paths [][]*x509.Certificate
	var verr error
	if len(peers) == 0 {
		verr = errors.New("no certificates")
	} else {
		inter := x509.NewCertPool()
		for _, p := range peers[1:] {
			inter.AddCert(p)
		}
		paths, verr = peers[0].Verify(x509.VerifyOptions{
			DNSName:       t.Host,
			Roots:         o.Roots,
			Intermediates: inter,
			CurrentTime:   o.Now(),
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
	}
	if verr != nil {
		c.VerifyError = verr.Error()
		paths = nil
	} else {
		c.Verified = true
		seenRoot := map[string]bool{}
		for _, p := range paths {
			var fps []string
			for _, cert := range p {
				fps = append(fps, DescribeCert(cert).SHA256)
			}
			c.VerifiedPaths = append(c.VerifiedPaths, fps)
			root := DescribeCert(p[len(p)-1])
			if !seenRoot[root.SHA256] {
				seenRoot[root.SHA256] = true
				c.Roots = append(c.Roots, root)
			}
		}
		sort.Slice(c.VerifiedPaths, func(i, j int) bool { return less(c.VerifiedPaths[i], c.VerifiedPaths[j]) })
		sort.Slice(c.Roots, func(i, j int) bool { return c.Roots[i].SHA256 < c.Roots[j].SHA256 })
	}
	var tl termLimits
	if verr == nil && len(o.AnchorLimits) > 0 {
		paths, tl = applyAnchorLimits(peers[0], tlsSCTs, paths, o.AnchorLimits)
	}
	m := evaluateMar2027(peers, paths, verr, o.Deadline, o.Now())
	tl.apply(&m, peers, o.Now())
	return c, &m
}

func less(a, b []string) bool {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return len(a) < len(b)
}

// handshake dials t and completes one TLS handshake offering only curves
// (nil = Go's default, which includes hybrid PQC groups).
func (o Options) handshake(ctx context.Context, t Target, curves []tls.CurveID, minVersion uint16) handshake {
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()

	raw, err := o.Dial(ctx, "tcp", t.String())
	if err != nil {
		return handshake{err: err}
	}
	cc := &countingConn{Conn: raw}
	defer cc.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = cc.SetDeadline(dl)
	}

	cfg := &tls.Config{
		// Verification is done separately in analyzeChain so that the chain of
		// an untrusted or misconfigured endpoint can still be inspected and
		// reported. No application data is ever sent over this connection.
		InsecureSkipVerify: true, //nolint:gosec // see comment above
		MinVersion:         minVersion,
		CurvePreferences:   curves,
		NextProtos:         []string{"h2", "http/1.1"},
	}
	if net.ParseIP(t.Host) == nil {
		cfg.ServerName = t.Host
	}
	tc := tls.Client(cc, cfg)
	err = tc.HandshakeContext(ctx)
	h := handshake{err: err, helloBytes: cc.helloBytes()}
	if err == nil {
		h.state = tc.ConnectionState()
	}
	return h
}

// countingConn counts bytes the client writes before its first read: the
// ClientHello as sent on the wire, including TLS record headers.
type countingConn struct {
	net.Conn
	mu      sync.Mutex
	written int
	read    bool
}

func (c *countingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.mu.Lock()
	if !c.read {
		c.written += n
	}
	c.mu.Unlock()
	return n, err
}

func (c *countingConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	c.read = true
	c.mu.Unlock()
	return c.Conn.Read(b)
}

func (c *countingConn) helloBytes() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.written
}

func groupName(id tls.CurveID) string {
	if id == 0 {
		return "" // TLS 1.2 RSA key exchange or unknown
	}
	return id.String()
}

// ProbeAll probes targets with bounded concurrency and returns results in the
// same (sorted) order as targets.
func ProbeAll(ctx context.Context, targets []Target, opts Options, concurrency int) []Result {
	if concurrency < 1 {
		concurrency = 1
	}
	out := make([]Result, len(targets))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, t Target) {
			defer wg.Done()
			defer func() { <-sem }()
			out[i] = Probe(ctx, t, opts)
		}(i, t)
	}
	wg.Wait()
	return out
}
