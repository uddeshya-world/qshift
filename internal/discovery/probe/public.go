package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// ErrNotPublic is returned when Options.PublicOnly is set and a target's
// address is not a public unicast address.
var ErrNotPublic = errors.New("address is not public (--public-only)")

// notPublicV4 and notPublicV6 come from the IANA Special-Purpose Address
// Registries, checked 2027-01-02, plus multicast (224.0.0.0/4):
//
//	https://www.iana.org/assignments/iana-ipv4-special-registry/
//	https://www.iana.org/assignments/iana-ipv6-special-registry/
//
// Blocks the registry marks globally reachable (AS112, AMT, anycast relays) are
// listed too: none of them serves a website.
var notPublicV4 = prefixes(
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
	"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.31.196.0/24",
	"192.52.193.0/24", "192.88.99.0/24", "192.168.0.0/16", "192.175.48.0/24",
	"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
)

// globalV6 is the global unicast block. Everything outside it is refused, which
// covers loopback, NAT64, unique-local, link-local and multicast addresses.
var globalV6 = netip.MustParsePrefix("2000::/3")

// notPublicV6 lists the special-purpose blocks inside globalV6.
var notPublicV6 = prefixes("2001::/23", "2001:db8::/32", "2002::/16", "2620:4f:8000::/48", "3fff::/20")

func prefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// isPublic reports whether a is a public unicast address. IPv4-mapped IPv6
// addresses are judged as IPv4; an address with a zone is never public.
func isPublic(a netip.Addr) bool {
	if !a.IsValid() || a.Zone() != "" {
		return false
	}
	a = a.Unmap()
	blocked := notPublicV4
	if a.Is6() {
		if !globalV6.Contains(a) {
			return false
		}
		blocked = notPublicV6
	}
	for _, p := range blocked {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// publicOnlyControl is a net.Dialer.ControlContext. The dialer calls it with the
// address it is about to connect to, after the DNS lookup and before the first
// packet, so a name cannot pass a check and then resolve to something else.
func publicOnlyControl(_ context.Context, _, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrNotPublic, address)
	}
	if !isPublic(ap.Addr()) {
		return ErrNotPublic
	}
	return nil
}

// refuseCustomDial keeps PublicOnly from being silently ignored: the check lives
// in the default dialer, so a custom Dial cannot be combined with it.
func refuseCustomDial(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("PublicOnly cannot be combined with a custom Dial")
}
