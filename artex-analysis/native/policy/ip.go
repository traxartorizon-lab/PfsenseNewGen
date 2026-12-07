// SPDX-License-Identifier: AGPL-3.0-only
package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Only numeric addresses are accepted. IPv4 aliases inside IPv6 and zones
// cannot create alternate identities or escape an interface scope.
func parseIP(s string) (netip.Addr, error) {
	if strings.TrimSpace(s) != s || strings.Contains(s, "%") || (strings.Contains(s, ":") && strings.Contains(s, ".")) {
		return netip.Addr{}, errors.New("invalid_ip")
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Is4In6() || a.Zone() != "" {
		return netip.Addr{}, errors.New("invalid_ip")
	}
	return a, nil
}

// Preserve the prototype's lowercase, uncompressed IPv6 identity at the JSON
// boundary; internally netip.Addr gives value equality for every valid spelling.
func canonicalIP(a netip.Addr) string {
	if a.Is4() {
		return a.String()
	}
	b := a.As16()
	return fmt.Sprintf("%x:%x:%x:%x:%x:%x:%x:%x", uint16(b[0])<<8|uint16(b[1]), uint16(b[2])<<8|uint16(b[3]), uint16(b[4])<<8|uint16(b[5]), uint16(b[6])<<8|uint16(b[7]), uint16(b[8])<<8|uint16(b[9]), uint16(b[10])<<8|uint16(b[11]), uint16(b[12])<<8|uint16(b[13]), uint16(b[14])<<8|uint16(b[15]))
}

func parseCIDR(s string) (netip.Prefix, error) {
	parts := strings.Split(s, "/")
	if len(parts) != 2 || parts[1] == "" {
		return netip.Prefix{}, errors.New("invalid_cidr")
	}
	for _, c := range parts[1] {
		if c < '0' || c > '9' {
			return netip.Prefix{}, errors.New("invalid_cidr")
		}
	}
	if _, err := parseIP(parts[0]); err != nil {
		return netip.Prefix{}, errors.New("invalid_cidr")
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, errors.New("invalid_cidr")
	}
	return p.Masked(), nil
}

var forbiddenExternal = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/96", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func externalCandidate(a netip.Addr) bool {
	if !a.IsValid() || a.Is4In6() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() {
		return false
	}
	for _, p := range forbiddenExternal {
		if p.Contains(a) {
			return false
		}
	}
	// Documentation addresses deliberately remain usable ONLY because New rejects
	// every mode except simulate; this package has no system firewall adapter.
	return true
}
