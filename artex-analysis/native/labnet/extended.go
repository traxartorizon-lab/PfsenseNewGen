// SPDX-License-Identifier: AGPL-3.0-only
package labnet

import (
	"errors"
	"net/netip"
	"strings"
)

// These documentation prefixes belong only to the extended LAB invocation.
func extendedPrefixConflict(addresses []string) bool {
	labs := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:100::/64"), netip.MustParsePrefix("2001:db8:200::/64")}
	for _, address := range addresses {
		p, err := netip.ParsePrefix(address)
		if err != nil {
			return true
		}
		for _, lab := range labs {
			if p.Overlaps(lab) {
				return true
			}
		}
	}
	return false
}

// Check effective routes, not just interface prefixes: an existing host route
// can override the connected documentation network, including for IPv6 replies.
func extendedVerifyRoutes(lan, wan string, query func(family, ip string) ([]byte, error)) error {
	for _, route := range []struct{ family, ip, iface string }{
		{"-inet", "192.0.2.10", lan}, {"-inet", "192.0.2.11", lan},
		{"-inet", "198.51.100.9", wan}, {"-inet", "198.51.100.10", wan},
		{"-inet6", "2001:db8:100::10", lan}, {"-inet6", "2001:db8:100::11", lan},
	} {
		out, err := query(route.family, route.ip)
		if err != nil {
			return errors.New("extended_route_query_failed")
		}
		found := false
		for _, line := range strings.Split(string(out), "\n") {
			fields := strings.Fields(line)
			if len(fields) > 0 && fields[0] == "interface:" {
				if found || len(fields) != 2 || fields[1] != route.iface {
					return errors.New("extended_route_escaped")
				}
				found = true
			}
		}
		if !found {
			return errors.New("extended_route_escaped")
		}
	}
	return nil
}
