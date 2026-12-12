// SPDX-License-Identifier: AGPL-3.0-only
package labnet

import (
	"errors"
	"strings"
	"testing"
)

func TestExtendedRoutesCheckBothIPv6PeersAndIPv4Paths(t *testing.T) {
	want := map[string]string{"192.0.2.10": "-inet tap41", "192.0.2.11": "-inet tap41", "198.51.100.9": "-inet tap42", "198.51.100.10": "-inet tap42", "2001:db8:100::10": "-inet6 tap41", "2001:db8:100::11": "-inet6 tap41"}
	seen := map[string]bool{}
	err := extendedVerifyRoutes("tap41", "tap42", func(family, ip string) ([]byte, error) {
		expected, ok := want[ip]
		if !ok || seen[ip] {
			t.Fatalf("unexpected/repeated destination %s", ip)
		}
		seen[ip] = true
		fields := strings.Fields(expected)
		if family != fields[0] {
			t.Fatalf("wrong family for %s: %s", ip, family)
		}
		return []byte("route to: " + ip + "\n  interface: " + fields[1] + "\n"), nil
	})
	if err != nil || len(seen) != len(want) {
		t.Fatalf("route coverage %v: %v", seen, err)
	}
}

func TestExtendedRoutesRefuseIPv6HostRouteEscapes(t *testing.T) {
	for _, peer := range []string{"2001:db8:100::10", "2001:db8:100::11"} {
		t.Run(peer, func(t *testing.T) {
			queried := false
			err := extendedVerifyRoutes("tap41", "tap42", func(family, ip string) ([]byte, error) {
				iface := "tap41"
				if strings.HasPrefix(ip, "198.") {
					iface = "tap42"
				}
				if ip == peer {
					queried = true
					if family != "-inet6" {
						t.Fatalf("IPv6 queried as %s", family)
					}
					iface = "em0"
				}
				return []byte("interface: " + iface + "\n"), nil
			})
			if !queried || err == nil || err.Error() != "extended_route_escaped" {
				t.Fatalf("foreign IPv6 route accepted: %v", err)
			}
		})
	}
}

func TestExtendedRoutesFailClosedOnMissingAmbiguousOrFailedQuery(t *testing.T) {
	for _, output := range []string{"", "interface: tap41\ninterface: em0\n", "interface: tap41 extra\n", "interface:\n"} {
		if err := extendedVerifyRoutes("tap41", "tap42", func(string, string) ([]byte, error) { return []byte(output), nil }); err == nil {
			t.Fatalf("ambiguous route accepted: %q", output)
		}
	}
	if err := extendedVerifyRoutes("tap41", "tap42", func(string, string) ([]byte, error) { return nil, errors.New("route_failed") }); err == nil || err.Error() != "extended_route_query_failed" {
		t.Fatalf("query failure accepted: %v", err)
	}
}
