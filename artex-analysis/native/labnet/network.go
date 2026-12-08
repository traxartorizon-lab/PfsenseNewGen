// SPDX-License-Identifier: AGPL-3.0-only
// Package labnet provides bounded TAP resources and fixed ICMP/ARP LAB probes.
// It never edits PF, bridges, routes or global networking settings.
package labnet

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
)

const hostAddress = "203.0.113.1"
const outputLimit = 64 * 1024

// FreeBSD creates tuntap nodes as uucp:dialer before a root LAB claims its
// newly created node through an exclusive descriptor. Other owners are rejected.
func initialTapDeviceAllowed(uid uint32, mode os.FileMode) bool {
	return (uid == 0 || uid == 66) && mode&(os.ModeDevice|os.ModeCharDevice) == os.ModeDevice|os.ModeCharDevice && mode&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0 && mode.Perm() == 0600
}

type boundedBuffer struct {
	data     bytes.Buffer
	overflow bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if len(p) > outputLimit-b.data.Len() {
		b.overflow = true
		return 0, errors.New("command_output_limit")
	}
	return b.data.Write(p)
}

func prefixConflict(addresses []string) bool {
	lab := netip.MustParsePrefix("203.0.113.0/24")
	for _, value := range addresses {
		p, err := netip.ParsePrefix(value)
		if err != nil {
			return true
		}
		if p.Addr().Is4() && (p.Contains(lab.Addr()) || lab.Contains(p.Addr())) {
			return true
		}
	}
	return false
}
