//go:build freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package labpf

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"os"
)

func NewExtended(lan, wan string) (*Extended, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 || !tapInterface(lan) || !tapInterface(wan) || lan == wan {
		return nil, ErrScope
	}
	unlock, err := acquireLock(lockPath)
	if err != nil {
		return nil, err
	}
	type identity struct {
		index int
		mac   string
	}
	identities := map[string]identity{}
	guard := func() error {
		if os.Getuid() != 0 || os.Geteuid() != 0 {
			return ErrScope
		}
		for _, side := range []struct{ iface, ip string }{{lan, "192.0.2.1"}, {wan, "198.51.100.1"}} {
			i, e := net.InterfaceByName(side.iface)
			if e != nil || i.Flags&net.FlagUp == 0 || len(i.HardwareAddr) != 6 {
				return ErrScope
			}
			if old, ok := identities[side.iface]; ok && (old.index != i.Index || old.mac != i.HardwareAddr.String()) {
				return ErrScope
			}
			addrs, e := i.Addrs()
			if e != nil {
				return ErrScope
			}
			found := false
			for _, addr := range addrs {
				p, e := netip.ParsePrefix(addr.String())
				if e == nil && p.Addr().String() == side.ip {
					found = true
				}
			}
			if !found {
				return ErrScope
			}
			identities[side.iface] = identity{i.Index, i.HardwareAddr.String()}
		}
		return nil
	}
	var nonce [8]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		unlock()
		return nil, err
	}
	a, err := newExtended(lan, wan, "ARTEX_EXT_"+hex.EncodeToString(nonce[:]), execRunner{}, guard)
	if err != nil {
		return nil, errors.Join(err, unlock())
	}
	a.unlock = unlock
	for i, name := range []string{lan, wan} {
		identity := identities[name]
		a.tapIdentities[i] = ExtendedTAPIdentity{Name: name, Index: identity.index, MAC: identity.mac}
	}
	return a, nil
}
