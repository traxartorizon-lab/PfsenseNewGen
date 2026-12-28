// SPDX-License-Identifier: AGPL-3.0-only
package sensor

import (
	"bytes"
	"encoding/csv"
	"errors"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
	"io"
	"net"
	"net/netip"
	"strconv"
	"time"
)

func binding(ip, mac string, from, until time.Time, now time.Time) (policy.Binding, error) {
	a, err := netip.ParseAddr(ip)
	hw, e := net.ParseMAC(mac)
	if err != nil || e != nil || !a.Is4() || len(hw) != 6 || from.After(now) || !until.After(from) || !until.After(now) || until.After(now.Add(366*24*time.Hour)) {
		return policy.Binding{}, errors.New("invalid_dhcp_binding")
	}
	return policy.Binding{IP: a.String(), AssetID: "dhcp-" + digest(hw.String())[:32], BindingID: "lease-" + digest([]string{a.String(), hw.String(), from.UTC().Format(time.RFC3339Nano), until.UTC().Format(time.RFC3339Nano)})[:40], ValidFrom: from.UTC().Format(time.RFC3339Nano), ValidUntil: until.UTC().Format(time.RFC3339Nano)}, nil
}

// ParseLeases consumes only a stable root-owned snapshot from the authenticated
// local DHCP server. A MAC/lease is network attribution, not host authentication.
func ParseLeases(kind string, data []byte, now time.Time) ([]policy.Binding, error) {
	if len(data) > 8*1024*1024 {
		return nil, errors.New("lease_snapshot_capacity")
	}
	current := map[string]policy.Binding{}
	switch kind {
	case "isc":
		var err error
		current, err = parseISC(data, now)
		if err != nil {
			return nil, err
		}
	case "kea":
		reader := csv.NewReader(bytes.NewReader(data))
		reader.FieldsPerRecord = -1
		header, err := reader.Read()
		if err != nil {
			return nil, errors.New("invalid_kea_leases")
		}
		fields := map[string]int{}
		for i, k := range header {
			if _, ok := fields[k]; ok {
				return nil, errors.New("duplicate_kea_column")
			}
			fields[k] = i
		}
		for _, k := range []string{"address", "hwaddr", "valid_lifetime", "expire", "state"} {
			if _, ok := fields[k]; !ok {
				return nil, errors.New("invalid_kea_columns")
			}
		}
		for count := 0; ; count++ {
			row, err := reader.Read()
			if err == io.EOF {
				break
			}
			if err != nil || len(row) != len(header) || count > 32768 {
				return nil, errors.New("invalid_kea_leases")
			}
			get := func(k string) string { return row[fields[k]] }
			ip := get("address")
			delete(current, ip)
			if get("state") != "0" {
				continue
			}
			expires, e := strconv.ParseInt(get("expire"), 10, 64)
			lifetime, l := strconv.ParseUint(get("valid_lifetime"), 10, 32)
			if e != nil || l != nil || lifetime == 0 || expires <= now.Unix() {
				continue
			}
			b, err := binding(ip, get("hwaddr"), time.Unix(expires-int64(lifetime), 0), time.Unix(expires, 0), now)
			if err != nil {
				return nil, err
			}
			current[b.IP] = b
		}
	default:
		return nil, errors.New("unsupported_dhcp_source")
	}
	if len(current) > 2048 {
		return nil, errors.New("binding_capacity")
	}
	out := []policy.Binding{}
	for _, b := range current {
		out = append(out, b)
	}
	return out, nil
}
