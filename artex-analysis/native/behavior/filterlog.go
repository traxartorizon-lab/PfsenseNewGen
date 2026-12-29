// SPDX-License-Identifier: AGPL-3.0-only
// Package behavior parses numeric PF metadata. It never reads packet payloads,
// executes commands, identifies a compromised endpoint or changes firewall rules.
package behavior

import (
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

var ErrRecord = errors.New("invalid_filter_metadata")
var iface = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.]{0,31}$`)

type Record struct {
	Interface                   string
	Source, Destination         netip.Addr
	SourcePort, DestinationPort uint16
	Protocol                    string
	InitialSYN                  bool
}

// ParseCSV accepts only denied, inbound, unfragmented TCP SYN or UDP metadata
// in the documented native PF format. A program/syslog prefix is removed only
// by the trusted local reader, never by searching arbitrary untrusted text.
func ParseCSV(data string) (Record, error) {
	var r Record
	if len(data) > 4096 || strings.ContainsAny(data, "\r\n\x00\"") {
		return r, ErrRecord
	}
	f := strings.Split(data, ",")
	if len(f) < 9 || !iface.MatchString(f[4]) || f[5] != "match" || f[6] != "block" || f[7] != "in" {
		return r, ErrRecord
	}
	start, proto := -1, ""
	switch f[8] {
	case "4":
		if len(f) < 23 {
			return r, ErrRecord
		}
		if f[13] != "0" {
			return r, ErrRecord
		}
		start = 17
		proto = f[16]
		if proto == "tcp" && f[15] != "6" || proto == "udp" && f[15] != "17" {
			return r, ErrRecord
		}
	case "6":
		if len(f) < 20 {
			return r, ErrRecord
		}
		start = 14
		proto = f[12]
		if proto == "tcp" && f[13] != "6" || proto == "udp" && f[13] != "17" {
			return r, ErrRecord
		}
	default:
		return r, ErrRecord
	}
	if proto != "tcp" && proto != "udp" || len(f) <= start+5 {
		return r, ErrRecord
	}
	if proto == "tcp" {
		if len(f) <= start+6 {
			return r, ErrRecord
		}
		switch f[start+6] {
		case "S", "SEW", "SWE":
			r.InitialSYN = true
		case "F", "FP", "FPU", "", "none":
		case "A":
			if f[start+5] != "0" {
				return r, ErrRecord
			}
		default:
			return r, ErrRecord
		}
	}
	var err error
	r.Source, err = netip.ParseAddr(f[start+1])
	if err != nil {
		return Record{}, ErrRecord
	}
	r.Destination, err = netip.ParseAddr(f[start+2])
	if err != nil {
		return Record{}, ErrRecord
	}
	if r.Source.Zone() != "" || r.Destination.Zone() != "" || r.Source.Is4In6() || r.Destination.Is4In6() || r.Source.Is4() != r.Destination.Is4() || (f[8] == "4") != r.Source.Is4() {
		return Record{}, ErrRecord
	}
	a, e1 := strconv.ParseUint(f[start+3], 10, 16)
	b, e2 := strconv.ParseUint(f[start+4], 10, 16)
	if e1 != nil || e2 != nil || a == 0 || b == 0 {
		return Record{}, ErrRecord
	}
	r.Interface = f[4]
	r.SourcePort = uint16(a)
	r.DestinationPort = uint16(b)
	r.Protocol = strings.ToUpper(proto)
	return r, nil
}
