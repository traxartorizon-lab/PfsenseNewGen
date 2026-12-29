// SPDX-License-Identifier: AGPL-3.0-only
package behavior

import (
	"net/netip"
	"slices"
	"time"
)

// LANWatch uses only denied inbound SYNs on internal interfaces. A packet
// source is not authenticated, so this detector cannot authorize quarantine.
type LANWatch struct {
	interfaces map[string]string
	networks   []netip.Prefix
	protected  map[netip.Addr]bool
	windows    map[lanKey]*lanWindow
	alerts     []LANAlert
	nextSweep  time.Time
}
type lanKey struct {
	link string
	src  netip.Addr
	port uint16
}
type lanWindow struct {
	peers map[netip.Addr]time.Time
	last  time.Time
}
type LANAlert struct {
	IP        string    `json:"ip"`
	Interface string    `json:"interface"`
	Port      uint16    `json:"port"`
	At        time.Time `json:"at"`
}
type LANReport struct {
	Interfaces int        `json:"interfaces"`
	Alerts     []LANAlert `json:"alerts"`
}

func NewLANWatch(links map[string]string, internal, networks, protected []string) *LANWatch {
	w := &LANWatch{interfaces: map[string]string{}, protected: map[netip.Addr]bool{}, windows: map[lanKey]*lanWindow{}}
	for real, name := range links {
		if slices.Contains(internal, name) {
			w.interfaces[real] = name
		}
	}
	for _, cidr := range networks {
		if p, e := netip.ParsePrefix(cidr); e == nil && p.Addr().Is4() {
			w.networks = append(w.networks, p.Masked())
		}
	}
	for _, ip := range protected {
		if a, e := netip.ParseAddr(ip); e == nil {
			w.protected[a] = true
		}
	}
	return w
}
func (w *LANWatch) Observe(r Record, at time.Time) error {
	link := w.interfaces[r.Interface]
	if link == "" || !r.InitialSYN || r.Protocol != "TCP" || !r.Source.Is4() || !r.Destination.Is4() || !r.Source.IsGlobalUnicast() || !r.Destination.IsGlobalUnicast() || r.Source == r.Destination || w.protected[r.Source] || w.protected[r.Destination] {
		return nil
	}
	switch r.DestinationPort {
	case 22, 445, 3389, 5985, 5986:
	default:
		return nil
	}
	if !slices.ContainsFunc(w.networks, func(p netip.Prefix) bool { return p.Contains(r.Source) }) {
		return nil
	}
	k := lanKey{link, r.Source, r.DestinationPort}
	b := w.windows[k]
	if b == nil {
		if len(w.windows) >= 256 {
			return ErrCapacity
		}
		b = &lanWindow{peers: map[netip.Addr]time.Time{}}
		w.windows[k] = b
	}
	if at.Before(b.last) {
		return nil
	}
	b.last = at
	for ip, t := range b.peers {
		if at.Sub(t) > time.Minute {
			delete(b.peers, ip)
		}
	}
	b.peers[r.Destination] = at
	if len(b.peers) < 8 {
		return nil
	}
	clear(b.peers)
	a := LANAlert{r.Source.String(), link, r.DestinationPort, at.UTC()}
	w.alerts = slices.DeleteFunc(w.alerts, func(v LANAlert) bool { return v.IP == a.IP && v.Interface == link && v.Port == a.Port })
	w.alerts = append([]LANAlert{a}, w.alerts...)
	if len(w.alerts) > 16 {
		w.alerts = w.alerts[:16]
	}
	return nil
}
func (w *LANWatch) Report(now time.Time) (LANReport, bool) {
	if now.Before(w.nextSweep) {
		return LANReport{}, false
	}
	w.nextSweep = now.Add(time.Second)
	for k, b := range w.windows {
		if now.Sub(b.last) > time.Minute {
			delete(w.windows, k)
		}
	}
	w.alerts = slices.DeleteFunc(w.alerts, func(a LANAlert) bool { return now.Sub(a.At) > 15*time.Minute })
	return LANReport{len(w.interfaces), append([]LANAlert{}, w.alerts...)}, true
}
