// SPDX-License-Identifier: AGPL-3.0-only
package behavior

import (
	"errors"
	analysis "github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis"
	"net/netip"
	"time"
)

var ErrCapacity = errors.New("behavior_capacity")

type sample struct {
	at   time.Time
	port uint16
}
type group struct {
	samples []sample
	last    time.Time
	rank    int
}
type key struct {
	ip    netip.Addr
	iface string
}
type Window struct {
	groups map[key]group
	last   time.Time
}
type Signal struct {
	Source      netip.Addr
	Interface   string
	SignatureID uint32
	Count       int
	ObservedAt  time.Time
}

func NewWindow() *Window { return &Window{groups: make(map[key]group)} }

// Baselines supplies only sub-threshold observations to the local classifier.
// It is separate from alert candidates and must never trigger API requests.
func (w *Window) Baselines(at time.Time) []Signal {
	result := []Signal{}
	for key, g := range w.groups {
		if g.rank != 0 {
			continue
		}
		ports := map[uint16]bool{}
		count := 0
		for _, s := range g.samples {
			if s.at.After(at.Add(-time.Minute)) && !s.at.After(at) {
				count++
				ports[s.port] = true
			}
		}
		if count > 0 && count < 60 && len(ports) > 0 && len(ports) < 5 {
			result = append(result, Signal{Source: key.ip, Interface: key.iface, SignatureID: analysis.SignalPortDiversity, Count: len(ports), ObservedAt: at}, Signal{Source: key.ip, Interface: key.iface, SignatureID: analysis.SignalAttemptBurst, Count: count, ObservedAt: at})
		}
	}
	return result
}

// Add is serialized by the collector. Inputs are fresh, root-channel records;
// receipt time alone is not sufficient authentication for arbitrary log files.
// Bounded rolling state: at most 256 sources, 256 records/source, 60 seconds.
func (w *Window) Add(r Record, at time.Time) (*Signal, error) {
	if at.IsZero() || at.Year() < 2000 || at.Year() > 2100 || at.Before(w.last) {
		return nil, ErrRecord
	}
	w.last = at
	for k, g := range w.groups {
		if len(g.samples) == 0 || !g.samples[len(g.samples)-1].at.After(at.Add(-time.Minute)) {
			delete(w.groups, k)
		}
	}
	k := key{r.Source, r.Interface}
	g, exists := w.groups[k]
	if !exists && len(w.groups) >= 256 {
		return nil, ErrCapacity
	}
	kept := g.samples[:0]
	ports := map[uint16]bool{}
	for _, s := range g.samples {
		if s.at.After(at.Add(-time.Minute)) {
			kept = append(kept, s)
			ports[s.port] = true
		}
	}
	g.samples = kept
	if len(g.samples) < 256 {
		g.samples = append(g.samples, sample{at, r.DestinationPort})
	} else {
		copy(g.samples, g.samples[1:])
		g.samples[len(g.samples)-1] = sample{at, r.DestinationPort}
	}
	// Rebuild after a full-window eviction so a removed port is not counted.
	clear(ports)
	for _, s := range g.samples {
		ports[s.port] = true
	}
	id, count := uint32(analysis.SignalPortDiversity), len(ports)
	rank := 0
	if count >= 5 {
		rank = 1
	}
	if count >= 12 {
		rank = 2
	}
	if len(g.samples) >= 60 && rank < 1 {
		id = analysis.SignalAttemptBurst
		count = len(g.samples)
		rank = 1
	}
	if len(g.samples) >= 150 && rank < 2 {
		id = analysis.SignalAttemptBurst
		count = len(g.samples)
		rank = 2
	}
	var signal *Signal
	if rank > 0 && (rank > g.rank || at.Sub(g.last) >= 15*time.Second) {
		signal = &Signal{Source: r.Source, Interface: r.Interface, SignatureID: id, Count: count, ObservedAt: at}
		g.last = at
		g.rank = rank
	}
	w.groups[k] = g
	return signal, nil
}
