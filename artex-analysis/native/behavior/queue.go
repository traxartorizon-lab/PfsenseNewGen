// SPDX-License-Identifier: AGPL-3.0-only
package behavior

import (
	analysis "github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis"
	"sync"
	"time"
)

// Queue separates bounded log ingestion from slow firewall effects. Counts
// describe rolling windows and are never added together. Fresh stronger evidence
// wins coalescing; stale evidence is discarded, never assigned a newer timestamp.
type Queue struct {
	mu        sync.Mutex
	pending   map[key]Signal
	enabled   bool
	epoch     uint64
	lossUntil time.Time
}

const MaxQueuedSources = 128

func NewQueue() *Queue { return &Queue{pending: map[key]Signal{}} }

func signalRank(s Signal) int {
	switch s.SignatureID {
	case analysis.SignalPortDiversity:
		if s.Count >= 12 && s.Count <= 1000000 {
			return 2
		}
		if s.Count >= 5 && s.Count < 12 {
			return 1
		}
	case analysis.SignalAttemptBurst:
		if s.Count >= 150 && s.Count <= 1000000 {
			return 2
		}
		if s.Count >= 60 && s.Count < 150 {
			return 1
		}
	}
	return 0
}
func freshSignal(s Signal, at time.Time) bool {
	return !at.IsZero() && !s.ObservedAt.IsZero() && !s.ObservedAt.Before(at.Add(-5*time.Second)) && !s.ObservedAt.After(at.Add(time.Second))
}
func (q *Queue) prune(at time.Time) {
	for k, s := range q.pending {
		if !freshSignal(s, at) {
			delete(q.pending, k)
			q.lossUntil = at.Add(30 * time.Second)
		}
	}
}
func (q *Queue) SetEnabled(enabled bool, at time.Time) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.enabled != enabled {
		if len(q.pending) > 0 {
			q.lossUntil = at.Add(30 * time.Second)
		}
		q.epoch++
		clear(q.pending)
	}
	q.enabled = enabled
}

func (q *Queue) MarkLoss(at time.Time) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.lossUntil = at.Add(30 * time.Second)
}
func (q *Queue) Current(epoch uint64) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.enabled && q.epoch == epoch
}
func (q *Queue) Overloaded(at time.Time) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return at.Before(q.lossUntil)
}
func (q *Queue) Offer(s Signal, at time.Time) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.enabled || !s.Source.IsValid() || s.Source.Is4In6() || s.Source.Zone() != "" || !iface.MatchString(s.Interface) || signalRank(s) == 0 || !freshSignal(s, at) {
		return ErrRecord
	}
	q.prune(at)
	k := key{s.Source, s.Interface}
	if old, exists := q.pending[k]; exists {
		// Updating the same kind of evidence requires nondecreasing count AND
		// observation time. A weaker record cannot renew a stronger one's age.
		if !s.ObservedAt.Before(old.ObservedAt) && (signalRank(s) > signalRank(old) || s.SignatureID == old.SignatureID && s.Count >= old.Count) {
			q.pending[k] = s
		}
		return nil
	}
	if len(q.pending) >= MaxQueuedSources {
		q.lossUntil = at.Add(30 * time.Second)
		return ErrCapacity
	}
	q.pending[k] = s
	return nil
}
func (q *Queue) Take(at time.Time) (Signal, uint64, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.enabled {
		return Signal{}, q.epoch, false
	}
	q.prune(at)
	var best Signal
	var chosen key
	found := false
	for k, s := range q.pending {
		if !found || signalRank(s) > signalRank(best) || signalRank(s) == signalRank(best) && (s.ObservedAt.Before(best.ObservedAt) || s.ObservedAt.Equal(best.ObservedAt) && (k.ip.Less(chosen.ip) || k.ip == chosen.ip && k.iface < chosen.iface)) {
			best, chosen, found = s, k, true
		}
	}
	if found {
		delete(q.pending, chosen)
	}
	return best, q.epoch, found
}
