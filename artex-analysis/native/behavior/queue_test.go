// SPDX-License-Identifier: AGPL-3.0-only
package behavior

import (
	analysis "github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis"
	"net/netip"
	"testing"
	"time"
)

func queuedSignal(ip string, count int, at time.Time) Signal {
	return Signal{Source: netip.MustParseAddr(ip), Interface: "hn0", SignatureID: analysis.SignalPortDiversity, Count: count, ObservedAt: at}
}
func TestQueueRetainsFreshEvidenceAndSourceEpoch(t *testing.T) {
	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	q := NewQueue()
	s := queuedSignal("198.51.100.1", 12, now)
	if q.Offer(s, now) == nil {
		t.Fatal("disabled_source_accepted")
	}
	q.SetEnabled(true, now)
	if q.Offer(s, now) != nil {
		t.Fatal("offer")
	}
	weaker := s
	weaker.Count = 5
	weaker.ObservedAt = now.Add(time.Second)
	if q.Offer(weaker, weaker.ObservedAt) != nil {
		t.Fatal("coalesce")
	}
	got, epoch, ok := q.Take(weaker.ObservedAt)
	if !ok || got != s || !q.Current(epoch) {
		t.Fatal("strong_evidence_age_changed")
	}
	q.SetEnabled(false, now)
	q.SetEnabled(true, now)
	if q.Current(epoch) {
		t.Fatal("previous_source_epoch_remained_valid")
	}
	if q.Offer(s, now) != nil {
		t.Fatal("offer_again")
	}
	if _, _, ok = q.Take(now.Add(6 * time.Second)); ok || !q.Overloaded(now.Add(6*time.Second)) {
		t.Fatal("stale_evidence_accepted_or_loss_hidden")
	}
}
func TestQueueCapacityCoalescingAndPriority(t *testing.T) {
	now := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	q := NewQueue()
	q.SetEnabled(true, now)
	for i := 1; i <= MaxQueuedSources; i++ {
		ip := netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}).String()
		if q.Offer(queuedSignal(ip, 5, now), now) != nil {
			t.Fatal("premature_capacity")
		}
	}
	strong := queuedSignal("198.51.100.128", 12, now.Add(time.Second))
	if q.Offer(strong, strong.ObservedAt) != nil {
		t.Fatal("existing_source_could_not_escalate")
	}
	if q.Offer(queuedSignal("203.0.113.1", 12, now), now) != ErrCapacity || !q.Overloaded(now) {
		t.Fatal("capacity_loss_hidden")
	}
	got, _, ok := q.Take(strong.ObservedAt)
	if !ok || got != strong {
		t.Fatal("strong_evidence_not_prioritized")
	}
	got, _, ok = q.Take(strong.ObservedAt)
	if !ok || got.Source.String() != "198.51.100.1" {
		t.Fatal("nondeterministic_equal_priority_order")
	}
	q.SetEnabled(false, now)
	q.SetEnabled(true, now)
	if _, _, ok = q.Take(strong.ObservedAt); ok {
		t.Fatal("source_outage_retained_pending_work")
	}
}
