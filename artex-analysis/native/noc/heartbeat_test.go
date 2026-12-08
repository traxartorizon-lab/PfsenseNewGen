// SPDX-License-Identifier: AGPL-3.0-only
package noc

import (
	"errors"
	"testing"
	"time"
)

func TestHeartbeatReassertsDurableIntentAndInvalidatesFailedConfirmation(t *testing.T) {
	c, k, d := fixture(t)
	b := observe(t, c, observation(testNow, 1, "event-1"), testNow)
	delete(k.entries, b.ID) // Kernel drift must not remain a stale success.
	writes := d.writes
	if err := c.Tick(testNow.Add(time.Second)); err != nil || !k.entries[b.ID] || d.writes != writes || c.Snapshot(testNow.Add(time.Second)).Blocks[0].Revision != b.Revision {
		t.Fatal("unchanged durable intent was not reasserted without revision/TTL renewal", err)
	}
	k.fail = true
	d.failAt = d.writes + 1
	if err := c.Tick(testNow.Add(2 * time.Second)); !errors.Is(err, ErrStore) {
		t.Fatal(err)
	}
	s := c.Snapshot(testNow.Add(2 * time.Second))
	if s.Healthy || s.Blocks[0].Status == "blocked" {
		t.Fatal("uncertain kernel state retained a success after disk failure", s)
	}
	k.fail, d.failAt = false, 0
	if err := c.Tick(testNow.Add(3 * time.Second)); err != nil || !c.Snapshot(testNow.Add(3*time.Second)).Healthy || !k.entries[b.ID] {
		t.Fatal("failed heartbeat did not reconcile", err)
	}
}
