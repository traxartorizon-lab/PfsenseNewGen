// SPDX-License-Identifier: AGPL-3.0-only
package noc

import (
	"fmt"
	"testing"
	"time"
)

func TestCapacityReclaimsOnlyConfirmedExpiredHistoryAndPreservesExceptions(t *testing.T) {
	c, backend, store := fixture(t)
	for i := 0; i < MaxBlocks; i++ {
		o := observation(testNow, uint64(i+1), fmt.Sprintf("capacity-%d", i))
		o.Block.IP = fmt.Sprintf("198.51.100.%d", i+1)
		o.Block.StateInvalidation.Remote = o.Block.IP
		observe(t, c, o, testNow)
	}
	o := observation(testNow, MaxBlocks+1, "capacity-next")
	o.Block.IP = "203.0.113.77"
	o.Block.StateInvalidation.Remote = o.Block.IP
	if c.Observe(o, testNow) != ErrCapacity {
		t.Fatal("active_containment_evicted")
	}
	pinned := c.Snapshot(testNow).Blocks[0]
	if _, err := c.Execute(Command{Action: "add_exception", BlockID: pinned.ID, ExpectedRevision: pinned.Revision, Reason: "Verified source", RequestID: "capacity-pinned"}, admin, testNow); err != nil {
		t.Fatal(err)
	}
	later := testNow.Add(25 * time.Hour)
	if c.Tick(later) != nil {
		t.Fatal("expiry_failed")
	}
	c, err := New(store.state, backend, store)
	if err != nil {
		t.Fatal(err)
	}
	o = observation(later, MaxBlocks+1, "capacity-next")
	o.Block.IP = "203.0.113.77"
	o.Block.StateInvalidation.Remote = o.Block.IP
	if c.Observe(o, later) != ErrCapacity {
		t.Fatal("unconfirmed_history_evicted_before_reconciliation")
	}
	if c.Tick(later) != nil || c.Observe(o, later) != nil {
		t.Fatal("confirmed_expired_history_not_reclaimed")
	}
	if len(store.state.Blocks) != MaxBlocks || len(store.state.Exceptions) != 1 || indexBlock(store.state, pinned.ID) < 0 || validateState(store.state) != nil {
		t.Fatal("pinned_exception_or_journal_corrupted")
	}
}
