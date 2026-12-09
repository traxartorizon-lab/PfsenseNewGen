// SPDX-License-Identifier: AGPL-3.0-only
package noc

import (
	"errors"
	"testing"
	"time"
)

type batchBackend struct {
	memoryBackend
	verifications int
}

func (b *batchBackend) Verify(blocks []Block, now time.Time) error {
	b.verifications++
	for _, block := range blocks {
		if b.entries[block.ID] != block.Desired {
			return ErrBackend
		}
	}
	return nil
}

func TestBatchHeartbeatChecksAllStateWithoutRepeatingSubprocessEffects(t *testing.T) {
	b, d := &batchBackend{}, &memoryStore{}
	c, err := NewForMode(State{}, b, d, "defense")
	if err != nil {
		t.Fatal(err)
	}
	o := observation(testNow, 1, "native-event")
	o.Interface = "global"
	block := observe(t, c, o, testNow)
	calls := len(b.calls)
	if err = c.Tick(testNow.Add(time.Second)); err != nil || len(b.calls) != calls || b.verifications != 1 || c.Snapshot(testNow.Add(time.Second)).Mode != "defense" {
		t.Fatal("batch heartbeat", err)
	}
	delete(b.entries, block.ID)
	if err = c.Tick(testNow.Add(2 * time.Second)); !errors.Is(err, ErrBackend) || c.Snapshot(testNow.Add(2*time.Second)).Healthy {
		t.Fatal("kernel drift reported healthy", err)
	}
	if err = c.Tick(testNow.Add(3 * time.Second)); err != nil || !b.entries[block.ID] || !c.Snapshot(testNow.Add(3*time.Second)).Healthy {
		t.Fatal("drift did not reconcile", err)
	}
	if _, err = NewForMode(State{}, b, d, "browser-selected-mode"); !errors.Is(err, ErrState) {
		t.Fatal("unknown mode accepted")
	}
}
