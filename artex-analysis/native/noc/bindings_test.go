// SPDX-License-Identifier: AGPL-3.0-only
package noc

import (
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
	"testing"
	"time"
)

func TestBindingChangeReleasesAndRemainsInvalidAfterReload(t *testing.T) {
	c, b, store := fixture(t)
	o := observation(testNow, 1, "network-proof")
	o.Block.Action = "quarantine_host"
	o.Block.Alias = "AI_QUARANTINE"
	o.Block.IP = "192.168.10.20"
	o.Block.StateInvalidation = policy.StateInvalidation{Intent: "matching_host_states", Host: o.Block.IP}
	o.AssetID = "asset-A"
	o.BindingID = "lease-A"
	o.Generation = 1
	observe(t, c, o, testNow)
	binding := policy.Binding{IP: o.Block.IP, AssetID: o.AssetID, BindingID: o.BindingID, Generation: 1, ValidUntil: testNow.Add(time.Minute).Format(time.RFC3339Nano)}
	if e := c.ReconcileAssetBindings([]policy.Binding{binding}, testNow.Add(time.Second)); e != nil {
		t.Fatal(e)
	}
	if e := validateState(store.state); e != nil {
		t.Fatalf("capped expiry not durable %v %+v", e,store.state)
	}
	binding.AssetID = "asset-B"
	binding.BindingID = "lease-B"
	binding.Generation = 2
	if e := c.ReconcileAssetBindings([]policy.Binding{binding}, testNow.Add(2*time.Second)); e != nil {
		t.Fatal(e)
	}
	if e := validateState(store.state); e != nil {
		t.Fatal("invalidated state not durable", e)
	}
	reload, e := New(store.state, b, store)
	if e != nil {
		t.Fatal(e)
	}
	if e = reload.Tick(testNow.Add(3 * time.Second)); e != nil {
		t.Fatal(e)
	}
	for _, block := range reload.Snapshot(testNow.Add(3 * time.Second)).Blocks {
		if block.Status != "expired" || b.entries[block.ID] {
			t.Fatal("old binding reasserted", block)
		}
	}
}
