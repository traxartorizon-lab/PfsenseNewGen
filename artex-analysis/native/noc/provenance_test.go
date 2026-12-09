// SPDX-License-Identifier: AGPL-3.0-only
package noc

import "testing"

func TestUnavailableCollectorDoesNotPreventOperatorRecovery(t *testing.T) {
	backend, store := &memoryBackend{}, &memoryStore{}
	c, err := NewForMode(State{}, backend, store, "defense")
	if err != nil {
		t.Fatal(err)
	}
	o := observation(testNow, 1, "live-evidence")
	o.Interface = "global"
	b := observe(t, c, o, testNow)
	if !c.Snapshot(testNow).Healthy {
		t.Fatal("collector status incorrectly disabled operator controls")
	}
	if _, err = c.Execute(Command{Action: "release_temporary", BlockID: b.ID, ExpectedRevision: b.Revision, Minutes: 15, Reason: "Legitimate traffic verified", RequestID: "source-outage-release"}, admin, testNow); err != nil {
		t.Fatal("recovery unavailable during sensor outage", err)
	}
	c.SetCollectorReady(true)
	for _, notice := range c.Snapshot(testNow).Notices {
		if notice == "collector_unavailable" {
			t.Fatal("stale source notice")
		}
	}
}

func TestSyntheticAndLegacyEvidenceCannotBeRelabeledAsDefense(t *testing.T) {
	c, _, s := fixture(t)
	observe(t, c, observation(testNow, 1, "synthetic"), testNow)
	if s.state.Mode != "synthetic_lab" {
		t.Fatal("provenance not persisted")
	}
	if _, err := NewForMode(s.state, &memoryBackend{}, &memoryStore{}, "defense"); err != ErrState {
		t.Fatal("synthetic evidence promoted to real")
	}
	legacy := clone(s.state)
	legacy.Mode = ""
	if _, err := NewForMode(legacy, &memoryBackend{}, &memoryStore{}, "defense"); err != ErrState {
		t.Fatal("legacy evidence promoted to real")
	}
	if _, err := New(legacy, &memoryBackend{}, &memoryStore{}); err != nil {
		t.Fatal("legacy lab migration refused", err)
	}
	real, err := NewForMode(State{}, &memoryBackend{}, &memoryStore{}, "defense")
	if err != nil || real.Snapshot(testNow).Mode != "defense" {
		t.Fatal("empty real service initialization failed", err)
	}
	if _, err := NewForMode(State{Mode: "defense"}, &memoryBackend{}, &memoryStore{}, "synthetic_lab"); err != ErrState {
		t.Fatal("defense journal relabeled as lab")
	}
}
