// SPDX-License-Identifier: AGPL-3.0-only
package noc

import (
	"testing"
	"time"
)

func TestCollectorHealthDoesNotWaitForFirewallMutation(t *testing.T) {
	c, err := NewForMode(State{}, &memoryBackend{}, &memoryStore{}, "defense")
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	done := make(chan struct{})
	go func() { c.SetCollectorReady(true); c.SetCollectorOverloaded(true); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		c.mu.Unlock()
		t.Fatal("source_reporting_blocked_by_firewall")
	}
	c.mu.Unlock()
	notices := map[string]bool{}
	for _, notice := range c.Snapshot(testNow).Notices {
		notices[notice] = true
	}
	if !notices["collector_ready"] || !notices["collector_overloaded"] || !c.Snapshot(testNow).Healthy {
		t.Fatal("source_health_conflated_with_kernel_confirmation")
	}
}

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

func TestOriginIsPersistedWithoutChangingGlobalExceptionScope(t *testing.T) {
	backend, store := &memoryBackend{}, &memoryStore{}
	c, err := NewForMode(State{}, backend, store, "defense")
	if err != nil {
		t.Fatal(err)
	}
	o := observation(testNow, 1, "origin-first")
	o.Interface = "global"
	o.OriginInterface = "hn0"
	b := observe(t, c, o, testNow)
	if store.state.Blocks[0].OriginInterface != "hn0" {
		t.Fatal("origin_not_persisted")
	}
	c, err = NewForMode(store.state, backend, store, "defense")
	if err != nil || c.Tick(testNow) != nil {
		t.Fatal("origin_reload_failed")
	}
	if _, err = c.Execute(Command{Action: "add_exception", BlockID: b.ID, ExpectedRevision: c.Snapshot(testNow).Blocks[0].Revision, Reason: "Verified source", RequestID: "origin-exception"}, admin, testNow); err != nil {
		t.Fatal(err)
	}
	o = observation(testNow.Add(time.Second), 2, "origin-second")
	o.Interface = "global"
	o.OriginInterface = "hn1"
	if err = c.Observe(o, testNow.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	s := c.Snapshot(testNow.Add(time.Second))
	if s.Blocks[0].Interface != "global" || s.Blocks[0].OriginInterface != "hn1" || s.Blocks[0].Status != "exception" || len(s.Exceptions) != 1 || s.Exceptions[0].Interface != "global" {
		t.Fatal("origin_changed_effect_scope")
	}
	o.OriginInterface = "invalid interface"
	if c.Observe(o, testNow.Add(time.Second)) != ErrObservation {
		t.Fatal("invalid_origin_accepted")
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
