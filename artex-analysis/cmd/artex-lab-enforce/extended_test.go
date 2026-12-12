// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"errors"
	"strings"
	"testing"
)

func TestExtendedCleanupRetainsTAPsWhenPFUnproved(t *testing.T) {
	injected := errors.New("pf_cleanup_unproved")
	networkCalled := false
	retained, err := cleanupExtended(func() error { return injected }, func() error { networkCalled = true; return nil })
	if !retained || networkCalled || !errors.Is(err, injected) || !strings.Contains(err.Error(), "extended_lab_taps_retained_for_cleanup") {
		t.Fatalf("unsafe cleanup retained=%t network=%t err=%v", retained, networkCalled, err)
	}
}

func TestExtendedCleanupDestroysTAPsOnlyAfterPFSucceeds(t *testing.T) {
	for _, hasPF := range []bool{true, false} {
		pfDone, networkCalled := !hasPF, false
		var pfCleanup func() error
		if hasPF {
			pfCleanup = func() error { pfDone = true; return nil }
		}
		retained, err := cleanupExtended(pfCleanup, func() error {
			if !pfDone {
				t.Fatal("TAP cleanup preceded PF cleanup")
			}
			networkCalled = true
			return nil
		})
		if retained || err != nil || !networkCalled {
			t.Fatalf("cleanup retained=%t network=%t err=%v", retained, networkCalled, err)
		}
	}
}

func TestExtendedCleanupReportsNetworkFailure(t *testing.T) {
	injected := errors.New("tap_destroy_failed")
	retained, err := cleanupExtended(func() error { return nil }, func() error { return injected })
	if retained || !errors.Is(err, injected) {
		t.Fatalf("network failure lost: retained=%t err=%v", retained, err)
	}
}
