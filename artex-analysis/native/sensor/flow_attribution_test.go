// SPDX-License-Identifier: AGPL-3.0-only
package sensor

import (
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
	"testing"
	"time"
)

func TestFlowViewCannotReattributeOldObservationToNewLease(t *testing.T) {
	p, engine := fixture(t, 4)
	a := lease("192.168.10.20", "A", testNow.Add(-time.Minute))
	if _, err := p.UpdateBindings([]policy.Binding{a}, testNow); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Feed(wire("flow", 1, 0, a.IP, "203.0.113.40", testNow), testChannel, testNow); err != nil {
		t.Fatal(err)
	}
	before := p.FlowViews()
	if len(before) != 1 || before[0].AssetID != a.AssetID || before[0].BindingID != a.BindingID {
		t.Fatal("fixture did not attribute current lease A", before)
	}
	b := lease(a.IP, "B", testNow.Add(time.Second))
	if _, err := p.UpdateBindings([]policy.Binding{b}, testNow.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	after := p.FlowViews()
	if len(after) != 1 || after[0].AssetID != "" || after[0].BindingID != "" {
		t.Fatalf("flow observed at %s acquired later lease: %+v", testNow, after)
	}
	if after[0].Flow.ObservedAt != before[0].Flow.ObservedAt || after[0].Flow.BytesToServer != before[0].Flow.BytesToServer {
		t.Fatal("unattributed network facts were changed")
	}
	snapshot, err := engine.Snapshot(testNow.Add(2 * time.Second))
	if err != nil || len(snapshot.ActiveBlocks) != 0 {
		t.Fatal("view/lease fixture altered containment", snapshot, err)
	}
}

func TestFlowViewBindingIntervalIsStartInclusiveEndExclusive(t *testing.T) {
	until := testNow.Add(2 * time.Second)
	cases := []struct {
		name string
		at   time.Time
		want bool
	}{
		{"before start", testNow.Add(-time.Nanosecond), false},
		{"at start", testNow, true},
		{"after start", testNow.Add(time.Nanosecond), true},
		{"before expiry", until.Add(-time.Nanosecond), true},
		{"at expiry", until, false},
		{"after expiry", until.Add(time.Nanosecond), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := fixture(t, 4)
			b := lease("192.168.10.20", "current", testNow)
			b.ValidUntil = until.Format(time.RFC3339Nano)
			if _, err := p.UpdateBindings([]policy.Binding{b}, testNow); err != nil {
				t.Fatal(err)
			}
			if _, err := p.Feed(wire("flow", 1, 0, b.IP, "203.0.113.40", tc.at), testChannel, testNow); err != nil {
				t.Fatal(err)
			}
			views := p.FlowViews()
			if len(views) != 1 {
				t.Fatal(views)
			}
			if got := views[0].AssetID != ""; got != tc.want {
				t.Fatalf("at=%s validFrom=%s validUntil=%s attributed=%v want=%v", tc.at, b.ValidFrom, b.ValidUntil, got, tc.want)
			}
			if (views[0].BindingID != "") != tc.want {
				t.Fatal("asset/binding attribution disagree")
			}
		})
	}
}

func TestFlowViewDoesNotInventMissingLeaseStart(t *testing.T) {
	p, _ := fixture(t, 4)
	b := lease("192.168.10.20", "legacy", testNow)
	b.ValidFrom = ""
	if _, err := p.UpdateBindings([]policy.Binding{b}, testNow); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Feed(wire("flow", 1, 0, b.IP, "203.0.113.40", testNow), testChannel, testNow); err != nil {
		t.Fatal(err)
	}
	view := p.FlowViews()[0]
	if view.AssetID != "" || view.BindingID != "" {
		t.Fatal("unknown lease start became attribution", view)
	}
}
