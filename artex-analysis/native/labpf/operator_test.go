// SPDX-License-Identifier: AGPL-3.0-only
package labpf

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/noc"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
)

func operatorMutations(f *fakePF, verb string) int {
	n := 0
	for _, call := range f.calls {
		if len(call.args) == 7 && call.args[4] == "-T" && call.args[5] == verb {
			n++
		}
	}
	return n
}

func TestOperatorRevisionIsIndependentAndRetriesAreExact(t *testing.T) {
	a, f := installed(t)
	b := block("block_source", 41)
	for _, step := range []struct {
		revision uint64
		present  bool
	}{{1, true}, {2, false}, {3, true}} {
		if err := a.OperatorReconcile(b, step.revision, step.present, testNow); err != nil || f.entries[SourceTable] != step.present {
			t.Fatalf("operator revision %d cannot change source revision41: %v", step.revision, err)
		}
	}
	before := len(f.calls)
	for _, step := range []struct {
		b        policy.Block
		revision uint64
		present  bool
	}{
		{b, 2, false}, {b, 3, false},
		{func() policy.Block { v := b; v.EventID = "changed-event"; return v }(), 3, true},
		{func() policy.Block { v := b; v.Revision++; return v }(), 3, true},
		{func() policy.Block { v := b; v.ExpiresAt = testNow.Add(time.Hour).Format(time.RFC3339Nano); return v }(), 3, true},
	} {
		if err := a.OperatorReconcile(step.b, step.revision, step.present, testNow); !errors.Is(err, ErrStaleRevision) || len(f.calls) != before || !f.entries[SourceTable] {
			t.Fatal("stale or altered intent reached PF", err)
		}
	}
	adds := operatorMutations(f, "add")
	if err := a.OperatorReconcile(b, 3, true, testNow.Add(time.Second)); err != nil || operatorMutations(f, "add") != adds {
		t.Fatal("exact retry consumed evidence or duplicated add", err)
	}
	if len(f.calls) == before {
		t.Fatal("exact retry skipped actual backend readback")
	}
}

func TestOperatorUncertainAddRetriesReadbackAndExpires(t *testing.T) {
	for _, retry := range []bool{true, false} {
		t.Run(map[bool]string{true: "same revision retry", false: "expiry without successful retry"}[retry], func(t *testing.T) {
			a, f := installed(t)
			b := block("block_source", 73)
			b.ExpiresAt = testNow.Add(time.Minute).Format(time.RFC3339Nano)
			f.afterAddFailure = true
			if err := a.OperatorReconcile(b, 1, true, testNow); err == nil || !f.entries[SourceTable] {
				t.Fatal("fixture did not create uncertain add", err)
			}
			if retry {
				if err := a.OperatorReconcile(b, 1, true, testNow.Add(time.Second)); err != nil || operatorMutations(f, "add") != 1 {
					t.Fatal("retry did not reconcile already effected add", err)
				}
			}
			if err := a.Expire(testNow.Add(time.Minute)); err != nil || f.entries[SourceTable] {
				t.Fatal("uncertain enable outlived original expiry", err)
			}
			if err := a.OperatorReconcile(b, 1, true, testNow.Add(time.Minute)); !errors.Is(err, ErrInvalidBlock) || f.entries[SourceTable] {
				t.Fatal("expired evidence was replayed", err)
			}
		})
	}
}

func TestOperatorRepairsOwnedPresenceAndRejectsForeignDrift(t *testing.T) {
	t.Run("owned exact address", func(t *testing.T) {
		a, f := installed(t)
		b := block("block_source", 1)
		if err := a.OperatorReconcile(b, 1, true, testNow); err != nil {
			t.Fatal(err)
		}
		delete(f.entries, SourceTable)
		if err := a.OperatorReconcile(b, 1, true, testNow.Add(time.Second)); err != nil || !f.entries[SourceTable] {
			t.Fatal("idempotent readback did not repair missing owned address", err)
		}
	})
	for name, drift := range map[string]func(*fakePF){
		"main rules":             func(f *fakePF) { f.main += "pass all\n" },
		"child rules":            func(f *fakePF) { f.rules += "pass all\n" },
		"foreign table":          func(f *fakePF) { f.tables["foreign_table"] = true },
		"missing table":          func(f *fakePF) { delete(f.tables, DestinationTable) },
		"foreign address":        func(f *fakePF) { f.foreign[SourceTable] = ControlIP + "\n" },
		"foreign adjacent table": func(f *fakePF) { f.foreign[DestinationTable] = ControlIP + "\n" },
	} {
		t.Run(name, func(t *testing.T) {
			a, f := installed(t)
			b := block("block_source", 1)
			if err := a.OperatorReconcile(b, 1, true, testNow); err != nil {
				t.Fatal(err)
			}
			drift(f)
			adds, deletes := operatorMutations(f, "add"), operatorMutations(f, "delete")
			if err := a.OperatorReconcile(b, 2, false, testNow.Add(time.Second)); err == nil || adds != operatorMutations(f, "add") || deletes != operatorMutations(f, "delete") || !f.entries[SourceTable] {
				t.Fatal("foreign drift was changed or reported reconciled", err)
			}
		})
	}
}

func TestOperatorKeepsPolicyExpiryAndRetryableRemoval(t *testing.T) {
	a, f := installed(t)
	b := block("block_source", 9)
	if err := a.OperatorReconcile(b, 1, true, testNow); err != nil {
		t.Fatal(err)
	}
	if err := a.Expire(testNow.Add(20 * time.Second)); err != nil || !f.entries[SourceTable] {
		t.Fatal("operator lease was clamped to legacy ten seconds", err)
	}
	f.fail[key("-a", Anchor, "-t", SourceTable, "-T", "delete", AttackerIP)] = 1
	deadline := testNow.Add(900 * time.Second)
	if err := a.Expire(deadline); err == nil || !f.entries[SourceTable] {
		t.Fatal("fixture did not retain uncertain deletion", err)
	}
	if err := a.Expire(deadline.Add(time.Second)); err != nil || f.entries[SourceTable] {
		t.Fatal("expiry deletion could not retry", err)
	}
	if err := a.OperatorReconcile(b, 2, false, deadline.Add(2*time.Second)); err != nil || f.entries[SourceTable] {
		t.Fatal("expired original block could not be explicitly reconciled absent", err)
	}
}

func TestOperatorAndLegacyMutationModesCannotMix(t *testing.T) {
	t.Run("operator after Apply", func(t *testing.T) {
		a, f := installed(t)
		b := block("block_source", 1)
		if err := a.Apply(b, testNow); err != nil {
			t.Fatal(err)
		}
		calls := len(f.calls)
		if err := a.OperatorReconcile(b, 1, false, testNow); !errors.Is(err, ErrModeConflict) || len(f.calls) != calls || !f.entries[SourceTable] {
			t.Fatal("operator mutated legacy adapter", err)
		}
	})
	t.Run("Apply after operator", func(t *testing.T) {
		a, f := installed(t)
		b := block("block_source", 1)
		if err := a.OperatorReconcile(b, 1, true, testNow); err != nil {
			t.Fatal(err)
		}
		calls := len(f.calls)
		if err := a.Apply(block("block_destination", 2), testNow); !errors.Is(err, ErrModeConflict) || len(f.calls) != calls || f.entries[DestinationTable] {
			t.Fatal("legacy Apply bypassed operator mode", err)
		}
	})
	t.Run("Release after operator", func(t *testing.T) {
		a, f := installed(t)
		b := block("block_source", 1)
		if err := a.OperatorReconcile(b, 1, true, testNow); err != nil {
			t.Fatal(err)
		}
		calls := len(f.calls)
		if err := a.Release("block_source", 1); !errors.Is(err, ErrModeConflict) || len(f.calls) != calls || !f.entries[SourceTable] {
			t.Fatal("legacy Release bypassed persisted operator intent", err)
		}
	})
}

type roundtripStore struct{ data []byte }

func (s *roundtripStore) Save(state noc.State) error {
	var err error
	s.data, err = json.Marshal(state)
	return err
}

type roundtripBackend struct{}

func (roundtripBackend) Set(noc.Block, bool) error { return nil }

func TestNOCStateSafeJSONTimestampRoundtrip(t *testing.T) {
	store := &roundtripStore{}
	c, err := noc.New(noc.State{}, roundtripBackend{}, store)
	if err != nil {
		t.Fatal(err)
	}
	now := testNow.Add(123456789 * time.Nanosecond)
	b := block("block_source", 1)
	b.ExpiresAt = now.Add(time.Hour).Format(time.RFC3339Nano)
	if err = c.Observe(noc.Observation{Block: b, Interface: "epair7a", Risk: "high", ObservedAt: now}, now); err != nil {
		t.Fatal(err)
	}
	snapshot := c.Snapshot(now)
	source := snapshot.Blocks[0]
	actor := noc.Actor{Name: "admin", CanRead: true, CanWrite: true}
	if _, err = c.Execute(noc.Command{Action: "release_temporary", BlockID: source.ID, ExpectedRevision: source.Revision, Minutes: 15, Reason: "Operação autorizada", RequestID: "release-roundtrip"}, actor, now); err != nil {
		t.Fatal(err)
	}
	decode := func() noc.State {
		t.Helper()
		var state noc.State
		if err := safejson.Decode(store.data, &state, 1024*1024, false); err != nil {
			t.Fatal("persisted typed state could not be safely decoded", err)
		}
		if !state.LastNow.Equal(now) || !state.Blocks[0].ObservedAt.Equal(now) || !state.Blocks[0].ReleasedUntil.Equal(now.Add(15*time.Minute)) {
			t.Fatal("timestamp precision or release deadline changed")
		}
		data, err := json.Marshal(state)
		if err != nil || !bytes.Equal(data, store.data) {
			t.Fatal("state roundtrip changed serialized intent", err)
		}
		if _, err = noc.New(state, roundtripBackend{}, store); err != nil {
			t.Fatal("valid restored controller state was rejected", err)
		}
		return state
	}
	decoded := decode()
	if decoded.Blocks[0].Status != "released" || len(decoded.Replay) != 1 || len(decoded.Audit) != 2 {
		t.Fatal("roundtrip lost operator state")
	}
	// The zero ReleasedUntil representation is also legal and must stay zero.
	decoded.Blocks[0].ReleasedUntil = time.Time{}
	data, err := json.Marshal(decoded)
	if err != nil {
		t.Fatal(err)
	}
	var zero noc.State
	if err = safejson.Decode(data, &zero, 1024*1024, false); err != nil || !zero.Blocks[0].ReleasedUntil.IsZero() {
		t.Fatal("zero timestamp cannot roundtrip", err)
	}
	for _, bad := range []string{
		strings.Replace(string(store.data), `"lastNow":"`+now.Format(time.RFC3339Nano)+`"`, `"lastNow":null`, 1),
		strings.Replace(string(store.data), `"lastNow":"`+now.Format(time.RFC3339Nano)+`"`, `"lastNow":"invalid"`, 1),
	} {
		if err = safejson.Decode([]byte(bad), &zero, 1024*1024, false); err == nil {
			t.Fatal("malformed timestamp accepted")
		}
	}
}
