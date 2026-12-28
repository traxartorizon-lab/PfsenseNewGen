// SPDX-License-Identifier: AGPL-3.0-only
package noc

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
)

var testNow = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
var admin = Actor{Name: "admin", CanRead: true, CanWrite: true}

type effect struct {
	Block   Block
	Present bool
}
type memoryBackend struct {
	calls   []effect
	entries map[string]bool
	fail    bool
	before  func()
}

func (m *memoryBackend) Set(b Block, present bool) error {
	if m.before != nil {
		m.before()
	}
	m.calls = append(m.calls, effect{b, present})
	if m.fail {
		return errors.New("kernel failure")
	}
	if m.entries == nil {
		m.entries = map[string]bool{}
	}
	m.entries[b.ID] = present
	return nil
}

type memoryStore struct {
	state   State
	writes  int
	failAt  int
	history []State
}

func (m *memoryStore) Save(s State) error {
	m.writes++
	if m.failAt == m.writes {
		return errors.New("disk failure")
	}
	m.state = clone(s)
	m.history = append(m.history, clone(s))
	return nil
}
func fixture(t *testing.T) (*Controller, *memoryBackend, *memoryStore) {
	t.Helper()
	b, s := &memoryBackend{}, &memoryStore{}
	c, err := New(State{}, b, s)
	if err != nil {
		t.Fatal(err)
	}
	return c, b, s
}
func observation(now time.Time, rev uint64, event string) Observation {
	return Observation{Block: policy.Block{Action: "block_source", Alias: "AI_SUSPECT_SOURCES", IP: "203.0.113.9", Family: 4, ExpiresAt: now.Add(2 * time.Hour).Format(time.RFC3339Nano), Revision: rev, EventID: event, EvidenceID: "evidence-" + event, StateInvalidation: policy.StateInvalidation{Intent: "matching_remote_states", Remote: "203.0.113.9"}, ApplicationStatus: "simulation_only"}, Interface: "epair0a", Risk: "high", ObservedAt: now}
}
func observe(t *testing.T, c *Controller, o Observation, now time.Time) SnapshotBlock {
	t.Helper()
	if err := c.Observe(o, now); err != nil {
		t.Fatal(err)
	}
	s := c.Snapshot(now)
	for _, b := range s.Blocks {
		if b.IP == o.Block.IP && b.Interface == o.Interface && b.Action == o.Block.Action {
			return b
		}
	}
	t.Fatal("observation missing from snapshot")
	return SnapshotBlock{}
}
func cmd(action string, b SnapshotBlock, id string) Command {
	c := Command{Action: action, BlockID: b.ID, ExpectedRevision: b.Revision, Reason: "Investigação local confirmada", RequestID: id}
	if action == "release_temporary" {
		c.Minutes = 15
	}
	return c
}

func TestTemporaryReleaseNewEvidenceAndExpiry(t *testing.T) {
	c, k, _ := fixture(t)
	b := observe(t, c, observation(testNow, 1, "event-1"), testNow)
	if b.Status != "blocked" || !k.entries[b.ID] {
		t.Fatal("fresh observation was not confirmed blocked")
	}
	r := cmd("release_temporary", b, "release-1")
	s, err := c.Execute(r, admin, testNow)
	if err != nil || s.Blocks[0].Status != "released" || k.entries[b.ID] {
		t.Fatalf("release: %v %+v", err, s)
	}
	if err = c.Tick(testNow.Add(14 * time.Minute)); err != nil || len(k.calls) != 3 || k.calls[2].Present {
		t.Fatal("release ended early", err)
	}
	if c.Snapshot(testNow.Add(15 * time.Minute)).Blocks[0].Status != "pending" {
		t.Fatal("snapshot claimed elapsed release was reconciled")
	}
	if err = c.Tick(testNow.Add(15 * time.Minute)); err != nil || !k.entries[b.ID] || c.Snapshot(testNow.Add(15 * time.Minute)).Blocks[0].Status != "blocked" {
		t.Fatal("release did not resume containment", err)
	}
	b = c.Snapshot(testNow.Add(15 * time.Minute)).Blocks[0]
	if _, err = c.Execute(cmd("release_temporary", b, "release-2"), admin, testNow.Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	fresh := observation(testNow.Add(16*time.Minute), 2, "event-2")
	b = observe(t, c, fresh, testNow.Add(16*time.Minute))
	if b.Status != "blocked" || !k.entries[b.ID] {
		t.Fatal("new evidence did not immediately cancel release")
	}
	if err = c.Tick(testNow.Add(3 * time.Hour)); err != nil || k.entries[b.ID] || c.Snapshot(testNow.Add(3 * time.Hour)).Blocks[0].Status != "expired" {
		t.Fatal("expired containment was resurrected", err)
	}
}

func TestLocalAndAnalyticalCopiesOfOneProofCannotCancelRelease(t *testing.T) {
	c, k, _ := fixture(t)
	proof := "pf-" + strings.Repeat("a", 64)
	local := observation(testNow, 1, "local-"+proof)
	local.Block.EvidenceID = local.Block.EventID
	b := observe(t, c, local, testNow)
	if _, err := c.Execute(cmd("release_temporary", b, "release-proof"), admin, testNow.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	calls := len(k.calls)
	analytical := observation(testNow, 2, proof)
	analytical.Block.EvidenceID = proof
	if err := c.Observe(analytical, testNow.Add(2*time.Second)); !errors.Is(err, ErrStaleObservation) || k.entries[b.ID] || len(k.calls) != calls || c.Snapshot(testNow.Add(2 * time.Second)).Blocks[0].Status != "released" {
		t.Fatal("same proof cancelled operator release", err)
	}
	fresh := observation(testNow.Add(3*time.Second), 3, "pf-"+strings.Repeat("b", 64))
	fresh.Block.EvidenceID = fresh.Block.EventID
	if err := c.Observe(fresh, testNow.Add(3*time.Second)); err != nil || !k.entries[b.ID] {
		t.Fatal("new proof did not reblock", err)
	}
}

func TestExceptionsAreExactAndAlertsRemain(t *testing.T) {
	c, k, _ := fixture(t)
	b := observe(t, c, observation(testNow, 1, "event-1"), testNow)
	s, err := c.Execute(cmd("add_exception", b, "exception-1"), admin, testNow)
	if err != nil || len(s.Blocks) != 1 || s.Blocks[0].Status != "exception" || len(s.Exceptions) != 1 || k.entries[b.ID] {
		t.Fatalf("exception did not retain alert: %+v %v", s, err)
	}
	other := observation(testNow.Add(time.Second), 2, "event-other")
	other.Interface = "epair1a"
	otherBlock := observe(t, c, other, testNow.Add(time.Second))
	if otherBlock.Status != "blocked" || !k.entries[otherBlock.ID] {
		t.Fatal("interface exception escaped exact scope")
	}
	otherAction := observation(testNow.Add(time.Second), 2, "event-action")
	otherAction.Block.Action = "block_destination"
	otherAction.Block.Alias = "AI_SUSPECT_DESTS"
	if got := observe(t, c, otherAction, testNow.Add(time.Second)); got.Status != "blocked" || !k.entries[got.ID] {
		t.Fatal("exception escaped action scope")
	}
	otherIP := observation(testNow.Add(time.Second), 2, "event-address")
	otherIP.Block.IP = "203.0.113.10"
	otherIP.Block.StateInvalidation.Remote = otherIP.Block.IP
	if got := observe(t, c, otherIP, testNow.Add(time.Second)); got.Status != "blocked" || !k.entries[got.ID] {
		t.Fatal("exception escaped address scope")
	}
	fresh := observation(testNow.Add(2*time.Second), 3, "event-3")
	b = observe(t, c, fresh, testNow.Add(2*time.Second))
	if b.Status != "exception" {
		t.Fatal("active exact exception did not persist across evidence")
	}
	remove := cmd("remove_exception", b, "remove-1")
	remove.ExceptionID = s.Exceptions[0].ID
	s, err = c.Execute(remove, admin, testNow.Add(3*time.Second))
	if err != nil || len(s.Exceptions) != 0 || !k.entries[b.ID] || s.Blocks[0].Status != "blocked" {
		t.Fatal("removal did not resume latest valid containment", err, s)
	}
}

func TestLANExceptionDoesNotFollowReassignedAddress(t *testing.T) {
	c, k, _ := fixture(t)
	o := observation(testNow, 1, "lan-1")
	o.Block.Action = "quarantine_host"
	o.Block.Alias = "AI_QUARANTINE"
	o.Block.IP = "192.168.1.9"
	o.Block.StateInvalidation = policy.StateInvalidation{Intent: "matching_host_states", Host: o.Block.IP}
	o.AssetID = "asset-1"
	o.BindingID = "binding-1"
	o.Generation = 1
	b := observe(t, c, o, testNow)
	if _, err := c.Execute(cmd("add_exception", b, "lan-exception"), admin, testNow); err != nil {
		t.Fatal(err)
	}
	o.ObservedAt = testNow.Add(time.Second)
	o.Block.Revision = 2
	o.Block.EventID = "lan-2"
	o.Block.EvidenceID = "evidence-lan-2" // New asset binding requires new evidence, not a reused old proof.
	o.AssetID = "asset-2"
	o.BindingID = "binding-2"
	o.Generation = 2
	b = observe(t, c, o, testNow.Add(time.Second))
	if b.Status != "blocked" || !k.entries[b.ID] {
		t.Fatal("old asset exception suppressed reassigned host")
	}
}

func TestRejectedCommandsNeverWriteOrAct(t *testing.T) {
	c, k, d := fixture(t)
	b := observe(t, c, observation(testNow, 1, "event-1"), testNow)
	release := cmd("release_temporary", b, "first-release")
	if _, err := c.Execute(release, admin, testNow); err != nil {
		t.Fatal(err)
	}
	writes, calls := d.writes, len(k.calls)
	before := clone(d.state)
	tests := []struct {
		c    Command
		a    Actor
		want error
	}{
		{release, admin, ErrReplay},
		{cmd("release_temporary", b, "stale-new-id"), admin, ErrStale},
		{cmd("add_exception", c.Snapshot(testNow).Blocks[0], "readonly"), Actor{Name: "reader", CanRead: true}, ErrForbidden},
		{Command{Action: "cancel"}, admin, ErrCommand},
		{Command{Action: "snapshot", Reason: "unused"}, admin, ErrCommand},
	}
	for _, tt := range tests {
		if _, err := c.Execute(tt.c, tt.a, testNow); !errors.Is(err, tt.want) {
			t.Fatalf("got %v want %v", err, tt.want)
		}
		if d.writes != writes || len(k.calls) != calls || !reflect.DeepEqual(before, d.state) {
			t.Fatal("rejected command mutated state, audit or backend")
		}
	}
	if err := c.Observe(observation(testNow, 1, "event-1"), testNow); !errors.Is(err, ErrStaleObservation) || d.writes != writes || len(k.calls) != calls {
		t.Fatal("replayed evidence mutated state", err)
	}
}

func TestWriteAheadAndConfirmationFailures(t *testing.T) {
	t.Run("intent save failure", func(t *testing.T) {
		c, k, d := fixture(t)
		d.failAt = 1
		if err := c.Observe(observation(testNow, 1, "event-1"), testNow); !errors.Is(err, ErrStore) {
			t.Fatal(err)
		}
		if len(k.calls) != 0 || len(c.Snapshot(testNow).Blocks) != 0 || c.Snapshot(testNow).Healthy {
			t.Fatal("failed intent touched backend or reported healthy")
		}
	})
	t.Run("kernel failure then reconcile", func(t *testing.T) {
		c, k, d := fixture(t)
		k.fail = true
		if err := c.Observe(observation(testNow, 1, "event-1"), testNow); !errors.Is(err, ErrBackend) {
			t.Fatal(err)
		}
		s := c.Snapshot(testNow)
		if s.Healthy || s.Blocks[0].Status != "failed" || len(d.state.Pending) != 1 || d.state.Audit[0].Result != "failed" {
			t.Fatal("kernel failure claimed applied", s)
		}
		k.fail = false
		if err := c.Tick(testNow.Add(time.Second)); err != nil || c.Snapshot(testNow.Add(time.Second)).Blocks[0].Status != "blocked" || len(d.state.Pending) != 0 {
			t.Fatal("pending operation did not reconcile", err)
		}
	})
	t.Run("confirmation save failure and crash", func(t *testing.T) {
		c, k, d := fixture(t)
		d.failAt = 2
		k.before = func() {
			if len(d.state.Pending) != 1 || d.state.Audit[0].Result != "pending" {
				t.Fatal("effect preceded durable intent and audit")
			}
		}
		if err := c.Observe(observation(testNow, 1, "event-1"), testNow); !errors.Is(err, ErrStore) {
			t.Fatal(err)
		}
		if c.Snapshot(testNow).Blocks[0].Status != "pending" || c.Snapshot(testNow).Healthy || !k.entries[c.Snapshot(testNow).Blocks[0].ID] {
			t.Fatal("uncertain committed effect was reported applied")
		}
		k.before = nil
		d.failAt = 0
		restarted, err := New(d.state, k, d)
		if err != nil {
			t.Fatal(err)
		}
		if err = restarted.Tick(testNow.Add(time.Second)); err != nil || restarted.Snapshot(testNow.Add(time.Second)).Blocks[0].Status != "blocked" {
			t.Fatal("crash journal did not reconcile", err)
		}
	})
}

func TestRestartReconcilesCurrentTimeBeforeOldRelease(t *testing.T) {
	c, k, d := fixture(t)
	b := observe(t, c, observation(testNow, 1, "event-1"), testNow)
	if _, err := c.Execute(cmd("release_temporary", b, "release-before-crash"), admin, testNow); err != nil {
		t.Fatal(err)
	}
	restarted, err := New(d.state, k, d)
	if err != nil {
		t.Fatal(err)
	}
	if restarted.Snapshot(testNow.Add(16 * time.Minute)).Blocks[0].Status != "pending" {
		t.Fatal("restart trusted disk as kernel readback")
	}
	if err = restarted.Tick(testNow.Add(16 * time.Minute)); err != nil || !k.entries[b.ID] {
		t.Fatal("restart replayed obsolete temporary release", err)
	}
	serialized, err := json.Marshal(d.state)
	if err != nil {
		t.Fatal(err)
	}
	var disk State
	if err = json.Unmarshal(serialized, &disk); err != nil {
		t.Fatal(err)
	}
	if _, err = New(disk, k, d); err != nil {
		t.Fatal("valid JSON roundtrip rejected", err)
	}
	if err = restarted.Tick(testNow); !errors.Is(err, ErrClock) {
		t.Fatal("clock rollback accepted", err)
	}
}

func TestStrictCommandAndObservationBoundaries(t *testing.T) {
	id := strings.Repeat("a", 64)
	valid := `{"action":"release_temporary","blockId":"` + id + `","expectedRevision":1,"minutes":15,"reason":"Operação autorizada","requestId":"r1"}`
	if _, err := DecodeCommand([]byte(valid)); err != nil {
		t.Fatal("valid command rejected", err)
	}
	bad := []string{
		`{"action":"snapshot","minutes":0}`, `{"action":"snapshot","actor":"admin"}`, `{"action":"snapshot","Action":"snapshot"}`, `{"action":"snapshot","action":"snapshot"}`,
		strings.Replace(valid, `"minutes":15`, `"minutes":5`, 1), strings.Replace(valid, `"expectedRevision":1`, `"expectedRevision":1.0`, 1), strings.Replace(valid, `"requestId":"r1"`, `"requestId":null`, 1),
		strings.Replace(valid, `"reason":"Operação autorizada"`, `"reason":"line\nbreak"`, 1), valid + `{}`, `{"action":"cancel"}`, `{"action":"model_command"}`, strings.Repeat(" ", MaxRequestBytes) + `{}`,
	}
	for _, data := range bad {
		if _, err := DecodeCommand([]byte(data)); !errors.Is(err, ErrCommand) {
			t.Fatalf("accepted invalid command %q", data[:min(len(data), 180)])
		}
	}
	c, k, d := fixture(t)
	for _, change := range []func(*Observation){
		func(o *Observation) { o.Block.IP = "203.0.113.9/32" }, func(o *Observation) { o.Block.IP = "203.0.113.09" }, func(o *Observation) { o.Block.Alias = "other" }, func(o *Observation) { o.Interface = "epair0a;reboot" }, func(o *Observation) { o.Risk = "low" }, func(o *Observation) { o.ObservedAt = testNow.Add(-6 * time.Minute) }, func(o *Observation) { o.Block.ExpiresAt = testNow.Format(time.RFC3339Nano) },
	} {
		o := observation(testNow, 1, "event-1")
		change(&o)
		if err := c.Observe(o, testNow); !errors.Is(err, ErrObservation) {
			t.Fatal("invalid observation accepted", err)
		}
	}
	if d.writes != 0 || len(k.calls) != 0 {
		t.Fatal("invalid observation had effects")
	}
}

func TestPendingReleaseCannotOverrideNewObservationAfterRestart(t *testing.T) {
	c, k, d := fixture(t)
	b := observe(t, c, observation(testNow, 1, "initial"), testNow)
	d.failAt = d.writes + 2 // backend removes, but recording confirmation fails.
	if _, err := c.Execute(cmd("release_temporary", b, "uncertain-release"), admin, testNow); !errors.Is(err, ErrStore) {
		t.Fatal(err)
	}
	if k.entries[b.ID] || len(d.state.Pending) != 1 {
		t.Fatal("expected durable uncertain release")
	}
	d.failAt = 0
	b = observe(t, c, observation(testNow.Add(time.Second), 2, "new-threat"), testNow.Add(time.Second))
	if !k.entries[b.ID] || b.Status != "blocked" {
		t.Fatal("new observation lost to pending release")
	}
	restarted, err := New(d.state, k, d)
	if err != nil {
		t.Fatal(err)
	}
	if err = restarted.Tick(testNow.Add(2 * time.Second)); err != nil || !k.entries[b.ID] {
		t.Fatal("restart resurrected cancelled release", err)
	}
}

func TestBoundedReplayCacheRetainsCASProtectionAndRecovery(t *testing.T) {
	c, k, d := fixture(t)
	b := observe(t, c, observation(testNow, 1, "initial"), testNow)
	oldCommand := cmd("release_temporary", b, "request-0")
	for i := 0; i < MaxReplay; i++ {
		s, err := c.Execute(cmd("release_temporary", b, fmt.Sprintf("request-%d", i)), admin, testNow)
		if err != nil {
			t.Fatal(err)
		}
		b = s.Blocks[0]
	}
	if _, err := c.Execute(cmd("release_temporary", b, "overflow"), admin, testNow); err != nil || len(d.state.Replay) != MaxReplay {
		t.Fatal("bounded replay cache disabled legitimate recovery", err)
	}
	writes, calls := d.writes, len(k.calls)
	if _, err := c.Execute(oldCommand, admin, testNow); !errors.Is(err, ErrStale) || writes != d.writes || calls != len(k.calls) {
		t.Fatal("evicted exact command bypassed its stale CAS", err)
	}
	for i := uint64(2); i < MaxAudit+20; i++ {
		b = observe(t, c, observation(testNow, i, fmt.Sprintf("event-%d", i)), testNow)
	}
	if len(d.state.Audit) != MaxAudit || len(d.state.Blocks) != 1 || len(d.state.Replay) != MaxReplay {
		t.Fatal("caps lost active alert/replay or overflowed")
	}
	if _, err := New(d.state, k, d); err != nil {
		t.Fatal("bounded state cannot restart", err)
	}
}

func TestInvalidPersistentScopeRejectedBeforeBackend(t *testing.T) {
	c, k, d := fixture(t)
	observe(t, c, observation(testNow, 1, "initial"), testNow)
	for _, change := range []func(*State){
		func(s *State) { s.Blocks[0].Policy.Alias = "AI_QUARANTINE" },
		func(s *State) { s.Blocks[0].IP = "203.0.113.9/32" },
		func(s *State) { s.Blocks[0].ObservedAt = testNow.Add(time.Hour) },
		func(s *State) {
			s.Replay = []Replay{{RequestID: "duplicate", At: testNow}, {RequestID: "duplicate", At: testNow}}
		},
		func(s *State) { s.Sequence = MaxRevision + 1 },
	} {
		s := clone(d.state)
		change(&s)
		calls := len(k.calls)
		if _, err := New(s, k, d); !errors.Is(err, ErrState) || len(k.calls) != calls {
			t.Fatal("invalid persistent scope accepted", err)
		}
	}
}

func TestClockAdvancesOnIdleTickWithoutDiskWrite(t *testing.T) {
	c, k, d := fixture(t)
	observe(t, c, observation(testNow, 1, "initial"), testNow)
	writes := d.writes
	if err := c.Tick(testNow.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	calls := len(k.calls)
	if err := c.Observe(observation(testNow.Add(30*time.Second), 2, "new"), testNow.Add(30*time.Second)); !errors.Is(err, ErrClock) || d.writes != writes || len(k.calls) != calls {
		t.Fatal("clock regression following idle tick accepted", err)
	}
}

func TestRemovingExceptionAfterLatestContainmentExpiresDoesNotReblock(t *testing.T) {
	c, k, _ := fixture(t)
	o := observation(testNow, 1, "initial")
	o.Block.ExpiresAt = testNow.Add(time.Minute).Format(time.RFC3339Nano)
	b := observe(t, c, o, testNow)
	s, err := c.Execute(cmd("add_exception", b, "exception"), admin, testNow)
	if err != nil {
		t.Fatal(err)
	}
	remove := cmd("remove_exception", s.Blocks[0], "remove-after-expiry")
	remove.ExceptionID = s.Exceptions[0].ID
	s, err = c.Execute(remove, admin, testNow.Add(2*time.Minute))
	if err != nil || k.entries[b.ID] || s.Blocks[0].Status != "expired" {
		t.Fatal("removing exception resurrected expired evidence", err, s)
	}
}
