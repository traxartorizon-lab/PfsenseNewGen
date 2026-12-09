// SPDX-License-Identifier: AGPL-3.0-only
package policy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
var testChannel = Channel{CollectorID: "suricata-lab"}

func labConfig(t *testing.T) Config {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "config", "lab.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfig(b)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}
func engineFor(t *testing.T, cfg Config) *Engine {
	t.Helper()
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}
func testExternal() Event {
	return Event{ID: "external-1", EvidenceID: "observation-1", ObservedAt: iso(testNow.UnixMilli()), Detector: "external_attack", Risk: "suspected", SubjectIP: "203.0.113.9", PeerIP: "192.168.10.20", Interface: "wan", Attribution: "bidirectional_session"}
}
func testHost() Event {
	return Event{ID: "host-1", EvidenceID: "host-observation-1", ObservedAt: iso(testNow.UnixMilli()), Detector: "lan_compromise", Risk: "high", SubjectIP: "192.168.10.20", Interface: "lan", Attribution: "endpoint_binding", AssetID: "lab-pc-20", BindingID: "lease-v1"}
}
func fresh(event Event, id string, now time.Time) Event {
	event.ID, event.EvidenceID, event.ObservedAt = id, id, iso(now.UnixMilli())
	return event
}
func mustSnapshot(t *testing.T, e *Engine, now time.Time) Snapshot {
	t.Helper()
	s, err := e.Snapshot(now)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func wantReason(t *testing.T, r Result, reason string) {
	t.Helper()
	if r.Status != "rejected" || r.Reason != reason || len(r.Actions) != 0 {
		t.Fatalf("got %+v, want rejected %s", r, reason)
	}
}

func TestSimulationSubjectsAndCanonicalIdentity(t *testing.T) {
	e := engineFor(t, labConfig(t))
	r := e.Ingest(testExternal(), testChannel, testNow, Options{})
	if r.Status != "would_block" || len(r.Actions) != 2 {
		t.Fatal(r)
	}
	for i, action := range []string{"block_source", "block_destination"} {
		b := r.Actions[i]
		if b.Action != action || b.IP != "203.0.113.9" || b.Alias != actionAliases[action] || b.ApplicationStatus != "simulation_only" || b.ExpiresAt != iso(testNow.Add(900*time.Second).UnixMilli()) || b.StateInvalidation != (StateInvalidation{Intent: "matching_remote_states", Remote: b.IP}) {
			t.Fatal(b)
		}
	}
	h := e.Ingest(testHost(), Channel{CollectorID: "endpoint-lab"}, testNow, Options{})
	if h.Status != "would_block" || h.Actions[0].StateInvalidation != (StateInvalidation{Intent: "matching_host_states", Host: "192.168.10.20"}) {
		t.Fatal(h)
	}
	v6 := fresh(testExternal(), "ipv6", testNow)
	v6.SubjectIP, v6.PeerIP = "2001:0DB8:0:0:0:0:0:9", "fd42:10::20"
	first := e.Ingest(v6, testChannel, testNow, Options{})
	if first.Status != "would_block" || first.Actions[0].IP != "2001:db8:0:0:0:0:0:9" || first.Actions[0].Family != 6 {
		t.Fatal(first)
	}
	v6 = fresh(v6, "ipv6-fresh", testNow.Add(time.Second))
	v6.SubjectIP = "2001:db8::9"
	if r = e.Ingest(v6, testChannel, testNow.Add(time.Second), Options{}); r.Status != "would_block" {
		t.Fatal(r)
	}
	if s := mustSnapshot(t, e, testNow.Add(time.Second)); len(s.ActiveBlocks) != 5 {
		t.Fatal(s)
	}
}

func TestAuthorityAndAttributionRejections(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Event, *Channel)
		reason string
	}{
		{"collector", func(_ *Event, c *Channel) { c.CollectorID = "unknown" }, "collector_not_authorized"},
		{"detector authority", func(_ *Event, c *Channel) { c.CollectorID = "flow-lab" }, "collector_not_authorized"},
		{"origin", func(e *Event, _ *Channel) { e.Attribution = "syn_only" }, "unconfirmed_origin"},
		{"direction", func(e *Event, _ *Channel) { e.Interface = "lan" }, "invalid_external_source_scope"},
		{"peer", func(e *Event, _ *Channel) { e.PeerIP = "198.51.100.1" }, "invalid_external_source_scope"},
		{"id injection", func(e *Event, _ *Channel) { e.ID = "x; echo" }, "invalid_identifiers"},
		{"protected", func(e *Event, _ *Channel) { *e = testHost(); e.SubjectIP = "192.168.10.1" }, "protected_infrastructure"},
		{"stale", func(e *Event, _ *Channel) {
			e.ObservedAt = iso(testNow.Add(-120*time.Second - time.Millisecond).UnixMilli())
		}, "stale_or_future_event"},
		{"future", func(e *Event, _ *Channel) {
			e.ObservedAt = iso(testNow.Add(10*time.Second + time.Millisecond).UnixMilli())
		}, "stale_or_future_event"},
		{"timezone", func(e *Event, _ *Channel) { e.ObservedAt = "2026-12-06T15:00:00" }, "stale_or_future_event"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := engineFor(t, labConfig(t))
			event, channel := testExternal(), testChannel
			tc.change(&event, &channel)
			wantReason(t, e.Ingest(event, channel, testNow, Options{}), tc.reason)
			if s := mustSnapshot(t, e, testNow); len(s.ActiveBlocks) != 0 || s.RememberedKeys != 0 {
				t.Fatal(s)
			}
		})
	}
}

func TestNumericAddressAndExternalScope(t *testing.T) {
	for _, ip := range []string{"attacker.example", "203.0.113.9;echo", "203.0.113.9 ", "203.000.113.9", "203.0.113.9/32", "fe80::1%lan", "::ffff:203.0.113.9", "::ffff:cb00:7109", "0:0:0:0:0:ffff:cb00:7109", "::203.0.113.9"} {
		e := engineFor(t, labConfig(t))
		event := testExternal()
		event.SubjectIP = ip
		wantReason(t, e.Ingest(event, testChannel, testNow, Options{}), "invalid_ip")
	}
	for _, ip := range []string{"0.1.2.3", "10.0.0.2", "100.64.1.1", "127.0.0.1", "169.254.1.2", "172.16.1.2", "192.168.2.3", "224.0.0.1", "255.255.255.255", "::", "::1", "::c000:203", "fc00::1", "fe80::1", "ff02::1"} {
		e := engineFor(t, labConfig(t))
		event := testExternal()
		event.SubjectIP = ip
		wantReason(t, e.Ingest(event, testChannel, testNow, Options{}), "invalid_external_source_scope")
	}
}

func TestReplayNamespacesAndMissingAction(t *testing.T) {
	cfg := labConfig(t)
	cfg.Collectors["other-lab"] = []string{"external_attack"}
	e := engineFor(t, cfg)
	initial := e.Ingest(testExternal(), testChannel, testNow, Options{OnlyActions: []string{"block_destination"}})
	if initial.Status != "would_block" || len(initial.Actions) != 1 {
		t.Fatal(initial)
	}
	next := testNow.Add(time.Minute)
	event := testExternal()
	event.ID = "copy"
	event.ObservedAt = iso(next.UnixMilli())
	r := e.Ingest(event, Channel{CollectorID: "other-lab"}, next, Options{})
	if r.Status != "would_block" || len(r.Actions) != 1 || r.Actions[0].Action != "block_source" {
		t.Fatal(r)
	}
	event.ID = "another-copy"
	if r = e.Ingest(event, testChannel, next, Options{}); r.Status != "duplicate" {
		t.Fatal(r)
	}
	s := mustSnapshot(t, e, next)
	if !reflect.DeepEqual(s.ActiveBlocks[0], initial.Actions[0]) {
		t.Fatal("replay renewed earlier action")
	}
	event.ID = "retarget"
	event.SubjectIP = "203.0.113.10"
	wantReason(t, e.Ingest(event, testChannel, next, Options{}), "evidence_scope_changed")
	event = testExternal()
	event.EvidenceID = "independent-observation"
	event.ObservedAt = iso(next.UnixMilli())
	if r = e.Ingest(event, testChannel, next, Options{}); r.Status != "duplicate" {
		t.Fatal("same event id must not renew", r)
	}
	// Delimiter-bearing identifiers remain independent tuples, including the
	// namespace used to distinguish evidence from collector-specific event IDs.
	cfg = labConfig(t)
	cfg.Collectors["sensor:alpha"] = []string{"external_attack"}
	cfg.Collectors["sensor"] = []string{"external_attack"}
	cfg.Collectors["evidence"] = []string{"external_attack"}
	e = engineFor(t, cfg)
	for i, c := range []Channel{{"sensor:alpha"}, {"sensor"}, {"evidence"}} {
		x := fresh(testExternal(), fmt.Sprintf("observation-%d", i), testNow)
		x.ID = []string{"event", "alpha:event", "upstream-name"}[i]
		x.SubjectIP = fmt.Sprintf("203.0.113.%d", 10+i)
		if r = e.Ingest(x, c, testNow, Options{}); r.Status != "would_block" {
			t.Fatal(r)
		}
	}
	x := fresh(testExternal(), "upstream-name", testNow)
	x.SubjectIP = "203.0.113.99"
	if r = e.Ingest(x, testChannel, testNow, Options{}); r.Status != "would_block" {
		t.Fatal(r)
	}
}

func TestExpiryEpisodeRateAndAtomicCaps(t *testing.T) {
	t.Run("capacity", func(t *testing.T) {
		cfg := labConfig(t)
		cfg.MaxActiveBlocks = 1
		e := engineFor(t, cfg)
		wantReason(t, e.Ingest(testExternal(), testChannel, testNow, Options{}), "block_capacity_reached")
		s := mustSnapshot(t, e, testNow)
		if len(s.ActiveBlocks) != 0 || s.RememberedKeys != 0 || e.state.lastRevision != 0 || len(e.state.admissions) != 0 {
			t.Fatal("partial admission", s)
		}
	})
	t.Run("memory", func(t *testing.T) {
		cfg := labConfig(t)
		cfg.MaxRememberedEvents = 1
		e := engineFor(t, cfg)
		wantReason(t, e.Ingest(testExternal(), testChannel, testNow, Options{}), "event_capacity_reached")
		if len(mustSnapshot(t, e, testNow).ActiveBlocks) != 0 {
			t.Fatal("partial memory admission")
		}
	})
	t.Run("rate", func(t *testing.T) {
		cfg := labConfig(t)
		cfg.MaxNewBlocksPerMinute = 2
		e := engineFor(t, cfg)
		e.Ingest(testExternal(), testChannel, testNow, Options{})
		event := fresh(testExternal(), "new", testNow.Add(time.Second))
		event.SubjectIP = "203.0.113.10"
		wantReason(t, e.Ingest(event, testChannel, testNow.Add(time.Second), Options{}), "block_capacity_reached")
		event = fresh(event, "new-minute", testNow.Add(time.Minute))
		if r := e.Ingest(event, testChannel, testNow.Add(time.Minute), Options{}); r.Status != "would_block" {
			t.Fatal(r)
		}
	})
	t.Run("episode and replay", func(t *testing.T) {
		cfg := labConfig(t)
		cfg.MaxEpisodeSeconds = 100
		cfg.TTLSeconds = map[string]int{"suspected": 60, "high": 90, "critical": 100}
		e := engineFor(t, cfg)
		first := e.Ingest(testExternal(), testChannel, testNow, Options{})
		later := testNow.Add(50 * time.Second)
		r := e.Ingest(fresh(testExternal(), "renewal", later), testChannel, later, Options{})
		if r.Status != "would_block" || r.Actions[0].ExpiresAt != iso(testNow.Add(100*time.Second).UnixMilli()) || r.Actions[0].Revision <= first.Actions[0].Revision {
			t.Fatal(r)
		}
		end := testNow.Add(100 * time.Second)
		if len(mustSnapshot(t, e, end).ActiveBlocks) != 0 {
			t.Fatal("episode cap exceeded")
		}
		r = e.Ingest(fresh(testExternal(), "renewal", end), testChannel, end, Options{})
		if r.Status != "duplicate" {
			t.Fatal("replay recreated episode", r)
		}
	})
	t.Run("revision safe integer", func(t *testing.T) {
		e := engineFor(t, labConfig(t))
		e.state.lastRevision = MaxSafeInteger - 1
		r := e.Ingest(testExternal(), testChannel, testNow, Options{})
		if r.Status != "would_block" || r.Actions[0].Revision != MaxSafeInteger {
			t.Fatal(r)
		}
		before := e.state.clone()
		wantReason(t, e.Ingest(fresh(testExternal(), "overflow", testNow), testChannel, testNow, Options{}), "revision_capacity_reached")
		if !reflect.DeepEqual(before, e.state) {
			t.Fatal("revision overflow changed state")
		}
	})
}

func TestDHCPGenerationAndDelayedRelease(t *testing.T) {
	cfg := labConfig(t)
	e := engineFor(t, cfg)
	initial := e.Ingest(testHost(), testChannel, testNow, Options{})
	if initial.Status != "would_block" {
		t.Fatal(initial)
	}
	old := initial.Actions[0]
	b := cfg.AssetBindings[0]
	if err := e.BindAsset(b); err != nil {
		t.Fatal(err)
	}
	conflict := b
	conflict.AssetID = "impostor"
	if err := e.BindAsset(conflict); err == nil || err.Error() != "conflicting_binding_generation" {
		t.Fatal(err)
	}
	b.AssetID, b.BindingID, b.Generation, b.ValidUntil = "new-pc", "lease-v2", 2, iso(testNow.Add(time.Minute).UnixMilli())
	if err := e.BindAsset(b); err != nil {
		t.Fatal(err)
	}
	if len(mustSnapshot(t, e, testNow).ActiveBlocks) != 0 {
		t.Fatal("previous asset remained quarantined")
	}
	wantReason(t, e.Ingest(fresh(testHost(), "old", testNow), testChannel, testNow, Options{}), "unknown_or_changed_asset_binding")
	h := fresh(testHost(), "new", testNow)
	h.AssetID, h.BindingID = b.AssetID, b.BindingID
	current := e.Ingest(h, testChannel, testNow, Options{})
	if current.Status != "would_block" {
		t.Fatal(current)
	}
	if err := e.BindAsset(cfg.AssetBindings[0]); err == nil || err.Error() != "stale_binding_generation" {
		t.Fatal(err)
	}
	if released, err := e.Release(old.Action, old.IP, old.Revision, testNow); err != nil || released {
		t.Fatalf("stale release %v %v", released, err)
	}
	if len(mustSnapshot(t, e, testNow.Add(time.Minute)).ActiveBlocks) != 0 {
		t.Fatal("expired lease remained quarantined")
	}
	// Expired entries remain generation tombstones; an old lease cannot return.
	if err := e.BindAsset(cfg.AssetBindings[0]); err == nil || err.Error() != "stale_binding_generation" {
		t.Fatal(err)
	}
	for _, generation := range []uint64{0, MaxSafeInteger + 1} {
		b.Generation = generation
		if err := e.BindAsset(b); err == nil {
			t.Fatal("unsafe generation accepted")
		}
	}
}

func TestCandidateAndFingerprintAreReadOnlyAndRelevant(t *testing.T) {
	cfg := labConfig(t)
	e := engineFor(t, cfg)
	before := e.state.clone()
	if err := e.ValidateCandidate(testExternal(), testChannel, "block_destination", testNow); err != nil {
		t.Fatal(err)
	}
	if err := e.ValidateCandidate(testExternal(), testChannel, "quarantine_host", testNow); err == nil {
		t.Fatal("candidate widened authority")
	}
	ips := []string{"192.168.10.20", "203.0.113.9"}
	fp, err := e.ContextFingerprint(ips, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, e.state) {
		t.Fatal("validation admitted or advanced clock")
	}
	b := cfg.AssetBindings[1]
	b.Generation++
	if err = e.BindAsset(b); err != nil {
		t.Fatal(err)
	}
	fp2, _ := e.ContextFingerprint([]string{"203.0.113.9", "192.168.10.20", "203.0.113.9"}, testNow)
	if fp != fp2 {
		t.Fatal("unrelated binding/order changed fingerprint")
	}
	b = cfg.AssetBindings[0]
	b.Generation++
	b.ValidUntil = iso(testNow.Add(time.Minute).UnixMilli())
	if err = e.BindAsset(b); err != nil {
		t.Fatal(err)
	}
	fp2, _ = e.ContextFingerprint(ips, testNow)
	if fp == fp2 {
		t.Fatal("relevant generation omitted")
	}
	fp3, _ := e.ContextFingerprint(ips, testNow.Add(time.Minute))
	if fp2 == fp3 {
		t.Fatal("binding expiry omitted")
	}
	if e.state.hasNow {
		t.Fatal("fingerprint advanced clock")
	}
}

func TestApplyBatchRevalidatesAndRollsBackAllState(t *testing.T) {
	cfg := labConfig(t)
	cfg.MaxActiveBlocks = 2
	e := engineFor(t, cfg)
	ips := []string{"203.0.113.9", "192.168.10.20", "203.0.113.10"}
	fp, _ := e.ContextFingerprint(ips, testNow)
	x := fresh(testExternal(), "second", testNow)
	x.SubjectIP = "203.0.113.10"
	before := e.state.clone()
	for _, incomplete := range [][]string{{"203.0.113.9"}, {"192.168.10.20"}} {
		missingFingerprint, err := e.ContextFingerprint(incomplete, testNow)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = e.ApplyBatch([]Admission{{Event: testExternal(), Channel: testChannel}}, testNow, missingFingerprint, incomplete); err == nil || err.Error() != "incomplete_context" {
			t.Fatal("admission with uncovered subject or peer", err)
		}
		if !reflect.DeepEqual(before, e.state) {
			t.Fatal("incomplete context changed state")
		}
	}
	if _, err := e.ApplyBatch([]Admission{{Event: testExternal(), Channel: testChannel}, {Event: x, Channel: testChannel}}, testNow, fp, ips); err == nil || err.Error() != "policy_rejected:block_capacity_reached" || !errors.Is(err, ErrCapacity) {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, e.state) {
		t.Fatal("batch left partial actions, revisions, memory, rate slots, or clock")
	}
	b := cfg.AssetBindings[0]
	b.Generation++
	if err := e.BindAsset(b); err != nil {
		t.Fatal(err)
	}
	before = e.state.clone()
	if _, err := e.ApplyBatch([]Admission{{Event: testExternal(), Channel: testChannel}}, testNow, fp, ips); err == nil || err.Error() != "context_changed" {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, e.state) {
		t.Fatal("context mismatch changed state")
	}
	fp, _ = e.ContextFingerprint(ips, testNow)
	results, err := e.ApplyBatch([]Admission{{Event: testExternal(), Channel: testChannel}, {Event: testExternal(), Channel: testChannel}}, testNow, fp, ips)
	if err != nil || len(results) != 2 || results[0].Status != "would_block" || results[1].Status != "duplicate" {
		t.Fatalf("%+v %v", results, err)
	}
	if s := mustSnapshot(t, e, testNow); len(s.ActiveBlocks) != 2 || s.RememberedKeys != 2 {
		t.Fatal(s)
	}
	if _, err = e.Snapshot(testNow.Add(-time.Millisecond)); err == nil {
		t.Fatal("clock rollback accepted")
	}
}

func TestApplyBatchContextCoverageUsesCanonicalIPs(t *testing.T) {
	e := engineFor(t, labConfig(t))
	contextIPs := []string{"2001:db8::9", "fd42:10:0:0:0:0:0:20"}
	fingerprint, err := e.ContextFingerprint(contextIPs, testNow)
	if err != nil {
		t.Fatal(err)
	}
	event := testExternal()
	event.SubjectIP, event.PeerIP = "2001:0DB8:0:0:0:0:0:9", "fd42:10::20"
	results, err := e.ApplyBatch([]Admission{{Event: event, Channel: testChannel}}, testNow, fingerprint, contextIPs)
	if err != nil || len(results) != 1 || results[0].Status != "would_block" {
		t.Fatalf("canonical coverage: %+v %v", results, err)
	}
}

func TestSimulationConfigImmutableAndHardCapped(t *testing.T) {
	cfg := labConfig(t)
	e := engineFor(t, cfg)
	cfg.Collectors["suricata-lab"][0] = "untrusted"
	cfg.ProtectedIPs[0] = "203.0.113.9"
	cfg.TTLSeconds["suspected"] = 1
	cfg.LANCIDRs[0] = "0.0.0.0/0"
	if r := e.Ingest(testExternal(), testChannel, testNow, Options{}); r.Status != "would_block" || r.Actions[0].ExpiresAt != iso(testNow.Add(900*time.Second).UnixMilli()) {
		t.Fatal("caller mutated policy", r)
	}
	cfg = labConfig(t)
	cfg.Mode = "live"
	if _, err := New(cfg); err == nil || err.Error() != "simulation_only" {
		t.Fatal(err)
	}
	for _, change := range []func(*Config){func(c *Config) { c.MaxActiveBlocks = 65537 }, func(c *Config) { c.MaxAssetBindings = 2049 }, func(c *Config) { c.MaxRememberedEvents = 131073 }, func(c *Config) { c.MaxEpisodeSeconds = 604801 }} {
		cfg = labConfig(t)
		change(&cfg)
		if _, err := New(cfg); err == nil || !strings.HasPrefix(err.Error(), "invalid_config:") {
			t.Fatal(err)
		}
	}
}

func TestEvidenceWindowUsesImmutableConfiguredLimits(t *testing.T) {
	cfg := labConfig(t)
	cfg.MaxEventAgeSeconds, cfg.FutureSkewSeconds = 300, 25
	e := engineFor(t, cfg)
	before := e.state.clone()
	cfg.MaxEventAgeSeconds, cfg.FutureSkewSeconds = 1, 1
	maxAge, skew := e.EvidenceWindow()
	if maxAge != 300*time.Second || skew != 25*time.Second {
		t.Fatalf("window = %v/%v", maxAge, skew)
	}
	if !reflect.DeepEqual(before, e.state) {
		t.Fatal("reading evidence window changed policy state")
	}
}

func TestConcurrentAdmissionsHaveUniqueMonotonicRevisions(t *testing.T) {
	cfg := labConfig(t)
	cfg.MaxNewBlocksPerMinute = 4096
	e := engineFor(t, cfg)
	const count = 64
	results := make(chan Result, count)
	var wg sync.WaitGroup
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			event := fresh(testExternal(), fmt.Sprintf("event-%d", i), testNow)
			event.SubjectIP = fmt.Sprintf("203.0.113.%d", i+1)
			results <- e.Ingest(event, testChannel, testNow, Options{})
		}(i)
	}
	wg.Wait()
	close(results)
	revisions := make(map[uint64]bool)
	for r := range results {
		if r.Status != "would_block" || len(r.Actions) != 2 || r.Actions[0].Revision != r.Actions[1].Revision || revisions[r.Actions[0].Revision] {
			t.Fatal(r)
		}
		revisions[r.Actions[0].Revision] = true
	}
	if len(revisions) != count || e.state.lastRevision != count {
		t.Fatal("revision lost under concurrency")
	}
	if s := mustSnapshot(t, e, testNow); len(s.ActiveBlocks) != 2*count || s.RememberedKeys != 2*count {
		t.Fatal(s)
	}
}
