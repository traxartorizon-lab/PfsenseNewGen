// SPDX-License-Identifier: AGPL-3.0-only
package sensor

import (
	"encoding/json"
	"fmt"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/eve"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
	"os"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
var testChannel = eve.Channel{CollectorID: CollectorID, SensorBootID: "real-process-fixture-only", InterfaceID: "lan"}

func fixture(t *testing.T, capacity int) (*Processor, *policy.Engine) {
	t.Helper()
	raw, e := os.ReadFile("../../../config/lab.json")
	if e != nil {
		t.Fatal(e)
	}
	cfg, e := policy.ParseConfig(raw)
	if e != nil {
		t.Fatal(e)
	}
	cfg.AssetBindings = nil
	cfg.MaxAssetBindings = capacity
	engine, e := policy.New(PolicyConfig(cfg))
	if e != nil {
		t.Fatal(e)
	}
	rules := []eve.Rule{}
	for _, sid := range []int{9000010, 9000011} {
		rules = append(rules, eve.Rule{SignatureID: json.RawMessage(fmt.Sprint(sid)), GID: json.RawMessage("1"), Rev: json.RawMessage("1"), Direction: "to_server", Actor: "flow_client", Detector: "lan_network_suspicion", Risk: "high", Protocol: "TCP"})
	}
	rules = append(rules, eve.Rule{SignatureID: json.RawMessage("9000002"), GID: json.RawMessage("1"), Rev: json.RawMessage("1"), Direction: "to_server", Actor: "flow_server", Detector: "suspicious_destination", Risk: "high", Protocol: "TCP"})
	p, e := New(engine, eve.Config{LANCIDRs: cfg.LANCIDRs, WANInterfaces: cfg.WANInterfaces, InternalInterfaces: cfg.InternalInterfaces, Collectors: map[string]eve.Collector{CollectorID: {Interfaces: []string{"lan", "wan"}}}, Rules: rules}, "memory-fixtures-not-defense", 0)
	if e != nil {
		t.Fatal(e)
	}
	return p, engine
}
func lease(ip, id string, from time.Time) policy.Binding {
	return policy.Binding{IP: ip, AssetID: "asset-" + id, BindingID: "lease-" + id, ValidFrom: from.Format(time.RFC3339Nano), ValidUntil: testNow.Add(time.Hour).Format(time.RFC3339Nano)}
}
func wire(kind string, id int, sid int, src, dst string, at time.Time) []byte {
	r := map[string]any{"timestamp": at.Format(time.RFC3339Nano), "event_type": kind, "flow_id": fmt.Sprint(id), "src_ip": src, "dest_ip": dst, "src_port": 44000, "dest_port": 443, "proto": "TCP", "direction": "to_server", "payload": "must-never-retain", "flow": map[string]any{"bytes_toserver": 10000, "bytes_toclient": 100, "pkts_toserver": 3, "pkts_toclient": 2}}
	if kind == "alert" {
		r["alert"] = map[string]any{"signature_id": sid, "gid": 1, "rev": 1, "severity": 2, "signature": "must-never-retain"}
	}
	b, _ := json.Marshal(r)
	return b
}
func feed(t *testing.T, p *Processor, id, sid int, at time.Time) ([]Effect, error) {
	t.Helper()
	_, e := p.Feed(wire("flow", id, 0, "192.168.10.20", "203.0.113.40", at), testChannel, testNow)
	if e != nil {
		return nil, e
	}
	return p.Feed(wire("alert", id, sid, "192.168.10.20", "203.0.113.40", at), testChannel, testNow)
}
func TestDestinationAndCorrelatedLANAdmission(t *testing.T) {
	p, _ := fixture(t, 4)
	if _, e := p.UpdateBindings([]policy.Binding{lease("192.168.10.20", "A", testNow.Add(-time.Minute))}, testNow); e != nil {
		t.Fatal(e)
	}
	effects, e := feed(t, p, 1, 9000002, testNow)
	if e != nil || len(effects) != 1 || effects[0].Block.Action != "block_destination" || effects[0].Block.IP != "203.0.113.40" {
		t.Fatalf("destination: %+v %v", effects, e)
	}
	effects, e = feed(t, p, 2, 9000010, testNow)
	if e != nil || len(effects) != 0 {
		t.Fatal("single alert isolated LAN", e)
	}
	effects, e = feed(t, p, 3, 9000011, testNow)
	if e != nil || len(effects) != 1 || effects[0].Block.Action != "quarantine_host" || effects[0].Binding == nil || effects[0].Binding.AssetID != "asset-A" {
		t.Fatalf("correlated network suspicion: %+v %v", effects, e)
	}
	effects, e = feed(t, p, 3, 9000011, testNow)
	if e != nil || len(effects) != 0 {
		t.Fatal("replay reblocked", e)
	}
}
func TestOldHostEvidenceCannotQuarantineNewLease(t *testing.T) {
	p, _ := fixture(t, 4)
	_, e := p.UpdateBindings([]policy.Binding{lease("192.168.10.20", "B", testNow.Add(-time.Second))}, testNow)
	if e != nil {
		t.Fatal(e)
	}
	for i, sid := range []int{9000010, 9000011} {
		out, e := feed(t, p, i+1, sid, testNow.Add(-2*time.Second))
		if e != nil || len(out) > 0 {
			t.Fatalf("old A evidence attributed to B: %v %v", out, e)
		}
	}
}
func TestDHCPChurnDoesNotPinExpiredAddressHistory(t *testing.T) {
	p, engine := fixture(t, 1)
	for i := 0; i < 20; i++ {
		_, e := p.UpdateBindings([]policy.Binding{lease(fmt.Sprintf("192.168.10.%d", 20+i), fmt.Sprint(i), testNow.Add(-time.Minute))}, testNow)
		if e != nil {
			t.Fatal(i, e)
		}
	}
	stale := lease("192.168.10.20", "0", testNow.Add(-time.Minute))
	stale.Generation = 1
	if engine.BindAsset(stale) == nil {
		t.Fatal("replayed removed binding accepted")
	}
}
func TestUnchangedLeaseRefreshAndSurvivingLowerGeneration(t *testing.T) {
	p, _ := fixture(t, 2)
	a := lease("192.168.10.20", "A", testNow.Add(-time.Minute))
	b := lease("192.168.10.21", "B", testNow.Add(-time.Minute))
	for _, snapshot := range [][]policy.Binding{{a, b}, {a}, {a}, {a}} {
		if _, e := p.UpdateBindings(snapshot, testNow); e != nil {
			t.Fatal("stable current lease rejected", e)
		}
	}
}
func TestCapacityCheckedBeforeQuarantineMutation(t *testing.T) {
	p, engine := fixture(t, 4)
	_, _ = p.UpdateBindings([]policy.Binding{lease("192.168.10.20", "A", testNow.Add(-time.Minute))}, testNow)
	_, e := feed(t, p, 1, 9000010, testNow)
	if e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 126; i++ {
		p.observed[fmt.Sprintf("dummy-%d", i)] = observation{at: testNow}
	}
	_, e = feed(t, p, 2, 9000011, testNow)
	if e == nil {
		t.Fatal("expected observation capacity refusal")
	}
	s, _ := engine.Snapshot(testNow)
	for _, b := range s.ActiveBlocks {
		if b.Action == "quarantine_host" {
			t.Fatal("unreturned quarantine committed")
		}
	}
}
func TestRejectedPendingRecordPreservesOtherFlowAndStripsRawText(t *testing.T) {
	p, _ := fixture(t, 4)
	_, _ = p.Feed(wire("alert", 1, 9000010, "2001:db8::1", "2001:db8::2", testNow), testChannel, testNow)
	_, _ = p.Feed(wire("alert", 2, 9000010, "192.168.10.20", "203.0.113.40", testNow), testChannel, testNow)
	if strings.Contains(string(p.pending[1].raw), "must-never-retain") {
		t.Fatal("retained raw payload/signature")
	}
	_, e := p.Feed(wire("flow", 1, 0, "2001:db8::1", "2001:db8::2", testNow), testChannel, testNow)
	if e == nil || len(p.pending) != 1 || p.pending[0].id != "2" {
		t.Fatal("unrelated pending alert lost", e, len(p.pending))
	}
}
func TestFlowAloneAndUnknownSignatureCannotIsolate(t *testing.T) {
	p, engine := fixture(t, 4)
	_, _ = p.UpdateBindings([]policy.Binding{lease("192.168.10.20", "A", testNow.Add(-time.Minute))}, testNow)
	for i := 1; i < 3; i++ {
		out, e := feed(t, p, i, 9900000+i, testNow)
		if e != nil || len(out) > 0 {
			t.Fatal(out, e)
		}
	}
	s, _ := engine.Snapshot(testNow)
	if len(s.ActiveBlocks) > 0 {
		t.Fatal("volume/unknown signatures produced containment")
	}
}
func TestISCControlsIgnoreQuotedStateAndHonorLaterNestedFreeLease(t *testing.T) {
	active := `lease 192.168.10.20 { starts 6 2026/12/19 11:00:00; ends 6 2026/12/19 13:00:00; hardware ethernet 00:11:22:33:44:55; binding state active; }`
	free := `lease 192.168.10.20 { starts 6 2026/12/19 11:00:00; ends 6 2026/12/19 13:00:00; hardware ethernet 00:11:22:33:44:55; binding state free; client-hostname "binding state active;"; on expiry { set x = "quoted }"; } }`
	for _, raw := range []string{free, active + "\n" + free} {
		rows, e := ParseLeases("isc", []byte(raw), testNow)
		if e != nil || len(rows) != 0 {
			t.Fatal(rows, e)
		}
	}
	rows, e := ParseLeases("isc", []byte(active), testNow)
	if e != nil || len(rows) != 1 || rows[0].ValidFrom == "" {
		t.Fatal(rows, e)
	}
}
func TestActivationDefaultOffAndAffectedVersionRefused(t *testing.T) {
	if _, e := ParseSettings([]byte(`{"schemaVersion":1,"enabled":false}`), testNow); e != ErrDisabled {
		t.Fatal(e)
	}
	if safeVersion("8.0.7") || safeVersion("8.0.7_99") || safeVersion("9.0.0") || !safeVersion("8.0.8") {
		t.Fatal("version boundary")
	}
}
