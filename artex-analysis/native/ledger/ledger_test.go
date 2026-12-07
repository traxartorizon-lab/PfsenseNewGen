// SPDX-License-Identifier: AGPL-3.0-only
package ledger

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	analysis "github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/eve"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
)

var testNow = time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
var testChannel = eve.Channel{CollectorID: "suricata-lab", SensorBootID: "boot-v1", InterfaceID: "wan"}

func setup(t *testing.T, mutate func(*policy.Config)) (*policy.Engine, *Ledger, policy.Config) {
	t.Helper()
	data, err := os.ReadFile("../../../config/lab.json")
	if err != nil {
		t.Fatal(err)
	}
	config, err := policy.ParseConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(&config)
	}
	engine, err := policy.New(config)
	if err != nil {
		t.Fatal(err)
	}
	l, err := New(engine, "normalizer-v1")
	if err != nil {
		t.Fatal(err)
	}
	return engine, l, config
}

func observation(id string, prevent bool) eve.Result {
	event := policy.Event{ID: "prevent-" + id, EvidenceID: id, ObservedAt: testNow.Format(time.RFC3339Nano), Detector: "external_attack", Risk: "suspected", SubjectIP: "203.0.113.9", PeerIP: "192.168.10.20", Interface: "wan", Attribution: "bidirectional_session"}
	sourcePort, destPort := uint16(45000), uint16(443)
	result := eve.Result{Status: "evidence_only", Evidence: &eve.Evidence{ID: id, EvidenceID: id, ObservedAt: event.ObservedAt, Kind: "network.alert", SourceIP: event.SubjectIP, DestinationIP: event.PeerIP, FlowID: "42", SignatureID: "9000001", Severity: 2, Protocol: "TCP", SourcePort: &sourcePort, DestinationPort: &destPort, Note: "Normalized alert metadata"}, AnalysisCandidates: []eve.Candidate{}}
	for _, action := range []string{"block_source", "block_destination"} {
		candidate := event
		candidate.ID = "candidate-" + id + "-" + action
		result.AnalysisCandidates = append(result.AnalysisCandidates, eve.Candidate{Action: action, AllowedRisks: []string{"suspected", "high"}, PolicyEvent: candidate})
	}
	if prevent {
		result.Status = "eligible"
		result.PolicyEvent = &event
	}
	return result
}

func record(t *testing.T, ledger *Ledger, value eve.Result, channel eve.Channel, now time.Time) RecordResult {
	t.Helper()
	result, err := ledger.Record(value, channel, now)
	if err != nil {
		t.Fatal(err)
	}
	return result
}
func packet(t *testing.T, ledger *Ledger, now time.Time) analysis.Packet {
	t.Helper()
	result, err := ledger.CreatePacket(now)
	if err != nil {
		t.Fatal(err)
	}
	return result
}
func encoded(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
func decision(packet analysis.Packet, candidates ...analysis.Candidate) analysis.Decision {
	result := analysis.Decision{SchemaVersion: 1, PacketID: packet.PacketID, PacketDigest: packet.Digest, Classification: "suspicious", Findings: []analysis.Finding{}, Summary: "Bounded synthetic analysis; no provider call"}
	for _, c := range candidates {
		result.Findings = append(result.Findings, analysis.Finding{EvidenceIDs: append([]string{}, c.EvidenceIDs...), CandidateID: c.ID, Action: c.Action, Risk: "suspected", Reason: "Synthetic categorical finding"})
	}
	return result
}
func snapshot(t *testing.T, engine *policy.Engine, now time.Time) policy.Snapshot {
	t.Helper()
	result, err := engine.Snapshot(now)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestPreventionRunsBeforeAnalysisAndBenignCannotRelease(t *testing.T) {
	engine, ledger, _ := setup(t, nil)
	result := record(t, ledger, observation("ev-1", true), testChannel, testNow)
	if result.Prevention == nil || result.Prevention.Status != "would_block" {
		t.Fatalf("missing prevention: %+v", result)
	}
	before := snapshot(t, engine, testNow)
	if len(before.ActiveBlocks) != 2 {
		t.Fatal("known approved event did not prevent both directions")
	}
	p := packet(t, ledger, testNow)
	for _, classification := range []string{"benign", "insufficient_evidence"} {
		d := decision(p, p.Candidates[0])
		d.Classification = classification
		if ledger.ApplyDecision(encoded(t, d), testNow.Add(time.Second)).Status != "rejected" {
			t.Fatal("contradictory containment accepted")
		}
	}
	d := decision(p)
	d.Classification = "benign"
	if result := ledger.ApplyDecision(encoded(t, d), testNow.Add(time.Second)); result.Status != "accepted" || result.ApplicationStatus != "simulation_only" {
		t.Fatalf("benign observation failed: %+v", result)
	}
	if after := snapshot(t, engine, testNow.Add(time.Second)); !reflect.DeepEqual(before.ActiveBlocks, after.ActiveBlocks) {
		t.Fatal("benign verdict changed active blocks")
	}
}

func TestActionScopeReplayAndOtherCandidateDoNotRenewTTL(t *testing.T) {
	engine, ledger, _ := setup(t, nil)
	if record(t, ledger, observation("ev-1", false), testChannel, testNow).Prevention != nil {
		t.Fatal("unknown signature was prevented")
	}
	p := packet(t, ledger, testNow)
	response := encoded(t, decision(p, p.Candidates[1]))
	if result := ledger.ApplyDecision(response, testNow.Add(time.Second)); result.Status != "accepted" {
		t.Fatalf("analysis rejected: %+v", result)
	}
	before := snapshot(t, engine, testNow.Add(time.Second)).ActiveBlocks
	if len(before) != 1 || before[0].Action != "block_destination" {
		t.Fatal("unselected action was admitted")
	}
	if result := ledger.ApplyDecision(response, testNow.Add(2*time.Second)); result.Reason != "analysis_replay" {
		t.Fatalf("replay accepted: %+v", result)
	}
	if result := record(t, ledger, observation("ev-1", false), testChannel, testNow.Add(2*time.Second)); result.Status != "duplicate" {
		t.Fatal("duplicate observation accepted as new")
	}
	next := packet(t, ledger, testNow.Add(2*time.Second))
	if result := ledger.ApplyDecision(encoded(t, decision(next, next.Candidates[1])), testNow.Add(3*time.Second)); result.Status != "accepted" {
		t.Fatalf("bounded repeat failed: %+v", result)
	}
	if after := snapshot(t, engine, testNow.Add(3*time.Second)).ActiveBlocks; !reflect.DeepEqual(before, after) {
		t.Fatal("repeat renewed a TTL or revision")
	}
	other := packet(t, ledger, testNow.Add(3*time.Second))
	if result := ledger.ApplyDecision(encoded(t, decision(other, other.Candidates[0])), testNow.Add(4*time.Second)); result.Status != "accepted" {
		t.Fatalf("other scoped action failed: %+v", result)
	}
	after := snapshot(t, engine, testNow.Add(4*time.Second)).ActiveBlocks
	if len(after) != 2 || !reflect.DeepEqual(before[0], after[0]) {
		t.Fatal("second action changed original containment")
	}
}

func TestAtomicBatchRejectsCapacityFailureWithoutReplayOrRuleMutation(t *testing.T) {
	engine, ledger, _ := setup(t, func(c *policy.Config) { c.MaxActiveBlocks = 1 })
	record(t, ledger, observation("ev-1", false), testChannel, testNow)
	p := packet(t, ledger, testNow)
	before := snapshot(t, engine, testNow)
	result := ledger.ApplyDecision(encoded(t, decision(p, p.Candidates...)), testNow.Add(time.Second))
	if result.Status != "rejected" || !strings.HasPrefix(result.Reason, "policy_rejected:") {
		t.Fatalf("expected transaction rejection: %+v", result)
	}
	after := snapshot(t, engine, testNow.Add(time.Second))
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("partial policy state committed: %+v", after)
	}
	if ledger.ApplyDecision(encoded(t, decision(p, p.Candidates[0])), testNow.Add(time.Second)).Reason != "analysis_replay" {
		t.Fatal("failed admission packet was reusable")
	}
}

func TestInputsAndReturnedPacketsCannotWidenPrivateAuthorization(t *testing.T) {
	engine, ledger, _ := setup(t, nil)
	value := observation("ev-1", false)
	value.Evidence.Note = "private payload 203.0.113.9 token=secret"
	record(t, ledger, value, testChannel, testNow)
	p := packet(t, ledger, testNow)
	original := clonePacket(p)
	text := string(encoded(t, p))
	for _, secret := range []string{"203.0.113.9", "192.168.10.20", "token=secret", "private payload"} {
		if strings.Contains(text, secret) {
			t.Fatalf("packet leaked %q", secret)
		}
	}
	value.AnalysisCandidates[0].AllowedRisks[0] = "critical"
	value.AnalysisCandidates[0].PolicyEvent.SubjectIP = "203.0.113.99"
	*value.Evidence.SourcePort = 99
	p.Candidates[0].AllowedRisks[0] = "critical"
	p.Candidates[0].EvidenceIDs[0] = "forged-evidence"
	p.Events[0].CandidateIDs[0] = "forged-candidate"
	*p.Events[0].Signal.Severity = 255
	*p.Events[0].Signal.SourcePort = 99
	d := decision(original, original.Candidates[0])
	d.Findings[0].Risk = "critical"
	if ledger.ApplyDecision(encoded(t, d), testNow.Add(time.Second)).Status != "rejected" {
		t.Fatal("mutated public risks authorized containment")
	}
	if result := ledger.ApplyDecision(encoded(t, decision(original, original.Candidates[0])), testNow.Add(time.Second)); result.Status != "accepted" {
		t.Fatalf("private authorization was mutated: %+v", result)
	}
	blocks := snapshot(t, engine, testNow.Add(time.Second)).ActiveBlocks
	if len(blocks) != 1 || blocks[0].IP != "203.0.113.9" {
		t.Fatal("input mutation changed target")
	}
	if retained := ledger.packets[original.PacketID].packet; *retained.Events[0].Signal.SourcePort != 45000 || *retained.Events[0].Signal.Severity != 2 {
		t.Fatal("returned pointer changed retained signal")
	}
}

func TestStableEvidenceIDsRejectAlteredFacts(t *testing.T) {
	_, ledger, _ := setup(t, nil)
	record(t, ledger, observation("ev-1", false), testChannel, testNow)
	for _, mutate := range []func(*eve.Result){
		func(v *eve.Result) { v.Evidence.Severity = 1 },
		func(v *eve.Result) { *v.Evidence.SourcePort = 1234 },
		func(v *eve.Result) { v.Evidence.Note = "changed facts" },
		func(v *eve.Result) { v.AnalysisCandidates[0].AllowedRisks = []string{"suspected", "critical"} },
	} {
		v := observation("ev-1", false)
		mutate(&v)
		if _, err := ledger.Record(v, testChannel, testNow.Add(time.Second)); err == nil || err.Error() != "evidence_identity_conflict" {
			t.Fatalf("altered evidence identity accepted: %v", err)
		}
	}
}

func TestDecisionExtrasUnknownTargetsAndInvalidFinalFindingAreRejected(t *testing.T) {
	for _, mutate := range []func(analysis.Packet, map[string]any){
		func(_ analysis.Packet, d map[string]any) { d["targetIp"] = "192.168.10.1" },
		func(_ analysis.Packet, d map[string]any) { d["findings"].([]any)[0].(map[string]any)["ttl"] = 999999 },
		func(_ analysis.Packet, d map[string]any) {
			d["findings"].([]any)[0].(map[string]any)["candidateId"] = "unknown"
		},
		func(_ analysis.Packet, d map[string]any) {
			d["findings"].([]any)[0].(map[string]any)["evidenceIds"] = []string{"outside-packet"}
		},
		func(_ analysis.Packet, d map[string]any) {
			d["findings"].([]any)[0].(map[string]any)["action"] = "quarantine_host"
		},
		func(_ analysis.Packet, d map[string]any) {
			d["findings"].([]any)[0].(map[string]any)["risk"] = "critical"
		},
		func(_ analysis.Packet, d map[string]any) {
			d["findings"] = append(d["findings"].([]any), map[string]any{"candidateId": "forged", "evidenceIds": []string{"ev-1"}, "action": "block_source", "risk": "high", "reason": "last invalid finding"})
		},
	} {
		engine, ledger, _ := setup(t, nil)
		record(t, ledger, observation("ev-1", false), testChannel, testNow)
		p := packet(t, ledger, testNow)
		var d map[string]any
		if err := json.Unmarshal(encoded(t, decision(p, p.Candidates[0])), &d); err != nil {
			t.Fatal(err)
		}
		mutate(p, d)
		if result := ledger.ApplyDecision(encoded(t, d), testNow.Add(time.Second)); result.Status != "rejected" {
			t.Fatalf("widened decision accepted: %+v", result)
		}
		if state := snapshot(t, engine, testNow.Add(time.Second)); len(state.ActiveBlocks) != 0 || state.RememberedKeys != 0 {
			t.Fatal("invalid finding changed engine state")
		}
	}
}

func TestRelevantDHCPChangesAndBindingExpiryInvalidatePackets(t *testing.T) {
	for _, kind := range []string{"relevant", "unrelated", "expiry"} {
		t.Run(kind, func(t *testing.T) {
			engine, ledger, config := setup(t, func(c *policy.Config) {
				if kind == "expiry" {
					c.AssetBindings[0].ValidUntil = testNow.Add(500 * time.Millisecond).Format(time.RFC3339Nano)
				}
			})
			record(t, ledger, observation("ev-1", false), testChannel, testNow)
			p := packet(t, ledger, testNow)
			if kind != "expiry" {
				binding := config.AssetBindings[0]
				binding.Generation++
				binding.AssetID = "replacement-pc"
				binding.BindingID = "lease-v2"
				if kind == "unrelated" {
					binding.IP = "192.168.10.21"
					binding.Generation = 1
				}
				if err := engine.BindAsset(binding); err != nil {
					t.Fatal(err)
				}
			}
			result := ledger.ApplyDecision(encoded(t, decision(p, p.Candidates[0])), testNow.Add(time.Second))
			if kind == "unrelated" {
				if result.Status != "accepted" {
					t.Fatalf("unrelated lease invalidated packet: %+v", result)
				}
			} else {
				if result.Reason != "context_changed" || len(snapshot(t, engine, testNow.Add(time.Second)).ActiveBlocks) != 0 {
					t.Fatalf("changed binding allowed containment: %+v", result)
				}
			}
		})
	}
}

func TestDigestAndDeadlineRejectStaleContext(t *testing.T) {
	for _, kind := range []string{"digest", "deadline", "evidence-expiry"} {
		engine, ledger, _ := setup(t, nil)
		v := observation("ev-1", false)
		if kind == "evidence-expiry" {
			v.Evidence.ObservedAt = testNow.Add(-119 * time.Second).Format(time.RFC3339Nano)
			for i := range v.AnalysisCandidates {
				v.AnalysisCandidates[i].PolicyEvent.ObservedAt = v.Evidence.ObservedAt
			}
		}
		record(t, ledger, v, testChannel, testNow)
		p := packet(t, ledger, testNow)
		d := decision(p, p.Candidates[0])
		at := testNow.Add(time.Second)
		if kind == "digest" {
			d.PacketDigest = strings.Repeat("0", 64)
		}
		if kind == "deadline" {
			at = testNow.Add(packetTTL)
		}
		if result := ledger.ApplyDecision(encoded(t, d), at); result.Status != "rejected" {
			t.Fatalf("%s admitted: %+v", kind, result)
		}
		if len(snapshot(t, engine, at).ActiveBlocks) != 0 {
			t.Fatal("stale context changed blocks")
		}
	}
}

func TestPortsFollowSubjectPeerAndNetworkCannotQuarantine(t *testing.T) {
	_, ledger, _ := setup(t, nil)
	v := observation("ev-1", false)
	v.Evidence.SourceIP, v.Evidence.DestinationIP = v.Evidence.DestinationIP, v.Evidence.SourceIP
	v.AnalysisCandidates = v.AnalysisCandidates[1:]
	v.AnalysisCandidates[0].PolicyEvent.Detector = "suspicious_destination"
	v.AnalysisCandidates[0].PolicyEvent.Interface = "lan"
	channel := testChannel
	channel.InterfaceID = "lan"
	record(t, ledger, v, channel, testNow)
	p := packet(t, ledger, testNow)
	if *p.Events[0].Signal.SourcePort != 443 || *p.Events[0].Signal.DestinationPort != 45000 {
		t.Fatal("wire direction leaked into subject/peer ports")
	}
	forged := observation("ev-2", false)
	forged.AnalysisCandidates = []eve.Candidate{{Action: "quarantine_host", AllowedRisks: []string{"suspected"}, PolicyEvent: policy.Event{ID: "forged-endpoint", EvidenceID: "ev-2", ObservedAt: forged.Evidence.ObservedAt, Detector: "lan_compromise", Risk: "suspected", SubjectIP: "192.168.10.20", Interface: "lan", Attribution: "endpoint_binding", AssetID: "lab-pc-20", BindingID: "lease-v1"}}}
	if _, err := ledger.Record(forged, channel, testNow); err == nil || err.Error() != "invalid_candidate_binding" {
		t.Fatalf("network quarantine accepted: %v", err)
	}
}

func TestEndpointQuarantineRequiresCurrentBindingAndObservedAddress(t *testing.T) {
	engine, ledger, _ := setup(t, nil)
	event := policy.Event{ID: "endpoint-event", EvidenceID: "endpoint-1", ObservedAt: testNow.Format(time.RFC3339Nano), Detector: "lan_compromise", Risk: "suspected", SubjectIP: "192.168.10.20", Interface: "lan", Attribution: "endpoint_binding", AssetID: "lab-pc-20", BindingID: "lease-v1"}
	v := eve.Result{Status: "evidence_only", Evidence: &eve.Evidence{ID: event.EvidenceID, EvidenceID: event.EvidenceID, ObservedAt: event.ObservedAt, Kind: "endpoint.alert", SourceIP: event.SubjectIP, DestinationIP: "192.168.10.1"}, AnalysisCandidates: []eve.Candidate{{Action: "quarantine_host", AllowedRisks: []string{"suspected", "high"}, PolicyEvent: event}}}
	channel := eve.Channel{CollectorID: "endpoint-lab", SensorBootID: "endpoint-boot", InterfaceID: "lan"}
	forged := v
	forged.AnalysisCandidates = append([]eve.Candidate{}, v.AnalysisCandidates...)
	forged.AnalysisCandidates[0].PolicyEvent.BindingID = "wrong-lease"
	if _, err := ledger.Record(forged, channel, testNow); err == nil {
		t.Fatal("wrong endpoint lease accepted")
	}
	record(t, ledger, v, channel, testNow)
	p := packet(t, ledger, testNow)
	if result := ledger.ApplyDecision(encoded(t, decision(p, p.Candidates[0])), testNow.Add(time.Second)); result.Status != "accepted" {
		t.Fatalf("valid endpoint rejected: %+v", result)
	}
	blocks := snapshot(t, engine, testNow.Add(time.Second)).ActiveBlocks
	if len(blocks) != 1 || blocks[0].Action != "quarantine_host" || blocks[0].IP != event.SubjectIP {
		t.Fatal("endpoint action escaped its binding")
	}
}

func TestBoundedStorageAndPacketWindows(t *testing.T) {
	_, ledger, _ := setup(t, nil)
	for i := 0; i < maxEvidence; i++ {
		record(t, ledger, observation(fmt.Sprintf("ev-%d", i), false), testChannel, testNow)
	}
	if _, err := ledger.Record(observation("too-many", false), testChannel, testNow); err == nil || err.Error() != "evidence_capacity_reached" {
		t.Fatalf("evidence cap bypass: %v", err)
	}
	for i := 0; i < maxPackets; i++ {
		p := packet(t, ledger, testNow)
		if len(p.Events) != maxEvents || p.Events[0].EvidenceID != "ev-116" || len(encoded(t, p)) > maxContextBytes {
			t.Fatal("incorrect bounded evidence window")
		}
	}
	if _, err := ledger.CreatePacket(testNow); err == nil || err.Error() != "packet_capacity_reached" {
		t.Fatalf("packet cap bypass: %v", err)
	}
	if _, err := ledger.CreatePacket(testNow.Add(packetTTL)); err != nil {
		t.Fatalf("expired packet slots not reclaimed: %v", err)
	}
}

func TestFullAnalysisQueuePreservesKnownPreventionAndReplaySafety(t *testing.T) {
	engine, ledger, _ := setup(t, nil)
	for i := 0; i < maxEvidence; i++ {
		record(t, ledger, observation(fmt.Sprintf("ev-%d", i), false), testChannel, testNow)
	}
	// Changing an already remembered observation must not bypass its identity
	// guard by presenting a newly approved preventive event at capacity.
	if _, err := ledger.Record(observation("ev-0", true), testChannel, testNow); err == nil || err.Error() != "evidence_identity_conflict" {
		t.Fatalf("identity conflict at capacity: %v", err)
	}
	if len(snapshot(t, engine, testNow).ActiveBlocks) != 0 {
		t.Fatal("conflicting evidence triggered prevention")
	}
	known := observation("known-overflow", true)
	result := record(t, ledger, known, testChannel, testNow)
	if result.Status != "prevention_only" || result.Prevention == nil || result.Prevention.Status != "would_block" {
		t.Fatalf("full queue suppressed known prevention: %+v", result)
	}
	before := snapshot(t, engine, testNow).ActiveBlocks
	if len(before) != 2 || len(ledger.evidence) != maxEvidence {
		t.Fatal("overflow exceeded evidence cap or lost prevention")
	}
	result = record(t, ledger, known, testChannel, testNow.Add(time.Second))
	if result.Status != "prevention_only" || result.Prevention == nil || result.Prevention.Status != "duplicate" {
		t.Fatalf("overflow replay was new: %+v", result)
	}
	if after := snapshot(t, engine, testNow.Add(time.Second)).ActiveBlocks; !reflect.DeepEqual(before, after) {
		t.Fatal("overflow replay renewed containment")
	}
	p := packet(t, ledger, testNow.Add(time.Second))
	for _, event := range p.Events {
		if event.EvidenceID == "known-overflow" {
			t.Fatal("overflow evidence became analytical context")
		}
	}
}

func TestNoCandidatesCanOnlyObserveAndHostileJSONIsRejected(t *testing.T) {
	engine, ledger, _ := setup(t, nil)
	v := observation("ev-1", false)
	v.AnalysisCandidates = nil
	record(t, ledger, v, testChannel, testNow)
	p := packet(t, ledger, testNow)
	if len(p.Candidates) != 0 || len(p.Events[0].CandidateIDs) != 0 {
		t.Fatal("invented containment candidates")
	}
	d := decision(p)
	input := string(encoded(t, d))
	for _, data := range []string{input + " {}", strings.Replace(input, `"packetId":`, `"packetId":"forged","packetId":`, 1), strings.Replace(input, `"summary":`, `"Summary":`, 1), strings.Repeat("[", 20) + "0" + strings.Repeat("]", 20)} {
		if ledger.ApplyDecision([]byte(data), testNow.Add(time.Second)).Status != "rejected" {
			t.Fatal("ambiguous JSON accepted")
		}
	}
	if result := ledger.ApplyDecision(encoded(t, d), testNow.Add(time.Second)); result.Status != "accepted" {
		t.Fatalf("observation-only context failed: %+v", result)
	}
	if len(snapshot(t, engine, testNow.Add(time.Second)).ActiveBlocks) != 0 {
		t.Fatal("observation invented actions")
	}
}

func TestEVEFixturesPreservePreventionAndOfferOnlyScopedUnknownActions(t *testing.T) {
	engine, ledger, _ := setup(t, nil)
	data, err := os.ReadFile("../../../config/suricata-lab.json")
	if err != nil {
		t.Fatal(err)
	}
	config, err := eve.ParseConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	normalizer, err := eve.New(config)
	if err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile("../../../fixtures/eve.synthetic.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	now := testNow.Add(3 * time.Second)
	rows := bufio.NewScanner(bytes.NewReader(data))
	unknownID := ""
	index := 0
	for rows.Scan() {
		var row struct {
			Channel eve.Channel     `json:"channel"`
			Record  json.RawMessage `json:"record"`
		}
		if err := json.Unmarshal(rows.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		normalized := normalizer.Normalize(row.Record, row.Channel)
		result := record(t, ledger, normalized, row.Channel, now)
		if index < 2 && (result.Prevention == nil || result.Prevention.Status != "would_block") {
			t.Fatal("approved EVE prevention did not run")
		}
		if index >= 2 && result.Prevention != nil {
			t.Fatal("unapproved or unilateral EVE triggered prevention")
		}
		if index == 2 {
			unknownID = normalized.Evidence.EvidenceID
		}
		index++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if index != 4 || len(snapshot(t, engine, now).ActiveBlocks) != 3 {
		t.Fatal("fixture baseline changed")
	}
	p := packet(t, ledger, now)
	if len(p.Events) != 4 || len(p.Candidates) != 5 || len(p.Events[3].CandidateIDs) != 0 {
		t.Fatal("incorrect normalized authorization context")
	}
	var offered analysis.Candidate
	for _, c := range p.Candidates {
		if c.EvidenceIDs[0] == unknownID && c.Action == "block_destination" {
			offered = c
		}
	}
	if offered.ID == "" {
		t.Fatal("unknown destination action missing")
	}
	d := decision(p, offered)
	d.Findings[0].Risk = "high"
	if result := ledger.ApplyDecision(encoded(t, d), now.Add(time.Second)); result.Status != "accepted" {
		t.Fatalf("unknown action failed: %+v", result)
	}
	blocks := snapshot(t, engine, now.Add(time.Second)).ActiveBlocks
	if len(blocks) != 4 {
		t.Fatal("scoped action not admitted")
	}
	for _, block := range blocks {
		if block.IP == "192.168.10.20" || block.IP == "203.0.113.40" || (block.IP == "203.0.113.30" && block.Action != "block_destination") {
			t.Fatalf("action escaped offered candidate: %+v", block)
		}
	}
}

type boundedCompleter struct{ t *testing.T }

func (f boundedCompleter) Complete(_ context.Context, request analysis.CompletionRequest) (analysis.CompletionResponse, error) {
	f.t.Helper()
	if request.Tools == nil || len(request.Tools) != 0 || len(request.Messages) != 1 {
		f.t.Fatal("unexpected analyzer capabilities")
	}
	var p analysis.Packet
	if err := json.Unmarshal([]byte(request.Messages[0].Text()), &p); err != nil {
		f.t.Fatal(err)
	}
	d := decision(p, p.Candidates[1])
	return analysis.CompletionResponse{Message: analysis.UserText(string(encoded(f.t, d))), StopReason: "stop"}, nil
}

func TestPacketsIntegrateWithRestrictedAnalyzer(t *testing.T) {
	engine, ledger, _ := setup(t, nil)
	now := time.Now().UTC()
	v := observation("live-analyzer-contract", false)
	v.Evidence.ObservedAt = now.Format(time.RFC3339Nano)
	for i := range v.AnalysisCandidates {
		v.AnalysisCandidates[i].PolicyEvent.ObservedAt = v.Evidence.ObservedAt
	}
	record(t, ledger, v, testChannel, now)
	p := packet(t, ledger, now)
	provider := completerFunc(func(ctx context.Context, request analysis.CompletionRequest) (analysis.CompletionResponse, error) {
		response, err := (boundedCompleter{t}).Complete(ctx, request)
		response.Message.Role = "assistant"
		return response, err
	})
	d, err := analysis.NewAnalyzer(provider).Analyze(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	if result := ledger.ApplyDecision(encoded(t, d), now); result.Status != "accepted" {
		t.Fatalf("analyzer decision was not bound to ledger: %+v", result)
	}
	if blocks := snapshot(t, engine, now).ActiveBlocks; len(blocks) != 1 || blocks[0].Action != "block_destination" {
		t.Fatal("analyzer contract widened action scope")
	}
}

func TestConcurrentDecisionReplayHasOnlyOneAdmission(t *testing.T) {
	engine, ledger, _ := setup(t, nil)
	record(t, ledger, observation("ev-1", false), testChannel, testNow)
	p := packet(t, ledger, testNow)
	data := encoded(t, decision(p, p.Candidates[0]))
	var workers sync.WaitGroup
	results := make(chan ApplyResult, 8)
	for i := 0; i < 8; i++ {
		workers.Add(1)
		go func() { defer workers.Done(); results <- ledger.ApplyDecision(data, testNow.Add(time.Second)) }()
	}
	workers.Wait()
	close(results)
	accepted := 0
	for result := range results {
		if result.Status == "accepted" {
			accepted++
		} else if result.Reason != "analysis_replay" {
			t.Fatalf("unexpected concurrent rejection: %+v", result)
		}
	}
	if accepted != 1 || len(snapshot(t, engine, testNow.Add(time.Second)).ActiveBlocks) != 1 {
		t.Fatal("concurrent replay admitted more than once")
	}
}

func TestEvidenceAgeAndSkewFollowImmutablePolicyWindow(t *testing.T) {
	t.Run("extended age keeps prevention and retained evidence", func(t *testing.T) {
		engine, ledger, _ := setup(t, func(c *policy.Config) { c.MaxEventAgeSeconds = 300 })
		v := observation("old-known", true)
		v.Evidence.ObservedAt = testNow.Add(-121 * time.Second).Format(time.RFC3339Nano)
		v.PolicyEvent.ObservedAt = v.Evidence.ObservedAt
		for i := range v.AnalysisCandidates {
			v.AnalysisCandidates[i].PolicyEvent.ObservedAt = v.Evidence.ObservedAt
		}
		result := record(t, ledger, v, testChannel, testNow)
		if result.Prevention == nil || result.Prevention.Status != "would_block" || len(snapshot(t, engine, testNow).ActiveBlocks) != 2 {
			t.Fatal("policy-fresh known alert lost prevention")
		}
		p := packet(t, ledger, testNow)
		if p.ExpiresAt != testNow.Add(packetTTL).Format(time.RFC3339Nano) {
			t.Fatal("extended evidence age shortened packet TTL")
		}
		if packet(t, ledger, testNow.Add(31*time.Second)).Events[0].EvidenceID != "old-known" {
			t.Fatal("tick pruned evidence using a fixed age")
		}
	})
	t.Run("short age bounds deadline and rejects stale events", func(t *testing.T) {
		_, ledger, _ := setup(t, func(c *policy.Config) { c.MaxEventAgeSeconds = 5 })
		record(t, ledger, observation("short-window", false), testChannel, testNow)
		p := packet(t, ledger, testNow.Add(4*time.Second))
		if p.ExpiresAt != testNow.Add(5*time.Second).Format(time.RFC3339Nano) {
			t.Fatal("packet outlives configured evidence age")
		}
		if ledger.ApplyDecision(encoded(t, decision(p, p.Candidates[0])), testNow.Add(5*time.Second)).Status != "rejected" {
			t.Fatal("configured evidence deadline was ignored")
		}
		if _, err := ledger.Record(observation("stale-short", true), testChannel, testNow.Add(6*time.Second)); err == nil || err.Error() != "stale_evidence" {
			t.Fatalf("short policy freshness was ignored: %v", err)
		}
		if _, err := ledger.CreatePacket(testNow.Add(6 * time.Second)); err == nil || err.Error() != "invalid_packet_evidence" {
			t.Fatalf("tick retained evidence past policy window: %v", err)
		}
	})
	for _, test := range []struct {
		name                       string
		skewSeconds, futureSeconds int
		accept                     bool
	}{
		{"extended future skew", 30, 20, true}, {"short future skew", 2, 3, false}, {"future skew boundary", 2, 2, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, ledger, _ := setup(t, func(c *policy.Config) { c.FutureSkewSeconds = test.skewSeconds })
			v := observation("future-event", true)
			v.Evidence.ObservedAt = testNow.Add(time.Duration(test.futureSeconds) * time.Second).Format(time.RFC3339Nano)
			v.PolicyEvent.ObservedAt = v.Evidence.ObservedAt
			for i := range v.AnalysisCandidates {
				v.AnalysisCandidates[i].PolicyEvent.ObservedAt = v.Evidence.ObservedAt
			}
			result, err := ledger.Record(v, testChannel, testNow)
			if test.accept {
				if err != nil || result.Prevention == nil || result.Prevention.Status != "would_block" {
					t.Fatalf("policy-fresh future alert rejected: %+v %v", result, err)
				}
			} else if err == nil || err.Error() != "stale_evidence" {
				t.Fatalf("configured future skew ignored: %v", err)
			}
		})
	}
}

type completerFunc func(context.Context, analysis.CompletionRequest) (analysis.CompletionResponse, error)

func (f completerFunc) Complete(ctx context.Context, request analysis.CompletionRequest) (analysis.CompletionResponse, error) {
	return f(ctx, request)
}
