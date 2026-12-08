// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/eve"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/ledger"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
)

const validProof = `{"type":"summary","applicationStatus":"simulation_only","effectiveUid":65534,"collectorAuthenticationImplemented":false,"localSource":true,"labEnvelopeIdentity":false,"syntheticRetiming":false,"records":1,"rejected":0,"activeBlocks":2,"analysisBackend":"none","analysisStatus":"disabled","provenance":{"kind":"local_unix_mode_snapshot","verified":true,"purpose":"synthetic_lab","sensorBootAuthenticated":false}}`

func TestSummaryRequiresUnprivilegedSyntheticLocalProof(t *testing.T) {
	if err := validateSummary([]byte(validProof)); err != nil {
		t.Fatal(err)
	}
	for name, changed := range map[string]string{
		"root":                    strings.Replace(validProof, `"effectiveUid":65534`, `"effectiveUid":0`, 1),
		"one_direction_only":      strings.Replace(validProof, `"activeBlocks":2`, `"activeBlocks":1`, 1),
		"unauthenticated":         strings.Replace(validProof, `"verified":true`, `"verified":false`, 1),
		"sensor_claim":            strings.Replace(validProof, `"sensorBootAuthenticated":false`, `"sensorBootAuthenticated":true`, 1),
		"missing_sensor_proof":    strings.Replace(validProof, `,"sensorBootAuthenticated":false`, ``, 1),
		"missing_rejection_count": strings.Replace(validProof, `"rejected":0,`, ``, 1),
		"real_source":             strings.Replace(validProof, `"synthetic_lab"`, `"sensor"`, 1),
		"analysis_enabled":        strings.Replace(validProof, `"analysisBackend":"none"`, `"analysisBackend":"openai"`, 1),
		"extra_output":            validProof + "\n{}",
	} {
		t.Run(name, func(t *testing.T) {
			if validateSummary([]byte(changed)) == nil {
				t.Fatal("accepted incomplete or unsafe proof")
			}
		})
	}
}

func TestInstalledFixtureRecordProducesBothPreventiveDirections(t *testing.T) {
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.FromSlash("../../../" + path))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	first, _, _ := bytes.Cut(read("fixtures/eve.synthetic.jsonl"), []byte("\n"))
	now := time.Now().UTC()
	record, err := freshRecord(first, now)
	if err != nil {
		t.Fatal(err)
	}
	sourceConfig, err := eve.ParseConfig(read("config/suricata-lab.json"))
	if err != nil {
		t.Fatal(err)
	}
	normalizer, err := eve.New(sourceConfig)
	if err != nil {
		t.Fatal(err)
	}
	channel := eve.Channel{CollectorID: "suricata-lab", SensorBootID: "session-lab-test", InterfaceID: "wan"}
	normalized := normalizer.Normalize(bytes.TrimSpace(record), channel)
	if normalized.Status != "eligible" || normalized.PolicyEvent == nil {
		t.Fatalf("fresh fixture was not eligible: %s / %s", normalized.Status, normalized.Reason)
	}
	policyConfig, err := policy.ParseConfig(read("config/lab.json"))
	if err != nil {
		t.Fatal(err)
	}
	engine, err := policy.New(policyConfig)
	if err != nil {
		t.Fatal(err)
	}
	book, err := ledger.New(engine, "lab-fixture-integration")
	if err != nil {
		t.Fatal(err)
	}
	stored, err := book.Record(normalized, channel, now)
	if err != nil || stored.Status != "recorded" || stored.Prevention == nil {
		t.Fatalf("fresh fixture prevention failed: %s / %v", stored.Status, err)
	}
	snapshot, err := engine.Snapshot(now)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"block_source": true, "block_destination": true}
	if len(snapshot.ActiveBlocks) != len(want) {
		t.Fatalf("one WAN event produced %d blocks, want both directions", len(snapshot.ActiveBlocks))
	}
	for _, block := range snapshot.ActiveBlocks {
		if !want[block.Action] || block.IP != normalized.PolicyEvent.SubjectIP {
			t.Fatal("preventive direction or subject changed")
		}
		delete(want, block.Action)
	}
	if len(want) != 0 {
		t.Fatal("missing preventive direction")
	}
}

func TestFreshRecordPreservesLargeIdentifiersAndUsesGuestUTC(t *testing.T) {
	fixture := []byte(`{"channel":{"collectorId":"suricata-lab","interfaceId":"wan"},"record":{"event_type":"alert","timestamp":"old","flow_id":18446744073709551000,"alert":{"signature_id":9000001}}}`)
	now := time.Date(2026, 12, 7, 21, 0, 0, 123456789, time.FixedZone("guest", -10800))
	got, err := freshRecord(fixture, now)
	if err != nil {
		t.Fatal(err)
	}
	var record map[string]json.RawMessage
	if json.Unmarshal(got, &record) != nil || string(record["flow_id"]) != "18446744073709551000" || string(record["timestamp"]) != `"2026-12-08T00:00:00.123456789Z"` || bytes.Contains(got, []byte("channel")) {
		t.Fatal("record changed identity, retained envelope, or used wrong clock")
	}
	if _, err := freshRecord(bytes.Replace(fixture, []byte(`"wan"`), []byte(`"lan"`), 1), now); err == nil {
		t.Fatal("accepted a non-WAN fixture")
	}
}

func TestAgentOutputBound(t *testing.T) {
	var buf boundedBuffer
	if _, err := buf.Write(make([]byte, outputLimit)); err != nil {
		t.Fatal(err)
	}
	if _, err := buf.Write([]byte("x")); err == nil || !buf.overflow || buf.Len() != outputLimit {
		t.Fatal("agent output exceeded its bound")
	}
	// os/exec copies pipes with io.Copy. A promoted bytes.Buffer.ReadFrom would
	// bypass Write's limit, so also exercise the reader-only copy path.
	var copied boundedBuffer
	reader := struct{ io.Reader }{strings.NewReader(strings.Repeat("x", outputLimit+1))}
	if _, err := io.Copy(&copied, reader); err == nil || !copied.overflow || copied.Len() > outputLimit {
		t.Fatal("pipe copying bypassed the output bound")
	}
}
