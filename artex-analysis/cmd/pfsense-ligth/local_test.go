// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/eve"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/localinput"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
)

func localSnapshot(t *testing.T, observed time.Time) localinput.Snapshot {
	t.Helper()
	read := func(name string) []byte {
		data, err := os.ReadFile(filepath.FromSlash("../../../" + name))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	var wrapped envelope
	if err := json.Unmarshal(bytes.SplitN(read("fixtures/eve.synthetic.jsonl"), []byte("\n"), 2)[0], &wrapped); err != nil {
		t.Fatal(err)
	}
	var record map[string]json.RawMessage
	if err := json.Unmarshal(wrapped.Record, &record); err != nil {
		t.Fatal(err)
	}
	record["timestamp"], _ = json.Marshal(observed.UTC().Format(time.RFC3339Nano))
	// These untrusted EVE fields must never override the configured channel.
	record["collectorId"] = json.RawMessage(`"spoofed-collector"`)
	record["sensorBootId"] = json.RawMessage(`"spoofed-boot"`)
	record["interfaceId"] = json.RawMessage(`"lan"`)
	record["channel"] = json.RawMessage(`{"collectorId":"spoofed-collector","sensorBootId":"spoofed-boot","interfaceId":"lan"}`)
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	return localinput.Snapshot{
		Config:     localinput.Config{SchemaVersion: 1, Purpose: "synthetic_lab", CollectorID: "suricata-lab", InterfaceID: "wan"},
		PolicyJSON: read("config/lab.json"), RulesJSON: read("config/suricata-lab.json"),
		EVEJSONL:   data,
		Channel:    eve.Channel{CollectorID: "suricata-lab", SensorBootID: "session-0123456789abcdef0123456789abcdef", InterfaceID: "wan"},
		Provenance: localinput.Provenance{Kind: "local_unix_mode_snapshot", Verified: true, SessionID: "session-0123456789abcdef0123456789abcdef", Purpose: "synthetic_lab"},
	}
}

func TestLocalConflictsFailBeforeLoading(t *testing.T) {
	for _, conflict := range [][]string{
		{"-config=config/lab.json"}, {"-source-config=config/suricata-lab.json"}, {"-input=-"},
		{"-collector="}, {"-sensor-boot="}, {"-interface="},
		{"-lab-envelopes=false"}, {"-lab-envelopes=true"},
		{"-lab-retime=false"}, {"-lab-envelopes=true", "-lab-retime=true"},
		{"-analysis=fixture"}, {"-analysis=NONE"}, {"-analysis="}, {"/caller/path.json"},
		{"-local-source=/caller/path.json"},
	} {
		t.Run(strings.Join(conflict, " "), func(t *testing.T) {
			calls := 0
			loader := func() (localinput.Snapshot, error) {
				calls++
				return localinput.Snapshot{}, errors.New("loader_must_not_run")
			}
			var out bytes.Buffer
			err := runWithLoader(append([]string{"-local-source"}, conflict...), strings.NewReader(""), &out, loader)
			if err == nil || err.Error() != "invalid_arguments" || calls != 0 || out.Len() != 0 {
				t.Fatalf("conflict reached local source: err=%v calls=%d output=%s", err, calls, out.String())
			}
		})
	}
}

func TestLocalLoadFailureHasNoOutput(t *testing.T) {
	wanted := errors.New("local_source_unavailable")
	calls := 0
	var out bytes.Buffer
	err := runWithLoader([]string{"-local-source"}, strings.NewReader("ignored"), &out, func() (localinput.Snapshot, error) {
		calls++
		return localinput.Snapshot{}, wanted
	})
	if !errors.Is(err, wanted) || calls != 1 || out.Len() != 0 {
		t.Fatalf("load failure: err=%v calls=%d output=%s", err, calls, out.String())
	}
}

func TestLocalRejectsInconsistentSnapshotProvenance(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*localinput.Snapshot)
	}{
		{"unverified", func(s *localinput.Snapshot) { s.Provenance.Verified = false }},
		{"kind", func(s *localinput.Snapshot) { s.Provenance.Kind = "caller_claim" }},
		{"boot authentication claim", func(s *localinput.Snapshot) { s.Provenance.SensorBootAuthenticated = true }},
		{"purpose mismatch", func(s *localinput.Snapshot) { s.Provenance.Purpose = "sensor" }},
		{"unknown purpose", func(s *localinput.Snapshot) { s.Config.Purpose = "unknown"; s.Provenance.Purpose = "unknown" }},
		{"boot mismatch", func(s *localinput.Snapshot) { s.Channel.SensorBootID = "other-session" }},
		{"session format", func(s *localinput.Snapshot) {
			s.Provenance.SessionID = "caller-boot"
			s.Channel.SensorBootID = "caller-boot"
		}},
		{"collector mismatch", func(s *localinput.Snapshot) { s.Config.CollectorID = "other-collector" }},
		{"interface mismatch", func(s *localinput.Snapshot) { s.Config.InterfaceID = "lan" }},
		{"schema version", func(s *localinput.Snapshot) { s.Config.SchemaVersion = 2 }},
	} {
		t.Run(test.name, func(t *testing.T) {
			snapshot := localSnapshot(t, time.Now())
			test.mutate(&snapshot)
			var out bytes.Buffer
			err := runWithLoader([]string{"-local-source"}, strings.NewReader(""), &out, func() (localinput.Snapshot, error) { return snapshot, nil })
			if err == nil || err.Error() != "invalid_local_snapshot" || out.Len() != 0 {
				t.Fatalf("unverified local provenance used: err=%v output=%s", err, out.String())
			}
		})
	}
}

func TestLocalSnapshotFlowAndProvenance(t *testing.T) {
	snapshot := localSnapshot(t, time.Now())
	source, err := eve.ParseConfig(snapshot.RulesJSON)
	if err != nil {
		t.Fatal(err)
	}
	normalizer, err := eve.New(source)
	if err != nil {
		t.Fatal(err)
	}
	wanted := normalizer.Normalize(snapshot.EVEJSONL, snapshot.Channel)
	if wanted.Evidence == nil || wanted.PolicyEvent == nil {
		t.Fatal("local fixture must normalize to eligible evidence")
	}
	for _, compact := range []bool{false, true} {
		args := []string{"-local-source"}
		if compact {
			args = append(args, "-compact")
		}
		var out bytes.Buffer
		calls := 0
		if err := runWithLoader(args, strings.NewReader("not JSON; ignored stdin"), &out, func() (localinput.Snapshot, error) {
			calls++
			return snapshot, nil
		}); err != nil {
			t.Fatal(err)
		}
		data := rows(t, &out)
		var mode struct {
			ApplicationStatus                  string                `json:"applicationStatus"`
			AnalysisBackend                    string                `json:"analysisBackend"`
			AnalysisStatus                     string                `json:"analysisStatus"`
			CollectorAuthenticationImplemented bool                  `json:"collectorAuthenticationImplemented"`
			LocalSource                        bool                  `json:"localSource"`
			LabEnvelopeIdentity                bool                  `json:"labEnvelopeIdentity"`
			SyntheticRetiming                  bool                  `json:"syntheticRetiming"`
			Provenance                         localinput.Provenance `json:"provenance"`
			ActiveBlocks                       int                   `json:"activeBlocks"`
			Records                            int                   `json:"records"`
		}
		first, _ := json.Marshal(data[0])
		if json.Unmarshal(first, &mode) != nil || mode.ApplicationStatus != "simulation_only" || mode.AnalysisBackend != "none" || !mode.LocalSource || mode.LabEnvelopeIdentity || mode.SyntheticRetiming || mode.CollectorAuthenticationImplemented || mode.Provenance != snapshot.Provenance || mode.Provenance.SensorBootAuthenticated || calls != 1 {
			t.Fatalf("incorrect local provenance: %s", first)
		}
		if compact {
			if len(data) != 1 || mode.ActiveBlocks != 2 || mode.Records != 1 || mode.AnalysisStatus != "disabled" {
				t.Fatalf("incorrect local summary: %s", first)
			}
			continue
		}
		if blocks(t, data[len(data)-1]) != 2 {
			t.Fatal("local policy did not run")
		}
		var stored struct {
			EvidenceID string `json:"evidenceId"`
		}
		if json.Unmarshal(data[1]["record"], &stored) != nil || stored.EvidenceID != wanted.Evidence.EvidenceID {
			t.Fatal("record identity did not bind the configured local channel")
		}
	}
}

func TestLocalDoesNotRetimeOrUnwrapEnvelopes(t *testing.T) {
	for _, wrap := range []bool{false, true} {
		snapshot := localSnapshot(t, time.Now().Add(-24*time.Hour))
		if wrap {
			snapshot.EVEJSONL, _ = json.Marshal(envelope{Channel: snapshot.Channel, Record: snapshot.EVEJSONL})
		}
		var out bytes.Buffer
		if err := runWithLoader([]string{"-local-source"}, strings.NewReader(""), &out, func() (localinput.Snapshot, error) { return snapshot, nil }); err != nil {
			t.Fatal(err)
		}
		data := rows(t, &out)
		if blocks(t, data[len(data)-1]) != 0 {
			t.Fatal("untrusted or stale local record generated a block")
		}
		wantReason := `"reason":"stale_evidence"`
		if wrap {
			wantReason = `"reason":"unsupported_event_type"`
		}
		if !strings.Contains(out.String(), wantReason) {
			t.Fatalf("record was retimed or unwrapped: %s", out.String())
		}
	}
}

func TestLocalChecksBothConfigurationsAndChannel(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*localinput.Snapshot)
		want   string
	}{
		{"policy JSON", func(s *localinput.Snapshot) { s.PolicyJSON = []byte(`{}`) }, "invalid_policy_config"},
		{"source JSON", func(s *localinput.Snapshot) { s.RulesJSON = []byte(`{}`) }, "invalid_source_config"},
		{"source collector", func(s *localinput.Snapshot) {
			s.Config.CollectorID = "endpoint-lab"
			s.Channel.CollectorID = "endpoint-lab"
		}, "local_channel_not_authorized"},
		{"source interface", func(s *localinput.Snapshot) { s.Config.InterfaceID = "unknown"; s.Channel.InterfaceID = "unknown" }, "local_channel_not_authorized"},
		{"policy collector", func(s *localinput.Snapshot) {
			cfg, err := policy.ParseConfig(s.PolicyJSON)
			if err != nil {
				t.Fatal(err)
			}
			delete(cfg.Collectors, s.Channel.CollectorID)
			s.PolicyJSON, _ = json.Marshal(cfg)
		}, "local_channel_not_authorized"},
		{"policy interface role", func(s *localinput.Snapshot) {
			cfg, err := policy.ParseConfig(s.PolicyJSON)
			if err != nil {
				t.Fatal(err)
			}
			cfg.WANInterfaces, cfg.InternalInterfaces = cfg.InternalInterfaces, cfg.WANInterfaces
			s.PolicyJSON, _ = json.Marshal(cfg)
		}, "local_channel_not_authorized"},
	} {
		t.Run(test.name, func(t *testing.T) {
			snapshot := localSnapshot(t, time.Now())
			test.mutate(&snapshot)
			var out bytes.Buffer
			err := runWithLoader([]string{"-local-source"}, strings.NewReader(""), &out, func() (localinput.Snapshot, error) { return snapshot, nil })
			if err == nil || err.Error() != test.want || out.Len() != 0 {
				t.Fatalf("invalid local configuration used: err=%v output=%s", err, out.String())
			}
		})
	}
}

func TestLocalOpenAIRequiresExplicitSelectionAndCredentials(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "")
	t.Setenv("ARTEX_LLM_MODEL", "")
	snapshot := localSnapshot(t, time.Now())
	var out bytes.Buffer
	if err := runWithLoader([]string{"-local-source", "-analysis=openai"}, strings.NewReader(""), &out, func() (localinput.Snapshot, error) { return snapshot, nil }); err != nil {
		t.Fatal(err)
	}
	data := rows(t, &out)
	if blocks(t, data[len(data)-1]) != 2 || !strings.Contains(out.String(), `"reason":"provider_unavailable"`) {
		t.Fatal("provider failure lost local policy")
	}
}

func TestExplicitRawAndLabModesRemainUnverified(t *testing.T) {
	for _, test := range []struct {
		args []string
		kind string
	}{
		{paths(), "lab_envelope_unverified"},
		{[]string{"-config", filepath.FromSlash("../../../config/lab.json"), "-source-config", filepath.FromSlash("../../../config/suricata-lab.json"), "-collector=suricata-lab", "-sensor-boot=caller-boot", "-interface=wan"}, "raw_channel_unverified"},
	} {
		t.Run(test.kind, func(t *testing.T) {
			var out bytes.Buffer
			if err := runWithLoader(append(test.args, "-local-source=false", "-compact"), strings.NewReader(""), &out, func() (localinput.Snapshot, error) {
				t.Fatal("unverified mode invoked trusted source loader")
				return localinput.Snapshot{}, nil
			}); err != nil {
				t.Fatal(err)
			}
			var summary struct {
				Provenance  localinput.Provenance `json:"provenance"`
				LocalSource bool                  `json:"localSource"`
			}
			if json.Unmarshal(out.Bytes(), &summary) != nil || summary.LocalSource || summary.Provenance.Verified || summary.Provenance.Kind != test.kind || summary.Provenance.SessionID != "" || summary.Provenance.SensorBootAuthenticated {
				t.Fatalf("raw/LAB output claimed verified provenance: %s", out.String())
			}
		})
	}
}
