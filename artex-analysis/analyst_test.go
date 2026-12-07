// SPDX-License-Identifier: AGPL-3.0-only
package analysis

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var testNow = time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)

func packetForTest() Packet {
	return Packet{
		SchemaVersion: 1, PacketID: "packet-1", Digest: strings.Repeat("a", 64),
		CreatedAt: testNow.Format(time.RFC3339Nano), ExpiresAt: testNow.Add(30 * time.Second).Format(time.RFC3339Nano),
		Events:     []Event{{EvidenceID: "ev-1", Kind: "external_attack", SubjectRef: "subject-1", PeerRef: "peer-1", Signal: Signal{Protocol: "TCP", Note: "suspicious pattern"}, CandidateIDs: []string{"cand-1"}}},
		Candidates: []Candidate{{ID: "cand-1", Action: "block_source", SubjectRef: "subject-1", AllowedRisks: []string{"suspected", "high"}, EvidenceIDs: []string{"ev-1"}}},
	}
}
func decisionForTest(packet Packet) Decision {
	return Decision{SchemaVersion: 1, PacketID: packet.PacketID, PacketDigest: packet.Digest, Classification: "suspicious", Findings: []Finding{{EvidenceIDs: []string{"ev-1"}, CandidateID: "cand-1", Action: "block_source", Risk: "suspected", Reason: "Observed categorical pattern supports temporary policy review."}}, Summary: "Suspicious observation, not proof of identity or compromise."}
}
func jsonForTest(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

type fakeCompleter struct {
	complete func(context.Context, CompletionRequest) (CompletionResponse, error)
}

func (f fakeCompleter) Complete(ctx context.Context, req CompletionRequest) (CompletionResponse, error) {
	return f.complete(ctx, req)
}
func textResponse(text string) CompletionResponse {
	return CompletionResponse{Message: Message{Role: "assistant", Content: []ContentBlock{{Type: "text", Text: text}}}, StopReason: "stop"}
}

func TestRestrictedCompletionAdaptsARTEXContextPath(t *testing.T) {
	packet := packetForTest()
	a := NewAnalyzer(fakeCompleter{complete: func(ctx context.Context, req CompletionRequest) (CompletionResponse, error) {
		if len(req.System) != 1 || req.Tools == nil || len(req.Tools) != 0 || req.MaxTokens != 1500 || req.Thinking != "disabled" || len(req.Messages) != 1 || req.Messages[0].Role != "user" {
			t.Fatal("invalid restricted request")
		}
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 20*time.Second {
			t.Fatal("missing deadline")
		}
		var encoded Packet
		if err := json.Unmarshal([]byte(req.Messages[0].Text()), &encoded); err != nil || encoded.Digest != packet.Digest || encoded.Events[0].EvidenceID != "ev-1" {
			t.Fatal("context lost provenance")
		}
		return textResponse(string(jsonForTest(t, decisionForTest(packet)))), nil
	}})
	a.now = func() time.Time { return testNow }
	got, err := a.Analyze(context.Background(), packet)
	if err != nil || got.Findings[0].CandidateID != "cand-1" {
		t.Fatalf("analysis failed: %v", err)
	}
}

func TestExpiredAndMalformedPacketsDoNotCallProvider(t *testing.T) {
	var calls atomic.Int32
	a := NewAnalyzer(fakeCompleter{complete: func(context.Context, CompletionRequest) (CompletionResponse, error) {
		calls.Add(1)
		return CompletionResponse{}, nil
	}})
	a.now = func() time.Time { return testNow }
	mutations := []func(*Packet){
		func(p *Packet) { p.ExpiresAt = testNow.Format(time.RFC3339Nano) },
		func(p *Packet) { p.Digest = "invalid" },
		func(p *Packet) { p.Events[0].SubjectRef = "192.168.10.20" },
		func(p *Packet) { p.Candidates[0].SubjectRef = p.Events[0].PeerRef },
		func(p *Packet) { p.Candidates[0].EvidenceIDs = []string{"foreign"} },
		func(p *Packet) { p.Events[0].CandidateIDs = []string{"foreign"} },
		func(p *Packet) { p.Events[0].Signal.Note = strings.Repeat("x", 257) },
	}
	for _, mutation := range mutations {
		packet := packetForTest()
		mutation(&packet)
		if _, err := a.Analyze(context.Background(), packet); err == nil {
			t.Fatal("invalid packet accepted")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid packet reached provider")
	}
}

func TestSuricataSeverityBoundsAndOptionalValue(t *testing.T) {
	packet := packetForTest()
	if err := ValidatePacket(packet, testNow); err != nil {
		t.Fatalf("omitted severity rejected: %v", err)
	}
	for _, value := range []int{1, 255} {
		packet.Events[0].Signal.Severity = &value
		if _, err := DecodePacket(jsonForTest(t, packet), testNow); err != nil {
			t.Fatalf("valid severity %d rejected: %v", value, err)
		}
	}
	for _, value := range []int{-1, 0, 256} {
		packet.Events[0].Signal.Severity = &value
		if _, err := DecodePacket(jsonForTest(t, packet), testNow); !errors.Is(err, ErrInvalidPacket) {
			t.Fatalf("invalid severity %d accepted: %v", value, err)
		}
	}
}

func TestNormalizedProtocolsAreExplicitAndOptional(t *testing.T) {
	packet := packetForTest()
	for _, protocol := range []string{"", "TCP", "UDP", "ICMP", "ICMPv6", "SCTP"} {
		packet.Events[0].Signal.Protocol = protocol
		if _, err := DecodePacket(jsonForTest(t, packet), testNow); err != nil {
			t.Fatalf("valid protocol %q rejected: %v", protocol, err)
		}
	}
	for _, protocol := range []string{"tcp", "ICMPV6", "IPV6-ICMP", "HTTP", "TCP UDP"} {
		packet.Events[0].Signal.Protocol = protocol
		if _, err := DecodePacket(jsonForTest(t, packet), testNow); !errors.Is(err, ErrInvalidPacket) {
			t.Fatalf("unnormalized protocol %q accepted: %v", protocol, err)
		}
	}
}

func TestInputAndDecisionRejectUnknownFieldsAndTrailingJSON(t *testing.T) {
	p := packetForTest()
	input := string(jsonForTest(t, p))
	for _, data := range []string{input + " {}", strings.Replace(input, `"note":"suspicious pattern"`, `"note":"suspicious pattern","rawLog":"private"`, 1), input[:len(input)-1] + `,"unexpected":true}`} {
		if _, err := DecodePacket([]byte(data), testNow); !errors.Is(err, ErrInvalidPacket) {
			t.Fatalf("unrecognized input accepted: %v", err)
		}
	}
	d := string(jsonForTest(t, decisionForTest(p)))
	for _, data := range []string{d + " {}", d[:len(d)-1] + `,"command":"not permitted"}`, strings.Repeat(" ", MaxResponseBytes+1)} {
		if _, err := ValidateDecision([]byte(data), p); !errors.Is(err, ErrInvalidDecision) {
			t.Fatalf("unrecognized decision accepted: %v", err)
		}
	}
}

func TestJSONRejectsDuplicateKeysAlternativeCasingAndNullShapes(t *testing.T) {
	p := packetForTest()
	input := string(jsonForTest(t, p))
	for _, data := range []string{
		strings.Replace(input, `"schemaVersion":1`, `"schemaVersion":1,"schemaVersion":1`, 1),
		strings.Replace(input, `"packetId"`, `"PacketId"`, 1),
		strings.Replace(input, `"protocol":"TCP"`, `"protocol":"TCP","protocol":"UDP"`, 1),
		strings.Replace(input, `"protocol":"TCP"`, `"Protocol":"TCP"`, 1),
		strings.Replace(input, `"protocol":"TCP"`, `"protocol":null`, 1),
	} {
		if _, err := DecodePacket([]byte(data), testNow); !errors.Is(err, ErrInvalidPacket) {
			t.Fatalf("ambiguous packet accepted: %v", err)
		}
	}
	d := string(jsonForTest(t, decisionForTest(p)))
	for _, data := range []string{
		strings.Replace(d, `"classification":"suspicious"`, `"classification":"suspicious","classification":"attack"`, 1),
		strings.Replace(d, `"packetDigest"`, `"PacketDigest"`, 1),
		strings.Replace(d, `"risk":"suspected"`, `"Risk":"suspected"`, 1),
	} {
		if _, err := ValidateDecision([]byte(data), p); !errors.Is(err, ErrInvalidDecision) {
			t.Fatalf("ambiguous decision accepted: %v", err)
		}
	}
}

func TestDecisionCannotInventTargetsActionsEvidenceOrRisk(t *testing.T) {
	p := packetForTest()
	mutations := []func(*Decision){
		func(d *Decision) { d.PacketDigest = strings.Repeat("b", 64) },
		func(d *Decision) { d.PacketID = "packet-other" },
		func(d *Decision) { d.Findings[0].CandidateID = "new-target" },
		func(d *Decision) { d.Findings[0].Action = "quarantine_host" },
		func(d *Decision) { d.Findings[0].Risk = "critical" },
		func(d *Decision) { d.Findings[0].EvidenceIDs = []string{"foreign"} },
		func(d *Decision) { d.Findings[0].EvidenceIDs = []string{} },
		func(d *Decision) { d.Classification = "benign" },
		func(d *Decision) { d.Classification = "insufficient_evidence" },
	}
	for _, mutation := range mutations {
		d := decisionForTest(p)
		mutation(&d)
		if _, err := ValidateDecision(jsonForTest(t, d), p); !errors.Is(err, ErrInvalidDecision) {
			t.Fatalf("forged decision accepted: %v", err)
		}
	}
	for _, classification := range []string{"benign", "insufficient_evidence"} {
		d := decisionForTest(p)
		d.Classification = classification
		d.Findings[0].Action = "observe"
		if _, err := ValidateDecision(jsonForTest(t, d), p); err != nil {
			t.Fatal(err)
		}
		d.Findings = []Finding{}
		if _, err := ValidateDecision(jsonForTest(t, d), p); err != nil {
			t.Fatal(err)
		}
	}
}

func TestProviderCapabilitiesAndErrorsAreFailClosed(t *testing.T) {
	p := packetForTest()
	for _, change := range []func(*CompletionResponse){
		func(r *CompletionResponse) { r.ToolCalls = true },
		func(r *CompletionResponse) { r.Refusal = true },
		func(r *CompletionResponse) { r.Incomplete = true },
		func(r *CompletionResponse) { r.StopReason = "length" },
		func(r *CompletionResponse) {
			r.Message.Content = append(r.Message.Content, ContentBlock{Type: "tool_use"})
		},
	} {
		a := NewAnalyzer(fakeCompleter{complete: func(context.Context, CompletionRequest) (CompletionResponse, error) {
			r := textResponse(string(jsonForTest(t, decisionForTest(p))))
			change(&r)
			return r, nil
		}})
		a.now = func() time.Time { return testNow }
		if _, err := a.Analyze(context.Background(), p); err == nil {
			t.Fatal("unsafe provider response accepted")
		}
	}
	a := NewAnalyzer(fakeCompleter{complete: func(context.Context, CompletionRequest) (CompletionResponse, error) {
		return CompletionResponse{}, errors.New("transport leaked api-key-secret")
	}})
	a.now = func() time.Time { return testNow }
	if _, err := a.Analyze(context.Background(), p); !errors.Is(err, ErrProviderUnavailable) || strings.Contains(err.Error(), "secret") {
		t.Fatalf("raw error escaped: %v", err)
	}
}

func TestPacketIsRevalidatedAfterCompletion(t *testing.T) {
	p := packetForTest()
	clock := testNow
	a := NewAnalyzer(fakeCompleter{complete: func(context.Context, CompletionRequest) (CompletionResponse, error) {
		clock = testNow.Add(31 * time.Second)
		return textResponse(string(jsonForTest(t, decisionForTest(p)))), nil
	}})
	a.now = func() time.Time { return clock }
	if _, err := a.Analyze(context.Background(), p); !errors.Is(err, ErrExpiredPacket) {
		t.Fatalf("late response accepted: %v", err)
	}
}

func TestSingleAnalysisAdmission(t *testing.T) {
	p := packetForTest()
	entered, release := make(chan struct{}), make(chan struct{})
	a := NewAnalyzer(fakeCompleter{complete: func(context.Context, CompletionRequest) (CompletionResponse, error) {
		close(entered)
		<-release
		return textResponse(string(jsonForTest(t, decisionForTest(p)))), nil
	}})
	a.now = func() time.Time { return testNow }
	done := make(chan error, 1)
	go func() { _, err := a.Analyze(context.Background(), p); done <- err }()
	<-entered
	if _, err := a.Analyze(context.Background(), p); !errors.Is(err, ErrBusy) {
		t.Errorf("concurrency accepted: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
