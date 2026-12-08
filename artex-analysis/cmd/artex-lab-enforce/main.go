// SPDX-License-Identifier: AGPL-3.0-only
// A fixed, synthetic LAB experiment; not a production enforcement service.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"strconv"
	"time"

	analysis "github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/eve"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/ledger"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
)

const outputLimit = 64 * 1024

// FreeBSD creates tuntap nodes as uucp:dialer before a root LAB claims its
// newly created node through an exclusive descriptor. Other owners are rejected.
func initialTapDeviceAllowed(uid uint32, mode os.FileMode) bool {
	return (uid == 0 || uid == 66) && mode&(os.ModeDevice|os.ModeCharDevice) == os.ModeDevice|os.ModeCharDevice && mode&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0 && mode.Perm() == 0600
}

type proof struct {
	Status                      string  `json:"status"`
	Reason                      string  `json:"reason,omitempty"`
	LabOnly                     bool    `json:"labOnly"`
	Production                  bool    `json:"production"`
	SyntheticObservations       bool    `json:"syntheticObservations"`
	SyntheticAnalyzer           bool    `json:"syntheticAnalyzer"`
	AnalysisBackend             string  `json:"analysisBackend"`
	RestrictedAnalysisValidated bool    `json:"restrictedAnalysisValidated"`
	OpenAIRequests              int     `json:"openAIRequests"`
	NativeIntents               int     `json:"nativeIntents"`
	IsolatedVNET                bool    `json:"isolatedVnet"`
	Transport                   string  `json:"transport"`
	IsolatedVirtualInterface    bool    `json:"isolatedVirtualInterface"`
	TAPUserOpen                 *uint32 `json:"tapUserOpen,omitempty"`
	ActualPackets               bool    `json:"actualPackets"`
	BaselinePassed              bool    `json:"baselinePassed"`
	LocalPreventionBlocked      bool    `json:"localPreventionBlocked"`
	IngressBlocked              bool    `json:"ingressBlocked"`
	EgressBlocked               bool    `json:"egressBlocked"`
	ControlUnaffected           bool    `json:"controlUnaffected"`
	ManualReleaseRestored       bool    `json:"manualReleaseRestored"`
	PartialReleaseVerified      bool    `json:"partialReleaseVerified"`
	UploadForwardingVerified    bool    `json:"uploadForwardingVerified"`
	FreshRevisionBlocked        bool    `json:"freshRevisionBlocked"`
	TTLRestored                 bool    `json:"ttlRestored"`
	LeaseSeconds                int     `json:"leaseSeconds"`
	MainRulesUnchanged          bool    `json:"mainRulesUnchanged"`
	CleanupCompleted            bool    `json:"cleanupCompleted"`
	CrossProcessWatchdog        bool    `json:"crossProcessWatchdog"`
}

type boundedBuffer struct {
	data     bytes.Buffer
	overflow bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if len(p) > outputLimit-b.data.Len() {
		b.overflow = true
		return 0, errors.New("command_output_limit")
	}
	return b.data.Write(p)
}

func prefixConflict(addresses []string) bool {
	lab := netip.MustParsePrefix("203.0.113.0/24")
	for _, value := range addresses {
		p, err := netip.ParsePrefix(value)
		if err != nil {
			return true
		}
		if p.Addr().Is4() && (p.Contains(lab.Addr()) || lab.Contains(p.Addr())) {
			return true
		}
	}
	return false
}

// The fixture is read only from the checked installation. Keep its reviewed
// channel and event fields, replacing only time and the second observation ID.
func freshObservation(first []byte, now time.Time, generation uint64) ([]byte, eve.Channel, error) {
	var envelope struct {
		Channel eve.Channel     `json:"channel"`
		Record  json.RawMessage `json:"record"`
	}
	if len(first) > 32768 || json.Unmarshal(first, &envelope) != nil || envelope.Channel.CollectorID != "suricata-lab" || envelope.Channel.InterfaceID != "wan" || envelope.Channel.SensorBootID == "" {
		return nil, eve.Channel{}, errors.New("invalid_lab_fixture")
	}
	var record map[string]json.RawMessage
	if json.Unmarshal(envelope.Record, &record) != nil || record == nil || string(record["event_type"]) != `"alert"` || string(record["src_ip"]) != `"203.0.113.9"` {
		return nil, eve.Channel{}, errors.New("invalid_lab_fixture")
	}
	record["timestamp"], _ = json.Marshal(now.UTC().Format(time.RFC3339Nano))
	if generation != 0 {
		var flow string
		if json.Unmarshal(record["flow_id"], &flow) != nil {
			return nil, eve.Channel{}, errors.New("invalid_lab_fixture")
		}
		id, err := strconv.ParseUint(flow, 10, 64)
		if err != nil || id > ^uint64(0)-generation {
			return nil, eve.Channel{}, errors.New("invalid_lab_fixture")
		}
		record["flow_id"], _ = json.Marshal(strconv.FormatUint(id+generation, 10))
	}
	data, err := json.Marshal(record)
	if err != nil || len(data) > 32768 {
		return nil, eve.Channel{}, errors.New("invalid_lab_fixture")
	}
	return data, envelope.Channel, nil
}

type nativePipeline struct {
	first      []byte
	normalizer *eve.Normalizer
	engine     *policy.Engine
	book       *ledger.Ledger
}

func newPipeline(policyData, rulesData, fixture []byte) (*nativePipeline, error) {
	first, _, _ := bytes.Cut(fixture, []byte("\n"))
	cfg, err := policy.ParseConfig(policyData)
	if err != nil {
		return nil, errors.New("invalid_lab_policy")
	}
	engine, err := policy.New(cfg)
	if err != nil {
		return nil, errors.New("invalid_lab_policy")
	}
	rules, err := eve.ParseConfig(rulesData)
	if err != nil {
		return nil, errors.New("invalid_lab_rules")
	}
	normalizer, err := eve.New(rules)
	if err != nil {
		return nil, errors.New("invalid_lab_rules")
	}
	book, err := ledger.New(engine, "fixed-pf-lab-fixture")
	if err != nil {
		return nil, errors.New("lab_ledger_failed")
	}
	return &nativePipeline{first, normalizer, engine, book}, nil
}
func (p *nativePipeline) observe(generation uint64, now time.Time) ([]policy.Block, error) {
	record, channel, err := freshObservation(p.first, now, generation)
	if err != nil {
		return nil, err
	}
	observation := p.normalizer.Normalize(record, channel)
	if observation.Status != "eligible" {
		return nil, errors.New("lab_observation_not_eligible")
	}
	stored, err := p.book.Record(observation, channel, now)
	if err != nil || stored.Status != "recorded" || stored.Prevention == nil || stored.Prevention.Status != "would_block" || len(stored.Prevention.Actions) != 2 {
		return nil, errors.New("lab_native_prevention_failed")
	}
	if err := validateIntents(stored.Prevention.Actions); err != nil {
		return nil, err
	}
	return stored.Prevention.Actions, nil
}

func validateIntents(blocks []policy.Block) error {
	if len(blocks) != 2 {
		return errors.New("lab_intent_scope_failed")
	}
	seen := map[string]bool{}
	for _, block := range blocks {
		if block.IP != "203.0.113.9" || block.Family != 4 || block.Revision == 0 || block.ApplicationStatus != "simulation_only" || (block.Action != "block_source" && block.Action != "block_destination") || seen[block.Action] {
			return errors.New("lab_intent_scope_failed")
		}
		seen[block.Action] = true
	}
	return nil
}

// This deterministic provider is explicitly a fixture, not an AI judgment.
type fixtureProvider struct{ response string }

func (f fixtureProvider) Complete(context.Context, analysis.CompletionRequest) (analysis.CompletionResponse, error) {
	return analysis.CompletionResponse{Message: analysis.Message{Role: "assistant", Content: []analysis.ContentBlock{{Type: "text", Text: f.response}}}, StopReason: "stop"}, nil
}

func (p *nativePipeline) analyzeFixture(ctx context.Context, now time.Time) ([]policy.Block, error) {
	record, channel, err := freshObservation(p.first, now, 1)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	var alert map[string]json.RawMessage
	if json.Unmarshal(record, &fields) != nil || json.Unmarshal(fields["alert"], &alert) != nil || alert == nil {
		return nil, errors.New("invalid_lab_fixture")
	}
	alert["signature_id"] = json.RawMessage(`9990001`)
	fields["alert"], err = json.Marshal(alert)
	if err != nil {
		return nil, errors.New("invalid_lab_fixture")
	}
	record, err = json.Marshal(fields)
	if err != nil {
		return nil, errors.New("invalid_lab_fixture")
	}
	normalized := p.normalizer.Normalize(record, channel)
	if normalized.Status != "evidence_only" || normalized.PolicyEvent != nil || normalized.Evidence == nil || len(normalized.AnalysisCandidates) != 2 {
		return nil, errors.New("unknown_fixture_scope_failed")
	}
	stored, err := p.book.Record(normalized, channel, now)
	if err != nil || stored.Status != "recorded" || stored.Prevention != nil {
		return nil, errors.New("unknown_fixture_prevented_without_analysis")
	}
	packet, err := p.book.CreatePacket(now)
	if err != nil {
		return nil, errors.New("lab_analysis_packet_failed")
	}
	var findings []analysis.Finding
	seen := map[string]bool{}
	for _, candidate := range packet.Candidates {
		if len(candidate.EvidenceIDs) != 1 || candidate.EvidenceIDs[0] != normalized.Evidence.EvidenceID {
			continue
		}
		if (candidate.Action != "block_source" && candidate.Action != "block_destination") || len(candidate.AllowedRisks) == 0 || seen[candidate.Action] {
			return nil, errors.New("lab_analysis_scope_failed")
		}
		seen[candidate.Action] = true
		findings = append(findings, analysis.Finding{EvidenceIDs: append([]string(nil), candidate.EvidenceIDs...), CandidateID: candidate.ID, Action: candidate.Action, Risk: candidate.AllowedRisks[0], Reason: "Offline synthetic LAB fixture; no model call."})
	}
	if len(findings) != 2 {
		return nil, errors.New("lab_analysis_scope_failed")
	}
	decision := analysis.Decision{SchemaVersion: 1, PacketID: packet.PacketID, PacketDigest: packet.Digest, Classification: "suspicious", Findings: findings, Summary: "Offline synthetic LAB fixture; not an AI judgment."}
	response, err := json.Marshal(decision)
	if err != nil {
		return nil, errors.New("lab_analysis_encode_failed")
	}
	deadline, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	validated, err := analysis.NewAnalyzer(fixtureProvider{string(response)}).Analyze(deadline, packet)
	if err != nil {
		return nil, errors.New("lab_analysis_validation_failed")
	}
	payload, err := json.Marshal(validated)
	if err != nil {
		return nil, errors.New("lab_analysis_encode_failed")
	}
	result := p.book.ApplyDecision(payload, time.Now().UTC())
	if result.Status != "accepted" || result.ApplicationStatus != "simulation_only" || len(result.Results) != 2 {
		return nil, errors.New("lab_analysis_admission_failed")
	}
	var blocks []policy.Block
	for _, item := range result.Results {
		if item.Status != "would_block" || len(item.Actions) != 1 {
			return nil, errors.New("lab_analysis_admission_failed")
		}
		blocks = append(blocks, item.Actions...)
	}
	if err := validateIntents(blocks); err != nil {
		return nil, err
	}
	return blocks, nil
}

func main() {
	p := proof{Status: "failed", LabOnly: true, SyntheticObservations: true}
	if len(os.Args) != 1 {
		p.Reason = "arguments_forbidden"
	} else {
		var err error
		p, err = runLab()
		if err != nil {
			p.Status = "failed"
			p.Reason = err.Error()
			p.LabOnly = true
			p.SyntheticObservations = true
		}
	}
	if json.NewEncoder(os.Stdout).Encode(p) != nil || p.Status != "passed" {
		os.Exit(1)
	}
}
