// SPDX-License-Identifier: AGPL-3.0-only
// Package ledger binds bounded analytical proposals to local, immutable evidence.
// It exposes no listener and does not authenticate collectors or execute rules.
package ledger

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	analysis "github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/eve"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
)

const (
	maxEvidence     = 128
	maxPackets      = 16
	maxEvents       = 12
	maxContextBytes = 64 * 1024
	packetTTL       = 30 * time.Second
)

var identifier = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)

type RecordResult struct {
	Status     string         `json:"status"`
	EvidenceID string         `json:"evidenceId"`
	Prevention *policy.Result `json:"prevention"`
}

type ApplyResult struct {
	Status            string          `json:"status"`
	Reason            string          `json:"reason,omitempty"`
	Classification    string          `json:"classification,omitempty"`
	Results           []policy.Result `json:"results"`
	ApplicationStatus string          `json:"applicationStatus,omitempty"`
}

type privateCandidate struct {
	Action       string
	AllowedRisks []string
	Event        policy.Event
	CollectorID  string
}

type evidenceEntry struct {
	evidence   eve.Evidence
	candidates []privateCandidate
	identity   string
	observed   time.Time
}

type evidenceIdentity struct{ ID, Identity string }
type packetState struct {
	SourceRevision     string
	ContextFingerprint string
	ContextIPs         []string
	Evidence           []evidenceIdentity
	Candidates         map[string]privateCandidate
}
type packetRecord struct {
	packet   analysis.Packet
	state    packetState
	expires  time.Time
	consumed bool
}

// All authorization maps, HMAC material and the revision are private. Values
// crossing this boundary are cloned; callers cannot widen retained candidates.
type Ledger struct {
	mu             sync.Mutex
	engine         *policy.Engine
	sourceRevision string
	maxEvidenceAge time.Duration
	futureSkew     time.Duration
	aliasKey       [32]byte
	evidence       map[string]*evidenceEntry
	order          []string
	packets        map[string]*packetRecord
}

func New(engine *policy.Engine, sourceRevision string) (*Ledger, error) {
	if engine == nil {
		return nil, errors.New("invalid_policy_engine")
	}
	if !identifier.MatchString(sourceRevision) {
		return nil, errors.New("invalid_source_revision")
	}
	maxAge, futureSkew := engine.EvidenceWindow()
	l := &Ledger{engine: engine, sourceRevision: sourceRevision, maxEvidenceAge: maxAge, futureSkew: futureSkew, evidence: make(map[string]*evidenceEntry), packets: make(map[string]*packetRecord)}
	if _, err := rand.Read(l.aliasKey[:]); err != nil {
		return nil, errors.New("random_unavailable")
	}
	return l, nil
}

func validNow(now time.Time) bool { return !now.Before(time.Unix(0, 0)) && now.Year() <= 9998 }

func (l *Ledger) tick(now time.Time) {
	for id, entry := range l.evidence {
		if now.After(entry.observed.Add(l.maxEvidenceAge)) {
			delete(l.evidence, id)
		}
	}
	kept := l.order[:0]
	for _, id := range l.order {
		if _, exists := l.evidence[id]; exists {
			kept = append(kept, id)
		}
	}
	l.order = kept
	for id, record := range l.packets {
		if !now.Before(record.expires) {
			delete(l.packets, id)
		}
	}
}

func canonicalIP(value string) (string, error) {
	addr, err := netip.ParseAddr(value)
	if err != nil || addr.Zone() != "" || addr.Is4In6() {
		return "", errors.New("invalid_ip")
	}
	return addr.Unmap().String(), nil
}

func hash(value any) (string, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func clonePort(value *uint16) *uint16 {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func cloneEvidence(value eve.Evidence) eve.Evidence {
	value.SourcePort = clonePort(value.SourcePort)
	value.DestinationPort = clonePort(value.DestinationPort)
	return value
}

func allowedAction(detector, action string) bool {
	switch detector {
	case "external_attack":
		return action == "block_source" || action == "block_destination"
	case "suspicious_destination":
		return action == "block_destination"
	case "lan_compromise", "lan_network_suspicion":
		return action == "quarantine_host"
	}
	return false
}
func validRisk(risk string) bool { return risk == "suspected" || risk == "high" || risk == "critical" }
func validProtocol(value string) bool {
	switch value {
	case "", "TCP", "UDP", "ICMP", "ICMPv6", "SCTP":
		return true
	}
	return false
}

func (l *Ledger) validateEvidence(e *eve.Evidence, now time.Time) (time.Time, error) {
	if !identifier.MatchString(e.EvidenceID) || (e.ID != "" && e.ID != e.EvidenceID) || (e.Kind != "network.alert" && e.Kind != "endpoint.alert") {
		return time.Time{}, errors.New("invalid_evidence")
	}
	observed, err := time.Parse(time.RFC3339Nano, e.ObservedAt)
	if err != nil || observed.Before(now.Add(-l.maxEvidenceAge)) || observed.After(now.Add(l.futureSkew)) {
		return time.Time{}, errors.New("stale_evidence")
	}
	source, err := canonicalIP(e.SourceIP)
	if err != nil {
		return time.Time{}, err
	}
	destination, err := canonicalIP(e.DestinationIP)
	if err != nil {
		return time.Time{}, err
	}
	a, _ := netip.ParseAddr(source)
	b, _ := netip.ParseAddr(destination)
	if a.Is4() != b.Is4() {
		return time.Time{}, errors.New("address_family_mismatch")
	}
	e.SourceIP, e.DestinationIP = source, destination
	if !utf8.ValidString(e.Note) || utf8.RuneCountInString(e.Note) > 256 {
		return time.Time{}, errors.New("invalid_evidence_note")
	}
	for _, c := range e.Note {
		if unicode.IsControl(c) && c != '\n' && c != '\t' {
			return time.Time{}, errors.New("invalid_evidence_note")
		}
	}
	if e.Severity < 0 || e.Severity > 255 || (e.Kind == "network.alert" && e.Severity == 0) {
		return time.Time{}, errors.New("invalid_severity")
	}
	if !validProtocol(e.Protocol) {
		return time.Time{}, errors.New("unsupported_protocol")
	}
	if e.SignatureID != "" {
		if _, err := strconv.ParseUint(e.SignatureID, 10, 32); err != nil {
			return time.Time{}, errors.New("invalid_signature_id")
		}
	}
	if e.FlowID != "" {
		if _, err := strconv.ParseUint(e.FlowID, 10, 64); err != nil {
			return time.Time{}, errors.New("invalid_flow_id")
		}
	}
	return observed, nil
}

func (l *Ledger) validateTemplate(event policy.Event, action string, channel eve.Channel, evidence eve.Evidence, now time.Time) (policy.Event, error) {
	if event.EvidenceID != evidence.EvidenceID || event.ObservedAt != evidence.ObservedAt || event.Interface != channel.InterfaceID || !allowedAction(event.Detector, action) {
		return policy.Event{}, errors.New("invalid_candidate")
	}
	if event.Detector == "lan_compromise" && evidence.Kind != "endpoint.alert" {
		return policy.Event{}, errors.New("invalid_candidate_binding")
	}
	if event.Detector == "lan_network_suspicion" && evidence.Kind != "network.alert" {
		return policy.Event{}, errors.New("invalid_candidate_binding")
	}
	var err error
	event.SubjectIP, err = canonicalIP(event.SubjectIP)
	if err != nil {
		return policy.Event{}, err
	}
	if event.PeerIP != "" {
		event.PeerIP, err = canonicalIP(event.PeerIP)
		if err != nil {
			return policy.Event{}, err
		}
	}
	observed := func(ip string) bool { return ip == evidence.SourceIP || ip == evidence.DestinationIP }
	if !observed(event.SubjectIP) || (event.PeerIP != "" && (!observed(event.PeerIP) || event.PeerIP == event.SubjectIP)) {
		return policy.Event{}, errors.New("candidate_not_observed")
	}
	if err := l.engine.ValidateCandidate(event, policy.Channel{CollectorID: channel.CollectorID}, action, now); err != nil {
		return policy.Event{}, err
	}
	return event, nil
}

// Record applies approved preventive policy before any packet/provider call.
func (l *Ledger) Record(normalized eve.Result, channel eve.Channel, now time.Time) (RecordResult, error) {
	if l == nil || !validNow(now) {
		return RecordResult{}, errors.New("invalid_analysis_clock")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.tick(now)
	if !identifier.MatchString(channel.CollectorID) || !identifier.MatchString(channel.SensorBootID) || !identifier.MatchString(channel.InterfaceID) {
		return RecordResult{}, errors.New("unknown_analysis_collector")
	}
	if err := l.engine.ValidateChannel(policy.Channel{CollectorID: channel.CollectorID}); err != nil {
		return RecordResult{}, errors.New("unknown_analysis_collector")
	}
	if (normalized.Status != "eligible" && normalized.Status != "evidence_only") || normalized.Evidence == nil {
		return RecordResult{}, errors.New("invalid_observation")
	}
	e := cloneEvidence(*normalized.Evidence)
	observed, err := l.validateEvidence(&e, now)
	if err != nil {
		return RecordResult{}, err
	}
	if len(normalized.AnalysisCandidates) > 3 {
		return RecordResult{}, errors.New("invalid_candidates")
	}
	candidates := make([]privateCandidate, 0, len(normalized.AnalysisCandidates))
	actions := make(map[string]bool)
	for _, c := range normalized.AnalysisCandidates {
		if len(c.AllowedRisks) == 0 || len(c.AllowedRisks) > 3 || actions[c.Action] {
			return RecordResult{}, errors.New("invalid_candidate_risks")
		}
		actions[c.Action] = true
		event, err := l.validateTemplate(c.PolicyEvent, c.Action, channel, e, now)
		if err != nil {
			return RecordResult{}, err
		}
		risks := make([]string, 0, len(c.AllowedRisks))
		seen := make(map[string]bool)
		for _, risk := range c.AllowedRisks {
			if !validRisk(risk) {
				return RecordResult{}, errors.New("invalid_candidate_risks")
			}
			if !seen[risk] {
				risks = append(risks, risk)
				seen[risk] = true
			}
		}
		if len(candidates) > 0 && (event.SubjectIP != candidates[0].Event.SubjectIP || event.PeerIP != candidates[0].Event.PeerIP) {
			return RecordResult{}, errors.New("inconsistent_candidate_subject")
		}
		candidates = append(candidates, privateCandidate{c.Action, risks, event, channel.CollectorID})
	}
	var preventive *policy.Event
	if normalized.PolicyEvent != nil {
		action := "block_destination"
		switch normalized.PolicyEvent.Detector {
		case "external_attack":
			action = "block_source"
		case "lan_compromise", "lan_network_suspicion":
			action = "quarantine_host"
		}
		event, err := l.validateTemplate(*normalized.PolicyEvent, action, channel, e, now)
		if err != nil {
			return RecordResult{}, err
		}
		preventive = &event
	}
	identity, err := hash(struct {
		Evidence   eve.Evidence
		Candidates []privateCandidate
		Preventive *policy.Event
		Channel    eve.Channel
	}{e, candidates, preventive, channel})
	if err != nil {
		return RecordResult{}, errors.New("invalid_observation")
	}
	if previous, exists := l.evidence[e.EvidenceID]; exists {
		if previous.identity != identity {
			return RecordResult{}, errors.New("evidence_identity_conflict")
		}
		return RecordResult{Status: "duplicate", EvidenceID: e.EvidenceID}, nil
	}
	if len(l.evidence) >= maxEvidence {
		if preventive != nil {
			result := l.engine.Ingest(*preventive, policy.Channel{CollectorID: channel.CollectorID}, now, policy.Options{})
			return RecordResult{Status: "prevention_only", EvidenceID: e.EvidenceID, Prevention: &result}, nil
		}
		return RecordResult{}, errors.New("evidence_capacity_reached")
	}
	var prevention *policy.Result
	if preventive != nil {
		result := l.engine.Ingest(*preventive, policy.Channel{CollectorID: channel.CollectorID}, now, policy.Options{})
		prevention = &result
	}
	l.evidence[e.EvidenceID] = &evidenceEntry{e, candidates, identity, observed}
	l.order = append(l.order, e.EvidenceID)
	return RecordResult{Status: "recorded", EvidenceID: e.EvidenceID, Prevention: prevention}, nil
}

func (l *Ledger) alias(ip string) string {
	mac := hmac.New(sha256.New, l.aliasKey[:])
	_, _ = mac.Write([]byte(ip))
	return "ref-" + hex.EncodeToString(mac.Sum(nil))[:24]
}

func clonePacket(packet analysis.Packet) analysis.Packet {
	events := make([]analysis.Event, len(packet.Events))
	for i, event := range packet.Events {
		event.CandidateIDs = append([]string{}, event.CandidateIDs...)
		signal := event.Signal
		if signal.SignatureID != nil {
			value := *signal.SignatureID
			signal.SignatureID = &value
		}
		if signal.Severity != nil {
			value := *signal.Severity
			signal.Severity = &value
		}
		if signal.Occurrences != nil {
			value := *signal.Occurrences
			signal.Occurrences = &value
		}
		signal.SourcePort, signal.DestinationPort = clonePort(signal.SourcePort), clonePort(signal.DestinationPort)
		event.Signal = signal
		events[i] = event
	}
	packet.Events = events
	candidates := make([]analysis.Candidate, len(packet.Candidates))
	for i, candidate := range packet.Candidates {
		candidate.AllowedRisks = append([]string{}, candidate.AllowedRisks...)
		candidate.EvidenceIDs = append([]string{}, candidate.EvidenceIDs...)
		candidates[i] = candidate
	}
	packet.Candidates = candidates
	return packet
}

func packetDigest(packet analysis.Packet, state packetState) (string, error) {
	packet.Digest = ""
	return hash(struct {
		Body  analysis.Packet
		State packetState
	}{packet, state})
}

func (l *Ledger) CreatePacket(now time.Time) (analysis.Packet, error) {
	if l == nil || !validNow(now) {
		return analysis.Packet{}, errors.New("invalid_analysis_clock")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.tick(now)
	if len(l.packets) >= maxPackets {
		return analysis.Packet{}, errors.New("packet_capacity_reached")
	}
	ids := l.order
	if len(ids) > maxEvents {
		ids = ids[len(ids)-maxEvents:]
	}
	if len(ids) == 0 {
		return analysis.Packet{}, errors.New("invalid_packet_evidence")
	}
	var randomID [16]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		return analysis.Packet{}, errors.New("random_unavailable")
	}
	packet := analysis.Packet{SchemaVersion: 1, PacketID: "pkt-" + hex.EncodeToString(randomID[:]), CreatedAt: now.UTC().Format(time.RFC3339Nano), Events: []analysis.Event{}, Candidates: []analysis.Candidate{}}
	state := packetState{SourceRevision: l.sourceRevision, ContextIPs: []string{}, Evidence: []evidenceIdentity{}, Candidates: make(map[string]privateCandidate)}
	contextIPs := make(map[string]bool)
	expires := now.Add(packetTTL)
	for _, id := range ids {
		entry := l.evidence[id]
		e := entry.evidence
		if deadline := entry.observed.Add(l.maxEvidenceAge); deadline.Before(expires) {
			expires = deadline
		}
		subject, peer := e.SourceIP, e.DestinationIP
		if len(entry.candidates) > 0 {
			subject = entry.candidates[0].Event.SubjectIP
			peer = entry.candidates[0].Event.PeerIP
		}
		event := analysis.Event{EvidenceID: e.EvidenceID, Kind: e.Kind, SubjectRef: l.alias(subject), CandidateIDs: []string{}}
		if peer != "" {
			event.PeerRef = l.alias(peer)
		}
		occurrences := 1
		// Free text is retained only in the private evidence identity. A caller
		// cannot accidentally forward addresses, payload or credentials in Note.
		event.Signal = analysis.Signal{Protocol: e.Protocol, Note: "Normalized local evidence; raw text and payload omitted.", Occurrences: &occurrences}
		if e.SignatureID != "" {
			sid, _ := strconv.ParseUint(e.SignatureID, 10, 32)
			value := uint32(sid)
			event.Signal.SignatureID = &value
		}
		if e.Severity != 0 {
			value := e.Severity
			event.Signal.Severity = &value
		}
		if subject == e.SourceIP {
			event.Signal.SourcePort, event.Signal.DestinationPort = clonePort(e.SourcePort), clonePort(e.DestinationPort)
		} else {
			event.Signal.SourcePort, event.Signal.DestinationPort = clonePort(e.DestinationPort), clonePort(e.SourcePort)
		}
		for _, candidate := range entry.candidates {
			candidateHash, err := hash(struct {
				EvidenceID string
				Candidate  privateCandidate
			}{e.EvidenceID, candidate})
			if err != nil {
				return analysis.Packet{}, errors.New("invalid_candidate")
			}
			candidateID := "cand-" + candidateHash[:40]
			event.CandidateIDs = append(event.CandidateIDs, candidateID)
			packet.Candidates = append(packet.Candidates, analysis.Candidate{ID: candidateID, Action: candidate.Action, SubjectRef: event.SubjectRef, AllowedRisks: append([]string{}, candidate.AllowedRisks...), EvidenceIDs: []string{e.EvidenceID}})
			state.Candidates[candidateID] = candidate
			contextIPs[candidate.Event.SubjectIP] = true
			if candidate.Event.PeerIP != "" {
				contextIPs[candidate.Event.PeerIP] = true
			}
		}
		packet.Events = append(packet.Events, event)
		state.Evidence = append(state.Evidence, evidenceIdentity{e.EvidenceID, entry.identity})
	}
	if !now.Before(expires) {
		return analysis.Packet{}, errors.New("expired_packet_evidence")
	}
	for ip := range contextIPs {
		state.ContextIPs = append(state.ContextIPs, ip)
	}
	sort.Strings(state.ContextIPs)
	fingerprint, err := l.engine.ContextFingerprint(state.ContextIPs, now)
	if err != nil {
		return analysis.Packet{}, err
	}
	state.ContextFingerprint = fingerprint
	packet.ExpiresAt = expires.UTC().Format(time.RFC3339Nano)
	packet.Digest, err = packetDigest(packet, state)
	if err != nil {
		return analysis.Packet{}, errors.New("invalid_packet")
	}
	encoded, err := json.Marshal(packet)
	if err != nil || len(encoded) > maxContextBytes {
		return analysis.Packet{}, errors.New("packet_too_large")
	}
	if err := analysis.ValidatePacket(packet, now); err != nil {
		return analysis.Packet{}, err
	}
	l.packets[packet.PacketID] = &packetRecord{packet: packet, state: state, expires: expires}
	return clonePacket(packet), nil
}

func reject(reason string) ApplyResult {
	return ApplyResult{Status: "rejected", Reason: reason, Results: []policy.Result{}}
}

func (l *Ledger) ApplyDecision(data []byte, now time.Time) ApplyResult {
	if l == nil || !validNow(now) {
		return reject("invalid_analysis_clock")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.tick(now)
	if safejson.Validate(data, analysis.MaxResponseBytes) != nil {
		return reject("invalid_analysis_response")
	}
	// This envelope only selects a retained packet. Exact shape, duplicate-key,
	// UTF-8 and authorization checks all run before any policy mutation.
	var envelope struct {
		PacketID string `json:"packetId"`
	}
	if json.Unmarshal(data, &envelope) != nil || !identifier.MatchString(envelope.PacketID) {
		return reject("invalid_analysis_response")
	}
	record, exists := l.packets[envelope.PacketID]
	if !exists || !now.Before(record.expires) {
		return reject("unknown_or_expired_packet")
	}
	if record.consumed {
		return reject("analysis_replay")
	}
	decision, err := analysis.ValidateDecision(data, record.packet)
	if err != nil {
		return reject("invalid_analysis_response")
	}
	digest, err := packetDigest(record.packet, record.state)
	if err != nil || digest != record.packet.Digest || decision.PacketDigest != digest {
		return reject("context_digest_mismatch")
	}
	for _, identity := range record.state.Evidence {
		entry, exists := l.evidence[identity.ID]
		if !exists || entry.identity != identity.Identity {
			return reject("context_changed")
		}
	}
	admissions := make([]policy.Admission, 0, len(decision.Findings))
	for _, finding := range decision.Findings {
		if finding.Action == "observe" {
			continue
		}
		candidate, exists := record.state.Candidates[finding.CandidateID]
		if !exists {
			return reject("unauthorized_analysis_finding")
		}
		event := candidate.Event
		event.Risk = finding.Risk
		admissions = append(admissions, policy.Admission{Event: event, Channel: policy.Channel{CollectorID: candidate.CollectorID}, Options: policy.Options{OnlyActions: []string{candidate.Action}}})
	}
	// Engine locks context validation and all admissions into one transaction.
	// An empty batch still validates bindings, and cannot release existing rules.
	results, err := l.engine.ApplyBatch(admissions, now, record.state.ContextFingerprint, record.state.ContextIPs)
	if err != nil {
		record.consumed = true
		return reject(err.Error())
	}
	record.consumed = true
	if results == nil {
		results = []policy.Result{}
	}
	return ApplyResult{Status: "accepted", Classification: decision.Classification, Results: results, ApplicationStatus: "simulation_only"}
}
