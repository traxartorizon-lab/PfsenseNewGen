// SPDX-License-Identifier: AGPL-3.0-only
package analysis

import (
	"context"
	"encoding/json"
	"math"
	"sync"
	"time"
)

// Host-reserved signals are assigned by the trusted behavioral collector, not
// copied from packet payloads or model text. Counts retain their stated unit.
const (
	SignalPortDiversity uint32 = 4000001 // distinct destination ports / window
	SignalAttemptBurst  uint32 = 4000002 // denied attempts / window
	SignalKnownC2       uint32 = 4000003 // locally matched, reviewed IOC observations
	SignalUploadAnomaly uint32 = 4000004 // learned upload z-score, multiplied by1000
)

type moments struct {
	N        uint64
	Mean, M2 float64
}

func (m *moments) learn(x float64) {
	if m.N >= 10000 {
		m.N = 5000
		m.M2 *= 0.5
	}
	m.N++
	delta := x - m.Mean
	m.Mean += delta / float64(m.N)
	m.M2 += delta * (x - m.Mean)
}

// StatisticalProvider is a small online anomaly classifier, not a language
// model or a fixture. It has no tools, files, sockets or firewall capability.
// The ARTEX-derived analyzer still validates the complete response and scope.
type StatisticalProvider struct {
	mu     sync.Mutex
	groups map[uint32]moments
	now    func() time.Time
}

func NewStatisticalProvider() *StatisticalProvider {
	return &StatisticalProvider{groups: make(map[uint32]moments, 4), now: time.Now}
}

// LearnNormal is a local collector channel, not a model/API response. It learns
// only numeric sub-threshold samples and cannot modify policy or release rules.
func (p *StatisticalProvider) LearnNormal(signal Signal) bool {
	if p == nil || signal.SignatureID == nil || signal.Occurrences == nil {
		return false
	}
	id, n := *signal.SignatureID, *signal.Occurrences
	if id != SignalPortDiversity && id != SignalAttemptBurst || n < 1 || id == SignalPortDiversity && n >= 5 || id == SignalAttemptBurst && n >= 60 {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.score(signal) == 0
}

func (p *StatisticalProvider) score(signal Signal) int {
	if signal.SignatureID == nil || signal.Occurrences == nil {
		return 0
	}
	id, n := *signal.SignatureID, *signal.Occurrences
	var threshold, high int
	switch id {
	case SignalPortDiversity:
		threshold, high = 5, 12
	case SignalAttemptBurst:
		threshold, high = 60, 150
	case SignalKnownC2:
		threshold, high = 1, 2
	case SignalUploadAnomaly:
		threshold, high = 6000, 9000
	default:
		return 0
	}
	model := p.groups[id]
	adaptive := float64(threshold)
	if model.N >= 20 && id != SignalKnownC2 && id != SignalUploadAnomaly {
		sigma := math.Sqrt(math.Max(0, model.M2/float64(model.N-1)))
		// Keep a hard upper threshold: an attacker cannot train the baseline
		// to suppress the deterministic high-suspicion limit.
		adaptive = math.Min(float64(high), math.Max(float64(threshold), model.Mean+4*sigma))
	}
	score := 0
	if n >= high {
		score = 2
	} else if float64(n) >= adaptive {
		score = 1
	}
	if score == 0 {
		model.learn(float64(n))
		p.groups[id] = model
	}
	return score
}

func (p *StatisticalProvider) Complete(ctx context.Context, request CompletionRequest) (CompletionResponse, error) {
	if p == nil || len(request.Tools) != 0 || len(request.Messages) != 1 || request.Messages[0].Role != "user" || len(request.Messages[0].Content) != 1 || request.Messages[0].Content[0].Type != "text" {
		return CompletionResponse{}, ErrProviderProtocol
	}
	if err := ctx.Err(); err != nil {
		return CompletionResponse{}, err
	}
	var packet Packet
	if strictJSON([]byte(request.Messages[0].Text()), &packet, MaxPacketBytes) != nil || ValidatePacket(packet, p.now()) != nil {
		return CompletionResponse{}, ErrInvalidPacket
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	scores := make(map[string]int, len(packet.Events))
	for _, event := range packet.Events {
		scores[event.EvidenceID] = p.score(event.Signal)
	}
	decision := Decision{SchemaVersion: 1, PacketID: packet.PacketID, PacketDigest: packet.Digest, Classification: "insufficient_evidence", Findings: []Finding{}, Summary: "Modelo estatistico local: frequencias aprendidas e limites de seguranca; sem LLM ou servico externo."}
	for _, candidate := range packet.Candidates {
		score := 0
		ids := []string{}
		for _, id := range candidate.EvidenceIDs {
			if scores[id] > 0 {
				ids = append(ids, id)
				score = max(score, scores[id])
			}
		}
		if score == 0 {
			continue
		}
		risk := ""
		for _, allowed := range candidate.AllowedRisks {
			if allowed == "suspected" {
				risk = allowed
			}
			if score >= 2 && allowed == "high" {
				risk = allowed
				break
			}
		}
		if risk == "" {
			continue
		}
		decision.Classification = "suspicious"
		decision.Findings = append(decision.Findings, Finding{EvidenceIDs: ids, CandidateID: candidate.ID, Action: candidate.Action, Risk: risk, Reason: "Anomalia quantitativa em sinal atribuido pelo coletor local; exige validacao atual da politica."})
	}
	payload, err := json.Marshal(decision)
	if err != nil {
		return CompletionResponse{}, ErrProviderProtocol
	}
	return CompletionResponse{Message: Message{Role: "assistant", Content: []ContentBlock{{Type: "text", Text: string(payload)}}}, StopReason: "stop"}, nil
}
