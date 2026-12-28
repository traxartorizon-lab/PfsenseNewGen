// SPDX-License-Identifier: AGPL-3.0-only
package behavior

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	analysis "github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
	"sync/atomic"
	"time"
)

// Detector binds trusted quantitative metadata to one private policy candidate.
// It exposes neither addresses nor action authority to the analytical provider.
// Only the internal collector can call it; operator JSON is never a Signal.
type Detector struct {
	engine     *policy.Engine
	analyzer   *analysis.Analyzer
	interfaces map[string]string
	key        [32]byte
	sequence   atomic.Uint64
}

func NewDetector(engine *policy.Engine, analyzer *analysis.Analyzer, wanInterfaces map[string]string) (*Detector, error) {
	if engine == nil || len(wanInterfaces) == 0 || len(wanInterfaces) > 16 {
		return nil, ErrRecord
	}
	d := &Detector{engine: engine, analyzer: analyzer, interfaces: make(map[string]string)}
	for real, logical := range wanInterfaces {
		if !iface.MatchString(real) || !iface.MatchString(logical) {
			return nil, ErrRecord
		}
		d.interfaces[real] = logical
	}
	if _, err := rand.Read(d.key[:]); err != nil {
		return nil, err
	}
	return d, nil
}
func (d *Detector) token(data []byte) string {
	mac := hmac.New(sha256.New, d.key[:])
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}
func (d *Detector) Probe(ctx context.Context, s Signal) ([]policy.Block, string, error) {
	if d.analyzer == nil {
		return nil, "", analysis.ErrProviderUnavailable
	}
	return d.probe(ctx, s, false)
}

// ProbeLocal admits only the explicitly approved high-threshold denied-packet
// rules. It is independent of ARTEX and never broadens to destination or LAN.
func (d *Detector) ProbeLocal(s Signal) ([]policy.Block, string, error) {
	if !(s.SignatureID == analysis.SignalPortDiversity && s.Count >= 12 || s.SignatureID == analysis.SignalAttemptBurst && s.Count >= 150) {
		return nil, "", nil
	}
	return d.probe(context.Background(), s, true)
}

func (d *Detector) probe(ctx context.Context, s Signal, local bool) ([]policy.Block, string, error) {
	now := time.Now().UTC()
	logical, ok := d.interfaces[s.Interface]
	if !ok || !s.Source.Is4() || s.Source.Is4In6() || s.ObservedAt.Before(now.Add(-5*time.Second)) || s.ObservedAt.After(now.Add(time.Second)) || d.sequence.Load() >= policy.MaxSafeInteger {
		return nil, "", ErrRecord
	}
	if s.SignatureID != analysis.SignalPortDiversity && s.SignatureID != analysis.SignalAttemptBurst || s.Count < 1 || s.Count > 1000000 {
		return nil, "", ErrRecord
	}
	sequence := d.sequence.Add(1)
	if sequence > policy.MaxSafeInteger {
		return nil, "", ErrRecord
	}
	// The same trusted observation retains its ID: replay cannot defeat an
	// operator's temporary release by merely calling the adapter again.
	raw, _ := json.Marshal(s)
	evidenceID := "pf-" + d.token(raw)
	subjectRef := "host-" + d.token([]byte(s.Source.String()))
	event := policy.Event{ID: evidenceID, EvidenceID: evidenceID, ObservedAt: s.ObservedAt.Format(time.RFC3339Nano), Detector: "external_probe", Risk: "suspected", SubjectIP: s.Source.String(), Interface: logical, Attribution: "observed_packet"}
	if local {
		event.Risk = "high"
		event.EvidenceID = "local-" + evidenceID
		event.ID = event.EvidenceID
	}
	channel := policy.Channel{CollectorID: "pf-local"}
	if err := d.engine.ValidateCandidate(event, channel, "block_source", now); err != nil {
		return nil, "", err
	}
	ips := []string{s.Source.String()}
	fingerprint, err := d.engine.ContextFingerprint(ips, now)
	if err != nil {
		return nil, "", err
	}
	digest := d.token(append(raw, []byte(fingerprint)...))
	packet := analysis.Packet{SchemaVersion: 1, PacketID: evidenceID, Digest: digest, CreatedAt: now.Format(time.RFC3339Nano), ExpiresAt: now.Add(30 * time.Second).Format(time.RFC3339Nano),
		Events:     []analysis.Event{{EvidenceID: evidenceID, Kind: "denied_probe_metadata", SubjectRef: subjectRef, Signal: analysis.Signal{SignatureID: &s.SignatureID, Occurrences: &s.Count}, CandidateIDs: []string{"source-only"}}},
		Candidates: []analysis.Candidate{{ID: "source-only", Action: "block_source", SubjectRef: subjectRef, AllowedRisks: []string{"suspected", "high"}, EvidenceIDs: []string{evidenceID}}}}
	if !local {
		decision, err := d.analyzer.Analyze(ctx, packet)
		if err != nil {
			return nil, "", err
		}
		if len(decision.Findings) == 0 {
			return nil, "", nil
		}
		if len(decision.Findings) != 1 {
			return nil, "", ErrRecord
		}
		event.Risk = decision.Findings[0].Risk
	}
	results, err := d.engine.ApplyBatch([]policy.Admission{{Event: event, Channel: channel, Options: policy.Options{OnlyActions: []string{"block_source"}}}}, time.Now().UTC(), fingerprint, ips)
	if err != nil {
		return nil, "", err
	}
	blocks := []policy.Block{}
	for _, r := range results {
		if r.Status == "rejected" {
			return nil, "", ErrRecord
		}
		blocks = append(blocks, r.Actions...)
	}
	return blocks, event.Risk, nil
}
