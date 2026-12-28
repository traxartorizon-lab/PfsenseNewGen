// SPDX-License-Identifier: AGPL-3.0-only
// Package sensor connects authenticated local producers to the existing EVE,
// evidence ledger and constrained policy engine. It never starts an IDS.
package sensor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	analysis "github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/eve"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/ledger"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

const CollectorID = "suricata-local"

type Effect struct {
	Block           policy.Block
	Risk, Interface string
	At              time.Time
	Binding         *policy.Binding
}
type observation struct {
	result  eve.Result
	channel eve.Channel
	at      time.Time
}
type pending struct {
	raw     []byte
	channel eve.Channel
	at      time.Time
	id      string
}
type Processor struct {
	mu            sync.Mutex
	engine        *policy.Engine
	normalizer    *eve.Normalizer
	ledger        *ledger.Ledger
	flows         map[string]eve.Flow
	pending       []pending
	observed      map[string]observation
	suspects      map[string]observation
	bindings      map[string]policy.Binding
	generation    uint64
	analysisReady bool
}

func PolicyConfig(cfg policy.Config) policy.Config {
	data, _ := json.Marshal(cfg)
	var out policy.Config
	_ = json.Unmarshal(data, &out)
	out.Collectors[CollectorID] = []string{"external_attack", "suspicious_destination", "lan_network_suspicion"}
	return out
}
func New(engine *policy.Engine, cfg eve.Config, revision string, generation uint64) (*Processor, error) {
	n, err := eve.New(cfg)
	if err != nil {
		return nil, err
	}
	l, err := ledger.New(engine, revision)
	if err != nil {
		return nil, err
	}
	return &Processor{engine: engine, normalizer: n, ledger: l, flows: map[string]eve.Flow{}, observed: map[string]observation{}, suspects: map[string]observation{}, bindings: map[string]policy.Binding{}, generation: generation}, nil
}
func digest(v any) string {
	b, _ := json.Marshal(v)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
func channelKey(c eve.Channel, id string) string {
	return c.CollectorID + "/" + c.SensorBootID + "/" + c.InterfaceID + "/" + id
}
func (p *Processor) prune(now time.Time) {
	for id, o := range p.observed {
		if now.Sub(o.at) > 120*time.Second {
			delete(p.observed, id)
		}
	}
	for id, o := range p.suspects {
		if now.Sub(o.at) > 120*time.Second {
			delete(p.suspects, id)
		}
	}
	for id, f := range p.flows {
		if now.Sub(f.ObservedAt) > 120*time.Second {
			delete(p.flows, id)
		}
	}
	kept := p.pending[:0]
	for _, v := range p.pending {
		if now.Sub(v.at) <= 30*time.Second {
			kept = append(kept, v)
		}
	}
	p.pending = kept
}

// Bindings come only from the checked native DHCP source. A renewal, removal or
// address reassignment changes context and invalidates outstanding AI packets.
func (p *Processor) UpdateBindings(input []policy.Binding, now time.Time) ([]policy.Binding, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(input) > 2048 {
		return nil, errors.New("binding_capacity")
	}
	next := map[string]policy.Binding{}
	changes := []policy.Binding{}
	generation := p.generation
	for _, b := range input {
		a, err := netip.ParseAddr(b.IP)
		until, e := time.Parse(time.RFC3339Nano, b.ValidUntil)
		if err != nil || e != nil || !a.Is4() || !until.After(now) || next[b.IP].IP != "" {
			return nil, errors.New("invalid_binding_snapshot")
		}
		if old, ok := p.bindings[b.IP]; ok && old.AssetID == b.AssetID && old.BindingID == b.BindingID && old.ValidUntil == b.ValidUntil && old.ValidFrom == b.ValidFrom {
			b.Generation = old.Generation
		} else {
			generation++
			b.Generation = generation
		}
		changes = append(changes, b)
		next[b.IP] = b
	}
	for ip, b := range p.bindings {
		if _, ok := next[ip]; !ok {
			generation++
			b.Generation = generation
			b.ValidUntil = now.Format(time.RFC3339Nano)
			changes = append(changes, b)
		}
	}
	active := make([]policy.Binding, 0, len(next))
	for _, b := range next {
		active = append(active, b)
	}
	if err := p.engine.ReplaceAssetBindings(active); err != nil {
		return nil, err
	}
	p.bindings = next
	p.generation = generation
	out := make([]policy.Binding, 0, len(next))
	for _, b := range next {
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP < out[j].IP })
	return out, nil
}
func (p *Processor) Feed(raw []byte, ch eve.Channel, now time.Time) ([]Effect, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prune(now)
	meta, err := eve.ParseMetadata(raw, now)
	if err != nil {
		return nil, err
	}
	if meta.Kind == "stats" {
		return nil, nil
	}
	if meta.Flow != nil {
		key := channelKey(ch, meta.Flow.ID)
		if _, ok := p.flows[key]; !ok && len(p.flows) >= 128 {
			return nil, errors.New("flow_capacity")
		}
		p.flows[key] = *meta.Flow
		work := p.pending
		p.pending = nil
		out := []Effect{}
		for i, v := range work {
			if channelKey(v.channel, v.id) == key {
				effects, e := p.alert(v.raw, v.channel, *meta.Flow, now)
				out = append(out, effects...)
				if e != nil {
					p.pending = append(p.pending, work[i+1:]...)
					return out, e
				}
			} else {
				p.pending = append(p.pending, v)
			}
		}
		return out, nil
	}
	if meta.Kind != "alert" {
		return nil, nil
	}
	raw, flowID, err := eve.SanitizeAlert(raw)
	if err != nil {
		return nil, err
	}
	if f, ok := p.flows[channelKey(ch, flowID)]; ok {
		return p.alert(raw, ch, f, now)
	}
	if len(p.pending) >= 16 {
		return nil, errors.New("pending_alert_capacity")
	}
	p.pending = append(p.pending, pending{append([]byte(nil), raw...), ch, now, flowID})
	return nil, nil
}
func (p *Processor) alert(raw []byte, ch eve.Channel, f eve.Flow, now time.Time) ([]Effect, error) {
	r := p.normalizer.NormalizeWithFlow(raw, ch, f, now)
	if r.Evidence == nil {
		return nil, fmt.Errorf("sensor_record_rejected:%s", r.Reason)
	}
	source, _ := netip.ParseAddr(r.Evidence.SourceIP)
	dest, _ := netip.ParseAddr(r.Evidence.DestinationIP)
	if !source.Is4() || !dest.Is4() {
		return nil, errors.New("ipv6_sensor_decisions_suspended")
	}
	if len(p.observed) >= 128 {
		if _, ok := p.observed[r.Evidence.EvidenceID]; !ok {
			return nil, errors.New("sensor_evidence_capacity")
		}
	}
	at, err := time.Parse(time.RFC3339Nano, r.Evidence.ObservedAt)
	if err != nil {
		return nil, err
	}
	p.observed[r.Evidence.EvidenceID] = observation{r, ch, at}
	recorded, err := p.ledger.Record(r, ch, now)
	if err != nil {
		return nil, err
	}
	if recorded.Status == "recorded" && len(r.AnalysisCandidates) > 0 {
		p.analysisReady = true
	}
	out := p.effects(recorded.Prevention, r, ch, at)
	if r.NetworkSuspect == nil {
		return out, nil
	}
	event := *r.NetworkSuspect
	b, ok := p.bindings[event.SubjectIP]
	until, _ := time.Parse(time.RFC3339Nano, b.ValidUntil)
	from, fromErr := time.Parse(time.RFC3339Nano, b.ValidFrom)
	if !ok || !until.After(now) || fromErr != nil || at.Before(from) {
		return out, nil
	}
	key := channelKey(ch, b.BindingID+"/"+event.SubjectIP)
	previous, exists := p.suspects[key]
	if !exists {
		if len(p.suspects) >= 128 {
			return out, errors.New("sensor_correlation_capacity")
		}
		p.suspects[key] = observation{r, ch, at}
		return out, nil
	}
	if previous.result.Evidence.SignatureID == r.Evidence.SignatureID || previous.result.Evidence.EvidenceID == r.Evidence.EvidenceID {
		return out, nil
	}
	ids := []string{previous.result.Evidence.EvidenceID, r.Evidence.EvidenceID}
	sort.Strings(ids)
	evidence := *r.Evidence
	evidence.EvidenceID = "network-" + digest([]any{ids, b.BindingID})
	evidence.ID = evidence.EvidenceID
	evidence.Note = "Two approved network signatures correlated to a current DHCP lease; network suspicion, no endpoint compromise or payload assertion."
	event.ID = "event-" + evidence.EvidenceID
	event.EvidenceID = evidence.EvidenceID
	event.Attribution = "correlated_network_binding"
	event.AssetID = b.AssetID
	event.BindingID = b.BindingID
	joined := eve.Result{Status: "eligible", Evidence: &evidence, PolicyEvent: &event, AnalysisCandidates: []eve.Candidate{{Action: "quarantine_host", AllowedRisks: []string{event.Risk}, PolicyEvent: event}}}
	if _, ok := p.observed[evidence.EvidenceID]; !ok && len(p.observed) >= 128 {
		return out, errors.New("sensor_evidence_capacity")
	}
	result, err := p.ledger.Record(joined, ch, now)
	if err != nil {
		return out, err
	}
	p.observed[evidence.EvidenceID] = observation{joined, ch, at}
	return append(out, p.effects(result.Prevention, joined, ch, at)...), nil
}
func (p *Processor) effects(r *policy.Result, normalized eve.Result, ch eve.Channel, at time.Time) []Effect {
	out := []Effect{}
	if r == nil {
		return out
	}
	risk := "suspected"
	if normalized.PolicyEvent != nil {
		risk = normalized.PolicyEvent.Risk
	}
	for _, block := range r.Actions {
		var binding *policy.Binding
		if b, ok := p.bindings[block.IP]; ok {
			copy := b
			binding = &copy
		}
		out = append(out, Effect{block, risk, ch.InterfaceID, at, binding})
	}
	return out
}

type AnalysisTicket struct {
	book     *ledger.Ledger
	data     []byte
	decision analysis.Decision
}

func (p *Processor) NeedsAnalysis() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.analysisReady }
func (p *Processor) RequestAnalysis(ctx context.Context, a *analysis.Analyzer, now time.Time) (AnalysisTicket, error) {
	if a == nil {
		return AnalysisTicket{}, errors.New("analysis_not_configured")
	}
	p.mu.Lock()
	book := p.ledger
	p.analysisReady = false
	packet, err := book.CreatePacket(now)
	p.mu.Unlock()
	if err != nil {
		return AnalysisTicket{}, err
	}
	decision, err := a.Analyze(ctx, packet)
	if err != nil {
		return AnalysisTicket{}, err
	}
	data, err := json.Marshal(decision)
	if err != nil {
		return AnalysisTicket{}, err
	}
	return AnalysisTicket{book, data, decision}, nil
}
func (p *Processor) ApplyAnalysis(ticket AnalysisTicket, now time.Time) ([]Effect, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ledger != ticket.book {
		return nil, errors.New("sensor_source_changed")
	}
	decision := ticket.decision
	applied := p.ledger.ApplyDecision(ticket.data, now)
	if applied.Status != "accepted" {
		return nil, errors.New("sensor_analysis_context_rejected")
	}
	out := []Effect{}
	for _, r := range applied.Results {
		for _, block := range r.Actions {
			o, ok := p.observed[block.EvidenceID]
			if !ok {
				return nil, errors.New("sensor_analysis_evidence_expired")
			}
			risk := "suspected"
			for _, f := range decision.Findings {
				for _, id := range f.EvidenceIDs {
					if id == block.EvidenceID {
						risk = f.Risk
					}
				}
			}
			out = append(out, p.effects(&policy.Result{Actions: []policy.Block{block}}, o.result, o.channel, o.at)...)
			out[len(out)-1].Risk = risk
		}
	}
	return out, nil
}
func (p *Processor) ResetSource(revision string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	book, err := ledger.New(p.engine, revision)
	if err != nil {
		return err
	}
	p.ledger = book
	p.flows = map[string]eve.Flow{}
	p.pending = nil
	p.observed = map[string]observation{}
	p.suspects = map[string]observation{}
	p.analysisReady = false
	return nil
}
func (p *Processor) FlowSnapshot() []eve.Flow {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := []eve.Flow{}
	for _, f := range p.flows {
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

type FlowView struct {
	Flow           eve.Flow `json:"flow"`
	Interface      string   `json:"interface"`
	AssetID        string   `json:"assetId,omitempty"`
	BindingID      string   `json:"bindingId,omitempty"`
	TupleOrigin    string   `json:"tupleOrigin"`
	NATTranslation string   `json:"natTranslation"`
}

func (p *Processor) FlowViews() []FlowView {
	p.mu.Lock()
	defer p.mu.Unlock()
	keys := []string{}
	for key := range p.flows {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := []FlowView{}
	for _, key := range keys {
		if len(out) >= 32 {
			break
		}
		f := p.flows[key]
		if f.SourcePort != nil {
			copy := *f.SourcePort
			f.SourcePort = &copy
		}
		if f.DestinationPort != nil {
			copy := *f.DestinationPort
			f.DestinationPort = &copy
		}
		parts := strings.Split(key, "/")
		view := FlowView{Flow: f, Interface: parts[2], TupleOrigin: "sensor_wire_client_server", NATTranslation: "not_observed"}
		if b, ok := p.bindings[f.SourceIP]; ok {
			from, fromErr := time.Parse(time.RFC3339Nano, b.ValidFrom)
			until, untilErr := time.Parse(time.RFC3339Nano, b.ValidUntil)
			// A cached observation cannot acquire a newer holder of the same
			// address. Unknown/out-of-interval bindings leave facts unattributed.
			if fromErr == nil && untilErr == nil && !f.ObservedAt.Before(from) && f.ObservedAt.Before(until) {
				view.AssetID = b.AssetID
				view.BindingID = b.BindingID
			}
		}
		out = append(out, view)
	}
	return out
}
