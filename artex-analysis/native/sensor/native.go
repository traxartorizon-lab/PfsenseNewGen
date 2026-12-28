// SPDX-License-Identifier: AGPL-3.0-only
package sensor

import (
	"context"
	"errors"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/eve"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/localinput"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
	"sync"
	"time"
)

type verifiedSource struct {
	Source  Source
	Channel eve.Channel
	Path    string
}
type health struct {
	State    string
	At       time.Time
	Sources  []verifiedSource
	Bindings []policy.Binding
}
type Input struct {
	Data    []byte
	Channel eve.Channel
}
type Batch struct {
	Inputs       []Input
	Bindings     []policy.Binding
	State        string
	Epoch        uint64
	Changed      bool
	Overloaded   bool
	LastMetadata time.Time
	CheckedAt    time.Time
}
type Native struct {
	mu               sync.Mutex
	latest           health
	streams          map[string]*localinput.Stream
	fingerprint      string
	epoch            uint64
	lastMetadata     time.Time
	drops            uint64
	metadataBySource map[string]time.Time
	dropsBySource    map[string]uint64
	degradedUntil    time.Time
}

// OpenNative reads one fixed private configuration. Absence is disabled, not an
// implicit approval. Its bounded health worker never starts/reconfigures an IDS
// and never delays firewall reconciliation or the PF collector.
func OpenNative(ctx context.Context, engine *policy.Engine, cfg policy.Config, ifMap map[string]string, profiles []Profile, generation uint64) (*Native, *Processor) {
	n := &Native{latest: health{State: "sensor_disabled"}, streams: map[string]*localinput.Stream{}, metadataBySource: map[string]time.Time{}, dropsBySource: map[string]uint64{}}
	data, err := readSettings()
	if err != nil {
		if !errors.Is(err, ErrDisabled) {
			n.latest.State = "sensor_activation_gate_not_passed"
		}
		return n, nil
	}
	settings, err := ParseSettings(data, time.Now().UTC())
	if err != nil {
		if !errors.Is(err, ErrDisabled) {
			n.latest.State = "sensor_activation_gate_not_passed"
		}
		return n, nil
	}
	rules, err := SourceConfig(settings, cfg, ifMap, profiles)
	if err != nil {
		n.latest.State = "sensor_native_configuration_not_approved"
		return n, nil
	}
	processor, err := New(engine, rules, "sensor-"+digest(settings), generation)
	if err != nil {
		n.latest.State = "sensor_policy_unavailable"
		return n, nil
	}
	n.latest.State = "sensor_check_pending"
	go func() {
		timer := time.NewTicker(5 * time.Second)
		defer timer.Stop()
		for {
			checkCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
			h := checkNative(checkCtx, settings, digest(string(data)))
			cancel()
			n.mu.Lock()
			n.latest = h
			n.mu.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
		}
	}()
	return n, processor
}
func (n *Native) Close() {
	for _, s := range n.streams {
		s.Close()
	}
	n.streams = map[string]*localinput.Stream{}
}
func (n *Native) Poll(now time.Time) Batch {
	n.mu.Lock()
	h := n.latest
	n.mu.Unlock()
	b := Batch{State: h.State, Bindings: h.Bindings, Epoch: n.epoch, LastMetadata: n.lastMetadata, CheckedAt: h.At}
	if h.State == "sensor_checked" && now.Sub(h.At) > 8*time.Second {
		b.State = "sensor_health_stale"
	}
	fingerprint := digest([]any{b.State, h.Sources})
	if fingerprint != n.fingerprint {
		n.Close()
		n.epoch++
		n.fingerprint = fingerprint
		n.lastMetadata = time.Time{}
		n.metadataBySource = map[string]time.Time{}
		n.dropsBySource = map[string]uint64{}
		b.Changed = true
		b.Epoch = n.epoch
		n.degradedUntil = now.Add(10 * time.Second)
	}
	if b.State != "sensor_checked" {
		b.Bindings = nil
		return b
	}
	for _, src := range h.Sources {
		key := channelKey(src.Channel, src.Path)
		stream := n.streams[key]
		if stream == nil {
			var err error
			stream, err = localinput.OpenStream(src.Path)
			if err != nil {
				b.State = "sensor_source_untrusted"
				b.Bindings = nil
				return b
			}
			n.streams[key] = stream
		}
		records, backlog, err := stream.Poll()
		if err != nil {
			n.Close()
			n.metadataBySource = map[string]time.Time{}
			n.lastMetadata = time.Time{}
			n.epoch++
			b.Epoch = n.epoch
			b.Changed = true
			b.State = "sensor_rotation_or_source_changed"
			b.Bindings = nil
			n.degradedUntil = now.Add(30 * time.Second)
			return b
		}
		if backlog {
			n.degradedUntil = now.Add(30 * time.Second)
		}
		for _, raw := range records {
			m, err := eve.ParseMetadata(raw, now)
			if err != nil {
				n.degradedUntil = now.Add(30 * time.Second)
				continue
			}
			if m.Kind == "stats" {
				n.metadataBySource[key] = m.ObservedAt
				if m.CaptureDrops > n.dropsBySource[key] {
					n.degradedUntil = now.Add(30 * time.Second)
				}
				n.dropsBySource[key] = m.CaptureDrops
			}
			b.Inputs = append(b.Inputs, Input{raw, src.Channel})
		}
	}
	n.lastMetadata = time.Time{}
	for _, src := range h.Sources {
		at := n.metadataBySource[channelKey(src.Channel, src.Path)]
		if at.IsZero() {
			n.lastMetadata = time.Time{}
			break
		}
		if n.lastMetadata.IsZero() || at.Before(n.lastMetadata) {
			n.lastMetadata = at
		}
	}
	b.LastMetadata = n.lastMetadata
	b.Overloaded = now.Before(n.degradedUntil)
	if n.lastMetadata.IsZero() || now.Sub(n.lastMetadata) > 30*time.Second {
		b.State = "sensor_metadata_stale"
	} else {
		b.State = "sensor_ready"
	}
	return b
}
