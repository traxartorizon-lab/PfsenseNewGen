// SPDX-License-Identifier: AGPL-3.0-only
package noc

import (
	"fmt"
	analysis "github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/sensor"
	"strings"
	"time"
)

func clone(s State) State {
	s.Blocks = append([]Block{}, s.Blocks...)
	s.Exceptions = append([]Exception{}, s.Exceptions...)
	s.Audit = append([]Audit{}, s.Audit...)
	s.Replay = append([]Replay{}, s.Replay...)
	s.Pending = append([]Transaction{}, s.Pending...)
	return s
}

// New does not touch the backend. Previously applied entries are deliberately
// unconfirmed until Tick durably journals and verifies their current intent.
func New(initial State, backend Backend, store Store) (*Controller, error) {
	return NewForMode(initial, backend, store, "synthetic_lab")
}

func NewForMode(initial State, backend Backend, store Store, mode string) (*Controller, error) {
	if mode != "synthetic_lab" && mode != "defense" {
		return nil, ErrState
	}
	if backend == nil || store == nil {
		return nil, ErrState
	}
	// Persist evidence provenance. Old laboratory journals must never become
	// live detections merely because a new service selects defense mode.
	if initial.Mode == "" {
		if mode == "defense" && (initial.Sequence != 0 || len(initial.Blocks)+len(initial.Exceptions)+len(initial.Audit)+len(initial.Replay)+len(initial.Pending) != 0) {
			return nil, ErrState
		}
		initial.Mode = mode
	}
	if initial.Mode != mode {
		return nil, ErrState
	}
	if initial.Version == 0 && initial.Sequence == 0 && initial.LastNow.IsZero() && len(initial.Blocks) == 0 && len(initial.Exceptions) == 0 && len(initial.Audit) == 0 && len(initial.Replay) == 0 && len(initial.Pending) == 0 {
		initial.Version = 1
	}
	if validateState(initial) != nil {
		return nil, ErrState
	}
	s := clone(initial)
	for i := range s.Blocks {
		s.Blocks[i].Confirmed = false
		s.Blocks[i].Status = "pending"
	}
	return &Controller{state: s, backend: backend, store: store, healthy: len(s.Blocks) == 0, clock: s.LastNow, mode: mode}, nil
}

func (c *Controller) checkNow(now time.Time) error {
	if !validTime(now) {
		return ErrClock
	}
	if !c.clock.IsZero() && now.Before(c.clock) {
		return ErrClock
	}
	return nil
}

func indexBlock(s State, id string) int {
	for i := range s.Blocks {
		if s.Blocks[i].ID == id {
			return i
		}
	}
	return -1
}

func indexPending(s State, id string) int {
	for i := range s.Pending {
		if s.Pending[i].BlockID == id {
			return i
		}
	}
	return -1
}

// Reclaim only an already confirmed, expired and absent effect. Permanent
// exceptions and uncertain effects are pinned. The NOC keeps bounded recent
// history; removing a record also removes its bounded audit references.
func reclaimExpired(s State, now time.Time) (State, bool) {
	chosen := -1
	for i, b := range s.Blocks {
		if b.Confirmed && !b.Desired && !b.LastApplied && b.Status == "expired" && !b.ExpiresAt.After(now) && indexPending(s, b.ID) < 0 && !hasException(s, b) && (chosen < 0 || b.ExpiresAt.Before(s.Blocks[chosen].ExpiresAt)) {
			chosen = i
		}
	}
	if chosen < 0 {
		return s, false
	}
	result := clone(s)
	id := result.Blocks[chosen].ID
	result.Blocks = append(result.Blocks[:chosen], result.Blocks[chosen+1:]...)
	kept := result.Audit[:0]
	for _, a := range result.Audit {
		if a.BlockID != id {
			kept = append(kept, a)
		}
	}
	result.Audit = kept
	return result, true
}

func hasException(s State, b Block) bool {
	for _, e := range s.Exceptions {
		if e.BlockID != b.ID || e.Action != b.Action || e.IP != b.IP || e.Interface != b.Interface {
			continue
		}
		if b.Action == "quarantine_host" && (e.AssetID != b.AssetID || e.BindingID != b.BindingID || e.Generation != b.Generation) {
			continue
		}
		return true
	}
	return false
}

func desired(s State, b Block, now time.Time) (bool, string) {
	if b.Action == "quarantine_host" && b.BindingInvalidated {
		return false, "expired"
	}
	if !now.Before(b.ExpiresAt) {
		return false, "expired"
	}
	if hasException(s, b) {
		return false, "exception"
	}
	if now.Before(b.ReleasedUntil) {
		return false, "released"
	}
	return true, "blocked"
}

func updateAudit(s *State, id, result string) {
	for i := range s.Audit {
		if s.Audit[i].ID == id {
			s.Audit[i].Result = result
			return
		}
	}
}

func trimAudit(s *State) {
	for len(s.Audit) > MaxAudit {
		protected := map[string]bool{}
		for _, p := range s.Pending {
			protected[p.AuditID] = true
		}
		for i, a := range s.Audit {
			if !protected[a.ID] {
				s.Audit = append(s.Audit[:i], s.Audit[i+1:]...)
				break
			}
		}
	}
}

// begin writes intent and its audit before any backend call. A failed initial
// write leaves the previous durable state and every backend untouched.
func (c *Controller) begin(s State, i int, status, action, operator, reason string, now time.Time) error {
	if s.Sequence >= MaxRevision {
		return ErrCapacity
	}
	c.clock = now.UTC()
	s.Sequence++
	s.LastNow = now.UTC()
	b := &s.Blocks[i]
	b.Revision = s.Sequence
	b.Desired = status == "blocked"
	b.Confirmed = false
	b.Status = "pending"
	b.Reason = reason
	id := digest(fmt.Sprintf("%d\x00%s\x00%s", s.Sequence, b.ID, action))
	if p := indexPending(s, b.ID); p >= 0 {
		updateAudit(&s, s.Pending[p].AuditID, "failed")
		s.Pending = append(s.Pending[:p], s.Pending[p+1:]...)
	}
	s.Audit = append(s.Audit, Audit{ID: id, At: now.UTC(), Operator: operator, Action: action, BlockID: b.ID, Reason: reason, Result: "pending"})
	s.Pending = append(s.Pending, Transaction{BlockID: b.ID, Desired: b.Desired, FinalStatus: status, AuditID: id})
	trimAudit(&s)
	if c.store.Save(clone(s)) != nil {
		c.healthy = false
		return ErrStore
	}
	c.state = s
	return c.confirm(i)
}

// confirm retains the journal on either a backend error or a failed final
// persistence write. No caller sees "blocked"/"released" from an uncertain
// operation. Repeating a pending Set is safe by the backend's idempotent contract.
func (c *Controller) confirm(i int) error {
	b := c.state.Blocks[i]
	pIndex := indexPending(c.state, b.ID)
	if pIndex < 0 {
		c.healthy = false
		return ErrState
	}
	p := c.state.Pending[pIndex]
	if c.backend.Set(b, p.Desired) != nil {
		failed := clone(c.state)
		failed.Blocks[i].Status = "failed"
		failed.Blocks[i].Confirmed = false
		updateAudit(&failed, p.AuditID, "failed")
		c.healthy = false
		if c.store.Save(clone(failed)) != nil {
			return ErrStore
		}
		c.state = failed
		return ErrBackend
	}
	done := clone(c.state)
	done.Blocks[i].LastApplied = p.Desired
	done.Blocks[i].Confirmed = true
	done.Blocks[i].Status = p.FinalStatus
	done.Pending = append(done.Pending[:pIndex], done.Pending[pIndex+1:]...)
	updateAudit(&done, p.AuditID, "applied")
	if c.store.Save(clone(done)) != nil {
		c.healthy = false
		return ErrStore
	}
	c.state = done
	return nil
}

// Observe accepts only a fresh admitted policy result from the trusted internal
// collector. A new revision always cancels temporary release; an applicable
// operator exception alone can continue suppressing its exact scope.
func (c *Controller) Observe(o Observation, now time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if validateObservation(o, now) != nil {
		return ErrObservation
	}
	if c.mode == "defense" && o.Interface != "global" {
		return ErrObservation
	}
	if err := c.checkNow(now); err != nil {
		return err
	}
	id, _ := BlockID(o.Block.Action, o.Block.IP, o.Interface)
	i := indexBlock(c.state, id)
	base := c.state
	var previous Block
	if i >= 0 {
		previous = c.state.Blocks[i]
		if o.Block.Revision <= previous.SourceRevision || o.ObservedAt.Before(previous.ObservedAt) || o.Block.EventID == previous.Policy.EventID || canonicalProofID(o.Block.EvidenceID) == canonicalProofID(previous.Policy.EvidenceID) {
			return ErrStaleObservation
		}
		if o.Block.Action == "quarantine_host" && (o.Generation < previous.Generation || (o.Generation == previous.Generation && (o.AssetID != previous.AssetID || o.BindingID != previous.BindingID))) {
			return ErrStaleObservation
		}
	} else if len(c.state.Blocks) >= MaxBlocks {
		var reclaimed bool
		base, reclaimed = reclaimExpired(c.state, now)
		if !reclaimed {
			return ErrCapacity
		}
	}
	expires, _ := time.Parse(time.RFC3339Nano, o.Block.ExpiresAt)
	b := Block{ID: id, Action: o.Block.Action, Alias: o.Block.Alias, IP: o.Block.IP, Interface: o.Interface, Risk: o.Risk, ObservedAt: o.ObservedAt.UTC(), ExpiresAt: expires.UTC(), Policy: o.Block, SourceRevision: o.Block.Revision, LastApplied: previous.LastApplied, AssetID: o.AssetID, BindingID: o.BindingID, Generation: o.Generation}
	b.OriginInterface = o.OriginInterface
	s := clone(base)
	if i < 0 {
		i = len(s.Blocks)
		s.Blocks = append(s.Blocks, b)
	} else {
		s.Blocks[i] = b
	}
	_, status := desired(s, b, now)
	return c.begin(s, i, status, "observe", "collector", "trusted_policy_observation", now)
}

// Local prevention and the analytical adapter may refer to the same PF facts.
// Their decision-source prefix does not make a second piece of evidence and
// cannot cancel an operator release or renew a lease.
func canonicalProofID(id string) string {
	if strings.HasPrefix(id, "local-pf-") && digestPattern.MatchString(strings.TrimPrefix(id, "local-pf-")) {
		return strings.TrimPrefix(id, "local-")
	}
	return id
}

// Execute receives identity from a trusted local gateway, never from command
// JSON. Rejected, stale and replayed commands do not change state or audit.
func (c *Controller) Execute(command Command, actor Actor, now time.Time) (Snapshot, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fail := func(err error) (Snapshot, error) { return c.snapshot(now), err }
	if validateCommand(command) != nil {
		return fail(ErrCommand)
	}
	if !actor.CanRead || !printable(actor.Name, 1, 64) {
		return fail(ErrForbidden)
	}
	if command.Action == "snapshot" {
		return c.snapshot(now), nil
	}
	if !actor.CanWrite {
		return fail(ErrForbidden)
	}
	if err := c.checkNow(now); err != nil {
		return fail(err)
	}
	for _, r := range c.state.Replay {
		if r.RequestID == command.RequestID {
			return fail(ErrReplay)
		}
	}
	i := indexBlock(c.state, command.BlockID)
	if i < 0 {
		return fail(ErrNotFound)
	}
	b := c.state.Blocks[i]
	if b.Revision != command.ExpectedRevision {
		return fail(ErrStale)
	}
	s := clone(c.state)
	s.Replay = append(s.Replay, Replay{RequestID: command.RequestID, At: now.UTC()})
	// A committed command always advances the block CAS. Its exact old body
	// remains stale after cache eviction, so this cache must not permanently
	// disable legitimate recovery after 128 administrator operations.
	if len(s.Replay) > MaxReplay {
		s.Replay = append([]Replay{}, s.Replay[len(s.Replay)-MaxReplay:]...)
	}
	switch command.Action {
	case "release_temporary":
		if !now.Before(b.ExpiresAt) || hasException(s, b) {
			return fail(ErrStale)
		}
		s.Blocks[i].ReleasedUntil = now.Add(time.Duration(command.Minutes) * time.Minute).UTC()
	case "add_exception":
		if !now.Before(b.ExpiresAt) || hasException(s, b) {
			return fail(ErrStale)
		}
		if len(s.Exceptions) >= MaxExceptions {
			return fail(ErrCapacity)
		}
		e := Exception{ID: digest(command.RequestID + "\x00" + b.ID + "\x00" + actor.Name), BlockID: b.ID, Action: b.Action, IP: b.IP, Interface: b.Interface, Reason: command.Reason, Operator: actor.Name, CreatedAt: now.UTC(), AssetID: b.AssetID, BindingID: b.BindingID, Generation: b.Generation}
		s.Exceptions = append(s.Exceptions, e)
		s.Blocks[i].ReleasedUntil = time.Time{}
	case "remove_exception":
		found := -1
		for j, e := range s.Exceptions {
			if e.ID == command.ExceptionID && e.BlockID == b.ID {
				found = j
				break
			}
		}
		if found < 0 {
			return fail(ErrNotFound)
		}
		s.Exceptions = append(s.Exceptions[:found], s.Exceptions[found+1:]...)
		s.Blocks[i].ReleasedUntil = time.Time{}
	}
	_, status := desired(s, s.Blocks[i], now)
	err := c.begin(s, i, status, command.Action, actor.Name, command.Reason, now)
	return c.snapshot(now), err
}

// Tick reconciles restart/pending work and expires temporary releases and
// containment leases. The daemon must call it on a bounded recurring interval.
// It continues independent blocks after a failure, while reporting unhealthy.
func (c *Controller) Tick(now time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.checkNow(now); err != nil {
		return err
	}
	c.clock = now.UTC()
	var first error
	for i := range c.state.Blocks {
		b := c.state.Blocks[i]
		d, status := desired(c.state, b, now)
		p := indexPending(c.state, b.ID)
		var err error
		if p >= 0 && c.state.Pending[p].Desired == d && c.state.Pending[p].FinalStatus == status {
			// A retry is separately journaled before repeating an uncertain effect.
			s := clone(c.state)
			s.LastNow = now.UTC()
			s.Blocks[i].Status = "pending"
			updateAudit(&s, s.Pending[p].AuditID, "pending")
			if c.store.Save(clone(s)) != nil {
				err = ErrStore
			} else {
				c.state = s
				err = c.confirm(i)
			}
		} else if !b.Confirmed || b.LastApplied != d || b.Desired != d || b.Status != status {
			action, reason := "reconcile", "reconcile_current_intent"
			if status == "expired" {
				action, reason = "expire", "containment_lease_expired"
			} else if status == "blocked" && !b.ReleasedUntil.IsZero() && !now.Before(b.ReleasedUntil) {
				action, reason = "resume", "temporary_release_expired"
			}
			err = c.begin(clone(c.state), i, status, action, "controller", reason, now)
		} else if _, batched := c.backend.(BatchVerifier); !batched && c.backend.Set(b, d) != nil {
			// Reassert and read back an unchanged durable intent as a heartbeat.
			// A prior success is insufficient evidence of current kernel state.
			failed := clone(c.state)
			failed.Blocks[i].Confirmed = false
			failed.Blocks[i].Status = "failed"
			c.state = failed
			err = ErrBackend
			if c.store.Save(clone(failed)) != nil {
				err = ErrStore
			}
		}
		if err != nil && first == nil {
			first = err
		}
	}
	if verifier, ok := c.backend.(BatchVerifier); ok && first == nil {
		if verifier.Verify(append([]Block{}, c.state.Blocks...), now) != nil {
			failed := clone(c.state)
			for i := range failed.Blocks {
				failed.Blocks[i].Confirmed = false
				failed.Blocks[i].Status = "failed"
			}
			c.state = failed
			first = ErrBackend
			if c.store.Save(clone(failed)) != nil {
				first = ErrStore
			}
		}
	}
	c.healthy = first == nil && len(c.state.Pending) == 0
	return first
}

func (c *Controller) snapshot(now time.Time) Snapshot {
	s := Snapshot{Mode: c.mode, Sequence: c.state.Sequence, GeneratedAt: now.UTC(), Healthy: c.healthy, Blocks: []SnapshotBlock{}, Exceptions: append([]Exception{}, c.state.Exceptions...), Audit: append([]Audit{}, c.state.Audit...), Notices: []string{"synthetic_lab_only", "trusted_local_collector", "authenticated_local_operator", "backend_confirmation_required"}}
	if usage, ok := c.usage.Load().(analysis.UsageSnapshot); ok {
		s.Usage = &usage
	}
	if c.mode == "defense" {
		s.Notices[0] = "local_defense"
		if c.collectorReady.Load() {
			s.LAN = c.lanReport.Load()
		}
		s.Notices = append(s.Notices, "same_segment_lateral_not_visible", "ipv6_detection_suspended", "lan_compromise_sensor_unavailable")
		if sensor, ok := c.sensorState.Load().(SensorSnapshot); ok {
			sensor = cloneSensorSnapshot(sensor)
			s.Sensor = &sensor
			if sensor.State == "sensor_ready" {
				s.Notices = append(s.Notices, "passive_network_sensor_ready", "lan_network_suspicion_only")
			} else {
				s.Notices = append(s.Notices, "upload_sensor_unavailable")
			}
		} else {
			s.Notices = append(s.Notices, "upload_sensor_unavailable")
		}
		if state, ok := c.analysisState.Load().(string); ok {
			s.Notices = append(s.Notices, state)
		} else {
			s.Notices = append(s.Notices, "analysis_not_configured")
		}
		if c.collectorReady.Load() {
			s.Notices = append(s.Notices, "collector_ready")
		} else {
			s.Notices = append(s.Notices, "collector_unavailable")
		}
		if c.collectorOverloaded.Load() {
			s.Notices = append(s.Notices, "collector_overloaded")
		}
	}
	if !validTime(now) || (!c.clock.IsZero() && now.Before(c.clock)) {
		s.Healthy = false
	}
	for _, b := range c.state.Blocks {
		status := b.Status
		d, want := desired(c.state, b, now)
		if !b.Confirmed || b.LastApplied != d || b.Status != want {
			s.Healthy = false
			if status != "failed" {
				status = "pending"
			}
		}
		source := "trusted_sensor_policy"
		if strings.HasPrefix(b.Policy.EvidenceID, "local-pf-") {
			source = "local_deterministic_rule"
		} else if strings.HasPrefix(b.Policy.EvidenceID, "pf-") {
			source = "artex_validated_response"
		}
		s.Blocks = append(s.Blocks, SnapshotBlock{ID: b.ID, Revision: b.Revision, Action: b.Action, Alias: b.Alias, IP: b.IP, Interface: b.Interface, OriginInterface: b.OriginInterface, Risk: b.Risk, ObservedAt: b.ObservedAt, ExpiresAt: b.ExpiresAt, Status: status, Reason: b.Reason, EvidenceID: b.Policy.EvidenceID, AssetID: b.AssetID, BindingID: b.BindingID, Generation: b.Generation, DecisionSource: source})
	}
	return s
}

// Snapshot is read-only, including when a lease has elapsed. It reports pending
// rather than claiming an overdue backend transition was already applied.
func (c *Controller) Snapshot(now time.Time) Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snapshot(now)
}

// Source health is independent of kernel confirmation: an unavailable sensor
// must not prevent an authenticated operator from releasing legitimate traffic.
func (c *Controller) SetCollectorReady(ready bool) {
	c.collectorReady.Store(ready)
}

// Health reporting must not wait behind a slow kernel mutation. Overload means
// partial evidence coverage, independently of confirmed block/release status.
func (c *Controller) SetCollectorOverloaded(overloaded bool) { c.collectorOverloaded.Store(overloaded) }

func (c *Controller) SetSensorState(s SensorSnapshot) {
	if len(s.Flows) > 32 {
		s.Flows = s.Flows[:32]
	}
	c.sensorState.Store(cloneSensorSnapshot(s))
}
func cloneSensorSnapshot(s SensorSnapshot) SensorSnapshot {
	s.Flows = append([]sensor.FlowView{}, s.Flows...)
	if s.LastMetadata != nil {
		at := *s.LastMetadata
		s.LastMetadata = &at
	}
	for i := range s.Flows {
		f := &s.Flows[i].Flow
		if f.SourcePort != nil {
			port := *f.SourcePort
			f.SourcePort = &port
		}
		if f.DestinationPort != nil {
			port := *f.DestinationPort
			f.DestinationPort = &port
		}
	}
	return s
}

func (c *Controller) SetAnalysisState(state string) {
	switch state {
	case "analysis_not_configured", "analysis_configured_unverified", "analysis_unavailable", "analysis_response_validated", "analysis_local_limit_reached":
		c.analysisState.Store(state)
	}
}

func (c *Controller) SetUsage(usage analysis.UsageSnapshot) { c.usage.Store(usage) }
