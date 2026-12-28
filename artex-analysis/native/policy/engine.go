// SPDX-License-Identifier: AGPL-3.0-only
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"sync"
	"time"
)

var ErrCapacity = errors.New("policy_capacity_reached")

type rejectionError struct{ reason string }

func (e rejectionError) Error() string { return fmt.Sprintf("policy_rejected:%s", e.reason) }
func (e rejectionError) Is(target error) bool {
	if target != ErrCapacity {
		return false
	}
	switch e.reason {
	case "block_capacity_reached", "event_capacity_reached", "revision_capacity_reached", "binding_capacity_reached":
		return true
	}
	return false
}

type entry struct {
	block              Block
	firstSeen, expires int64
	assetID, bindingID string
	order              uint64
}
type remembered struct {
	expires    int64
	actionKeys map[string]bool
	subjects   map[netip.Addr]bool
}
type boundState struct {
	binding Binding
	expires int64
}
type mutableState struct {
	entries                 map[string]entry
	seen                    map[string]remembered
	admissions              []int64
	bindings                map[netip.Addr]boundState
	lastNow                 int64
	hasNow                  bool
	lastRevision, nextOrder uint64
	bindingFloor            uint64
}
type Engine struct {
	mu                sync.Mutex
	config            Config
	lans              []netip.Prefix
	protected         map[netip.Addr]bool
	configFingerprint string
	state             mutableState
}

func newState() mutableState {
	return mutableState{entries: make(map[string]entry), seen: make(map[string]remembered), bindings: make(map[netip.Addr]boundState)}
}

func cloneSet[K comparable](in map[K]bool) map[K]bool {
	if in == nil {
		return nil
	}
	out := make(map[K]bool, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (s mutableState) clone() mutableState {
	out := s
	out.entries = make(map[string]entry, len(s.entries))
	for k, v := range s.entries {
		out.entries[k] = v
	}
	out.seen = make(map[string]remembered, len(s.seen))
	for k, v := range s.seen {
		v.subjects = cloneSet(v.subjects)
		v.actionKeys = cloneSet(v.actionKeys)
		out.seen[k] = v
	}
	out.admissions = append([]int64(nil), s.admissions...)
	out.bindings = make(map[netip.Addr]boundState, len(s.bindings))
	for k, v := range s.bindings {
		out.bindings[k] = v
	}
	return out
}

var timestampPattern = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$`)

func parseTimestamp(s string) (int64, error) {
	if !timestampPattern.MatchString(s) {
		return 0, errors.New("invalid_timestamp")
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return 0, errors.New("invalid_timestamp")
	}
	return t.UnixMilli(), nil
}

func timestamp(t time.Time) (int64, error) {
	if t.Before(time.UnixMilli(-maxTimestamp)) || t.After(time.UnixMilli(maxTimestamp)) {
		return 0, errors.New("clock_moved_backwards")
	}
	return t.UnixMilli(), nil
}

func validTimestamp(t int64) bool { return t >= -maxTimestamp && t <= maxTimestamp }

func iso(t int64) string {
	u := time.UnixMilli(t).UTC()
	if year := u.Year(); year < 0 {
		return fmt.Sprintf("-%06d-%s", -year, u.Format("01-02T15:04:05.000Z"))
	} else if year > 9999 {
		return fmt.Sprintf("+%06d-%s", year, u.Format("01-02T15:04:05.000Z"))
	}
	return u.Format("2006-01-02T15:04:05.000Z")
}

func (e *Engine) isLAN(a netip.Addr) bool {
	for _, p := range e.lans {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (e *Engine) currentTime(now time.Time) (int64, error) {
	n, err := timestamp(now)
	if err != nil || (e.state.hasNow && n < e.state.lastNow) {
		return 0, errors.New("clock_moved_backwards")
	}
	return n, nil
}

func (e *Engine) tick(now int64) {
	e.state.lastNow, e.state.hasNow = now, true
	for key, item := range e.state.entries {
		bindingInvalid := false
		if item.block.Action == "quarantine_host" {
			a, _ := parseIP(item.block.IP)
			b, ok := e.state.bindings[a]
			bindingInvalid = !ok || b.expires <= now || b.binding.AssetID != item.assetID || b.binding.BindingID != item.bindingID
		}
		if item.expires <= now || bindingInvalid {
			delete(e.state.entries, key)
		}
	}
	for key, item := range e.state.seen {
		if item.expires <= now {
			delete(e.state.seen, key)
		}
	}
	kept := e.state.admissions[:0]
	for _, t := range e.state.admissions {
		if t > now-60000 {
			kept = append(kept, t)
		}
	}
	e.state.admissions = kept
}

func (e *Engine) Tick(now time.Time) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	n, err := e.currentTime(now)
	if err != nil {
		return err
	}
	e.tick(n)
	return nil
}

func (e *Engine) BindAsset(binding Binding) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.bindAsset(binding)
}

// BindAssets is an all-or-nothing update from the trusted DHCP adapter.
func (e *Engine) BindAssets(bindings []Binding) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(bindings) > e.config.MaxAssetBindings*2 {
		return errors.New("binding_capacity_reached")
	}
	previous := e.state
	e.state = e.state.clone()
	for _, b := range bindings {
		if err := e.bindAsset(b); err != nil {
			e.state = previous
			return err
		}
	}
	return nil
}

// ReplaceAssetBindings accepts a complete authoritative snapshot. Removed
// addresses are reclaimed; a monotonic floor rejects replay of removed leases
// without retaining an unbounded history of every DHCP address.
func (e *Engine) ReplaceAssetBindings(bindings []Binding) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(bindings) > e.config.MaxAssetBindings {
		return errors.New("binding_capacity_reached")
	}
	old := e.state
	e.state = e.state.clone()
	e.state.bindings = map[netip.Addr]boundState{}
	e.state.bindingFloor = 0 // Retained entries were already authorized; new
	// addresses are checked against the original floor below under this lock.
	for _, b := range bindings {
		ip, err := parseIP(b.IP)
		if err != nil {
			e.state = old
			return err
		}
		until, err := parseTimestamp(b.ValidUntil)
		if err != nil {
			e.state = old
			return err
		}
		b.IP = canonicalIP(ip)
		b.ValidUntil = iso(until)
		if b.ValidFrom != "" {
			from, err := parseTimestamp(b.ValidFrom)
			if err != nil {
				e.state = old
				return err
			}
			b.ValidFrom = iso(from)
		}
		if _, dup := e.state.bindings[ip]; dup {
			e.state = old
			return errors.New("duplicate_binding")
		}
		if prev, ok := old.bindings[ip]; ok {
			if b.Generation < prev.binding.Generation || (b.Generation == prev.binding.Generation && b != prev.binding) {
				e.state = old
				return errors.New("stale_binding_generation")
			}
		} else if b.Generation <= old.bindingFloor {
			e.state = old
			return errors.New("stale_binding_generation")
		}
		if err := e.bindAsset(b); err != nil {
			e.state = old
			return err
		}
	}
	e.state.bindingFloor = old.bindingFloor
	for ip, prev := range old.bindings {
		if _, ok := e.state.bindings[ip]; !ok {
			e.state.bindingFloor = max(e.state.bindingFloor, prev.binding.Generation)
		}
	}
	for key, item := range e.state.entries {
		if item.block.Action == "quarantine_host" {
			ip, _ := parseIP(item.block.IP)
			b, ok := e.state.bindings[ip]
			if !ok || b.binding.AssetID != item.assetID || b.binding.BindingID != item.bindingID {
				delete(e.state.entries, key)
			}
		}
	}
	return nil
}

func (e *Engine) bindAsset(binding Binding) error {
	a, err := parseIP(binding.IP)
	expires, timeErr := parseTimestamp(binding.ValidUntil)
	if err != nil || timeErr != nil || !e.isLAN(a) || !identifier.MatchString(binding.AssetID) || !identifier.MatchString(binding.BindingID) || binding.Generation == 0 || binding.Generation > MaxSafeInteger {
		return errors.New("invalid_binding")
	}
	if binding.ValidFrom != "" {
		from, err := parseTimestamp(binding.ValidFrom)
		if err != nil || from >= expires {
			return errors.New("invalid_binding")
		}
		binding.ValidFrom = iso(from)
	}
	binding.IP, binding.ValidUntil = canonicalIP(a), iso(expires)
	if prev, ok := e.state.bindings[a]; ok {
		if binding.Generation < prev.binding.Generation {
			return errors.New("stale_binding_generation")
		}
		if binding.Generation == prev.binding.Generation {
			if binding != prev.binding {
				return errors.New("conflicting_binding_generation")
			}
			return nil
		}
	} else if binding.Generation <= e.state.bindingFloor {
		return errors.New("stale_binding_generation")
	} else if len(e.state.bindings) >= e.config.MaxAssetBindings {
		return errors.New("binding_capacity_reached")
	}
	e.state.bindings[a] = boundState{binding, expires}
	key := "quarantine_host:" + binding.IP
	if item, ok := e.state.entries[key]; ok && (item.assetID != binding.AssetID || item.bindingID != binding.BindingID) {
		delete(e.state.entries, key)
	}
	return nil
}

func (e *Engine) validateChannel(channel Channel) error {
	if !identifier.MatchString(channel.CollectorID) {
		return errors.New("collector_not_authorized")
	}
	if _, ok := e.config.Collectors[channel.CollectorID]; !ok {
		return errors.New("collector_not_authorized")
	}
	return nil
}

func (e *Engine) ValidateChannel(channel Channel) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.validateChannel(channel)
}

// EvidenceWindow returns immutable scalar limits shared by normalization and
// analysis. No reference to the engine's configuration or state escapes.
func (e *Engine) EvidenceWindow() (maxAge, futureSkew time.Duration) {
	return time.Duration(e.config.MaxEventAgeSeconds) * time.Second,
		time.Duration(e.config.FutureSkewSeconds) * time.Second
}

type validatedEvent struct {
	subject, peer netip.Addr
	observed      int64
	actions       []string
}

func (e *Engine) validate(event Event, channel Channel, now int64, options Options) (validatedEvent, error) {
	var v validatedEvent
	b, err := json.Marshal(event)
	if err != nil {
		return v, errors.New("invalid_event")
	}
	if len(b) > e.config.MaxEventBytes {
		return v, errors.New("event_too_large")
	}
	if !identifier.MatchString(event.ID) || !identifier.MatchString(event.EvidenceID) {
		return v, errors.New("invalid_identifiers")
	}
	actions, ok := detectorActions[event.Detector]
	if !ok || !contains([]string{"suspected", "high", "critical"}, event.Risk) {
		return v, errors.New("unsupported_detection")
	}
	if err := e.validateChannel(channel); err != nil || !contains(e.config.Collectors[channel.CollectorID], event.Detector) {
		return v, errors.New("collector_not_authorized")
	}
	v.observed, err = parseTimestamp(event.ObservedAt)
	if err != nil || v.observed < now-int64(e.config.MaxEventAgeSeconds)*1000 || v.observed > now+int64(e.config.FutureSkewSeconds)*1000 {
		return v, errors.New("stale_or_future_event")
	}
	v.subject, err = parseIP(event.SubjectIP)
	if err != nil {
		return v, errors.New("invalid_ip")
	}
	if event.PeerIP != "" {
		v.peer, err = parseIP(event.PeerIP)
		if err != nil {
			return v, errors.New("invalid_ip")
		}
	}
	if e.protected[v.subject] {
		return v, errors.New("protected_infrastructure")
	}
	switch event.Detector {
	case "external_probe":
		// A denied one-way probe is evidence of received packets, not proof
		// of the sender's identity or of a compromised LAN endpoint.
		if !contains(e.config.WANInterfaces, event.Interface) || e.isLAN(v.subject) || !externalCandidate(v.subject) || event.PeerIP != "" || event.Attribution != "observed_packet" {
			return v, errors.New("invalid_probe_scope")
		}
	case "external_attack":
		if !contains(e.config.WANInterfaces, event.Interface) || !v.peer.IsValid() || !e.isLAN(v.peer) || e.isLAN(v.subject) || !externalCandidate(v.subject) {
			return v, errors.New("invalid_external_source_scope")
		}
		if event.Attribution != "bidirectional_session" {
			return v, errors.New("unconfirmed_origin")
		}
	case "suspicious_destination":
		if !contains(e.config.InternalInterfaces, event.Interface) || !v.peer.IsValid() || !e.isLAN(v.peer) || e.isLAN(v.subject) || !externalCandidate(v.subject) {
			return v, errors.New("invalid_destination_scope")
		}
		if event.Attribution != "bidirectional_session" {
			return v, errors.New("unconfirmed_origin")
		}
	case "lan_compromise", "lan_network_suspicion":
		attribution := "endpoint_binding"
		if event.Detector == "lan_network_suspicion" {
			attribution = "correlated_network_binding"
		}
		if !contains(e.config.InternalInterfaces, event.Interface) || !e.isLAN(v.subject) || event.Attribution != attribution {
			return v, errors.New("invalid_lan_subject")
		}
		if event.Detector == "lan_network_suspicion" && (!v.peer.IsValid() || e.isLAN(v.peer) || !externalCandidate(v.peer)) {
			return v, errors.New("invalid_network_peer")
		}
		b, ok := e.state.bindings[v.subject]
		if !ok || b.binding.AssetID != event.AssetID || b.binding.BindingID != event.BindingID || b.expires <= now {
			return v, errors.New("unknown_or_changed_asset_binding")
		}
		if b.binding.ValidFrom != "" {
			from, _ := parseTimestamp(b.binding.ValidFrom)
			if v.observed < from {
				return v, errors.New("evidence_predates_binding")
			}
		}
	}
	v.actions = append([]string(nil), actions...)
	if options.OnlyActions != nil {
		if len(options.OnlyActions) == 0 {
			return v, errors.New("invalid_action_subset")
		}
		set := make(map[string]bool, len(options.OnlyActions))
		for _, action := range options.OnlyActions {
			if set[action] || !contains(actions, action) {
				return v, errors.New("invalid_action_subset")
			}
			set[action] = true
		}
		v.actions = nil
		for _, action := range actions {
			if set[action] {
				v.actions = append(v.actions, action)
			}
		}
	}
	return v, nil
}

// ValidateCandidate checks authority and attribution without admitting evidence,
// advancing the policy clock, renewing TTLs, or consuming a rate-limit slot.
func (e *Engine) ValidateCandidate(event Event, channel Channel, action string, now time.Time) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	n, err := e.currentTime(now)
	if err != nil {
		return err
	}
	_, err = e.validate(event, channel, n, Options{OnlyActions: []string{action}})
	return err
}

func tuple(parts ...string) string { b, _ := json.Marshal(parts); return string(b) }
func rejected(id string, err error) Result {
	return Result{Status: "rejected", Reason: err.Error(), EventID: id, Actions: []Block{}}
}

func (e *Engine) Ingest(event Event, channel Channel, now time.Time, options Options) Result {
	e.mu.Lock()
	defer e.mu.Unlock()
	n, err := e.currentTime(now)
	if err != nil {
		return rejected(event.ID, err)
	}
	e.tick(n)
	return e.ingest(event, channel, n, options)
}

func (e *Engine) ingest(event Event, channel Channel, now int64, options Options) Result {
	v, err := e.validate(event, channel, now, options)
	if err != nil {
		return rejected(event.ID, err)
	}
	observation := tuple("evidence", event.EvidenceID)
	eventKey := tuple("event", channel.CollectorID, event.Detector, event.ID)
	evidence, hasEvidence := e.state.seen[observation]
	subjects := map[netip.Addr]bool{v.subject: true}
	if v.peer.IsValid() {
		subjects[v.peer] = true
	}
	if hasEvidence {
		for ip := range subjects {
			if !evidence.subjects[ip] {
				return rejected(event.ID, errors.New("evidence_scope_changed"))
			}
		}
	}
	duplicate := Result{Status: "duplicate", EventID: event.ID, Actions: []Block{}}
	if _, ok := e.state.seen[eventKey]; ok {
		return duplicate
	}
	ip := canonicalIP(v.subject)
	var actions []string
	for _, action := range v.actions {
		if !evidence.actionKeys[action+":"+ip] {
			actions = append(actions, action)
		}
	}
	if len(actions) == 0 {
		return duplicate
	}
	newKeys := 2
	if hasEvidence {
		newKeys = 1
	}
	if len(e.state.seen)+newKeys > e.config.MaxRememberedEvents {
		return rejected(event.ID, errors.New("event_capacity_reached"))
	}
	newCount := 0
	for _, action := range actions {
		if _, ok := e.state.entries[action+":"+ip]; !ok {
			newCount++
		}
	}
	if len(e.state.entries)+newCount > e.config.MaxActiveBlocks || len(e.state.admissions)+newCount > e.config.MaxNewBlocksPerMinute {
		return rejected(event.ID, errors.New("block_capacity_reached"))
	}
	rememberUntil := max(now, v.observed) + int64(e.config.MaxEventAgeSeconds+e.config.FutureSkewSeconds)*1000 + 1
	ttlUntil := now + int64(e.config.TTLSeconds[event.Risk])*1000
	if event.Detector == "external_probe" || event.Detector == "lan_network_suspicion" {
		ttlUntil = min(ttlUntil, now+60000)
	}
	if !validTimestamp(rememberUntil) || !validTimestamp(ttlUntil) {
		return rejected(event.ID, errors.New("invalid_expiry"))
	}
	if e.state.lastRevision >= MaxSafeInteger {
		return rejected(event.ID, errors.New("revision_capacity_reached"))
	}
	revision := e.state.lastRevision + 1
	type pendingEntry struct {
		key   string
		entry entry
		isNew bool
	}
	pending := make([]pendingEntry, 0, len(actions))
	results := make([]Block, 0, len(actions))
	nextOrder := e.state.nextOrder
	for _, action := range actions {
		key := action + ":" + ip
		previous, exists := e.state.entries[key]
		firstSeen := now
		if exists {
			firstSeen = previous.firstSeen
		}
		episodeUntil := firstSeen + int64(e.config.MaxEpisodeSeconds)*1000
		if !validTimestamp(episodeUntil) {
			return rejected(event.ID, errors.New("invalid_expiry"))
		}
		expires := min(max(previous.expires, ttlUntil), episodeUntil)
		family := 6
		if v.subject.Is4() {
			family = 4
		}
		invalidation := StateInvalidation{Intent: "matching_remote_states", Remote: ip}
		if action == "quarantine_host" {
			invalidation = StateInvalidation{Intent: "matching_host_states", Host: ip}
		}
		block := Block{Action: action, Alias: actionAliases[action], IP: ip, Family: family, ExpiresAt: iso(expires), Revision: revision, EventID: event.ID, EvidenceID: event.EvidenceID, StateInvalidation: invalidation, ApplicationStatus: "simulation_only"}
		item := entry{block: block, firstSeen: firstSeen, expires: expires, order: previous.order}
		if !exists {
			nextOrder++
			item.order = nextOrder
		}
		if action == "quarantine_host" {
			item.assetID, item.bindingID = event.AssetID, event.BindingID
		}
		pending = append(pending, pendingEntry{key, item, !exists})
		results = append(results, block)
	}
	actionKeys := cloneSet(evidence.actionKeys)
	if actionKeys == nil {
		actionKeys = make(map[string]bool)
	}
	for _, item := range pending {
		actionKeys[item.key] = true
	}
	if hasEvidence {
		subjects = evidence.subjects
	}
	e.state.seen[observation] = remembered{expires: max(evidence.expires, rememberUntil), actionKeys: actionKeys, subjects: subjects}
	e.state.seen[eventKey] = remembered{expires: rememberUntil}
	e.state.lastRevision, e.state.nextOrder = revision, nextOrder
	for _, item := range pending {
		e.state.entries[item.key] = item.entry
		if item.isNew {
			e.state.admissions = append(e.state.admissions, now)
		}
	}
	return Result{Status: "would_block", EventID: event.ID, Actions: results}
}

func (e *Engine) Snapshot(now time.Time) (Snapshot, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	n, err := e.currentTime(now)
	if err != nil {
		return Snapshot{}, err
	}
	e.tick(n)
	items := make([]entry, 0, len(e.state.entries))
	for _, item := range e.state.entries {
		items = append(items, item)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].order < items[j].order })
	blocks := make([]Block, 0, len(items))
	for _, item := range items {
		blocks = append(blocks, item.block)
	}
	return Snapshot{Mode: "simulate", ActiveBlocks: blocks, RememberedKeys: len(e.state.seen)}, nil
}

func (e *Engine) Release(action, ip string, revision uint64, now time.Time) (bool, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	n, err := e.currentTime(now)
	if err != nil {
		return false, err
	}
	a, err := parseIP(ip)
	if err != nil {
		return false, err
	}
	if _, ok := actionAliases[action]; !ok {
		return false, errors.New("invalid_action")
	}
	if revision == 0 || revision > MaxSafeInteger {
		return false, errors.New("invalid_revision")
	}
	e.tick(n)
	key := action + ":" + canonicalIP(a)
	item, ok := e.state.entries[key]
	if !ok || item.block.Revision != revision {
		return false, nil
	}
	delete(e.state.entries, key)
	return true, nil
}

// contextFingerprint is called with mu held. It intentionally excludes blocks,
// replay memory, rate limits, and every binding outside the requested IP set.
func (e *Engine) contextFingerprint(ips []string, now int64) (string, error) {
	if len(ips) > 4096 {
		return "", errors.New("invalid_context")
	}
	type bindingContext struct {
		IP      string   `json:"ip"`
		Binding *Binding `json:"binding"`
		Active  bool     `json:"active"`
	}
	unique := make(map[netip.Addr]bool, len(ips))
	for _, ip := range ips {
		a, err := parseIP(ip)
		if err != nil {
			return "", err
		}
		unique[a] = true
	}
	contexts := make([]bindingContext, 0, len(unique))
	for ip := range unique {
		c := bindingContext{IP: canonicalIP(ip)}
		if item, ok := e.state.bindings[ip]; ok {
			b := item.binding
			c.Binding = &b
			c.Active = item.expires > now
		}
		contexts = append(contexts, c)
	}
	sort.Slice(contexts, func(i, j int) bool { return contexts[i].IP < contexts[j].IP })
	b, err := json.Marshal(struct {
		Policy   string           `json:"policy"`
		Bindings []bindingContext `json:"bindings"`
	}{e.configFingerprint, contexts})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(b)
	return hex.EncodeToString(digest[:]), nil
}

func (e *Engine) ContextFingerprint(ips []string, now time.Time) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	n, err := e.currentTime(now)
	if err != nil {
		return "", err
	}
	return e.contextFingerprint(ips, n)
}

// ApplyBatch is an in-memory transaction. No intermediate state, including
// expiry, dedupe records, rate slots, or revisions, is visible on rejection.
func (e *Engine) ApplyBatch(admissions []Admission, now time.Time, expectedFingerprint string, contextIPs []string) ([]Result, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(admissions) > 36 {
		return nil, errors.New("batch_capacity_reached")
	}
	n, err := e.currentTime(now)
	if err != nil {
		return nil, err
	}
	fingerprint, err := e.contextFingerprint(contextIPs, n)
	if err != nil {
		return nil, err
	}
	if expectedFingerprint != fingerprint {
		return nil, errors.New("context_changed")
	}
	// Every admitted subject and peer must have been bound into the context.
	// Compare numeric identities so alternate IPv6 spellings cannot bypass this
	// check or accidentally reject a legitimately fingerprinted address.
	covered := make(map[netip.Addr]bool, len(contextIPs))
	for _, ip := range contextIPs {
		a, _ := parseIP(ip) // contextFingerprint validated all context IPs above.
		covered[a] = true
	}
	for _, admission := range admissions {
		for i, ip := range []string{admission.Event.SubjectIP, admission.Event.PeerIP} {
			if i == 1 && ip == "" {
				continue
			}
			a, err := parseIP(ip)
			if err != nil {
				return nil, errors.New("policy_rejected:invalid_ip")
			}
			if !covered[a] {
				return nil, errors.New("incomplete_context")
			}
		}
	}
	draft := &Engine{config: e.config, lans: e.lans, protected: e.protected, configFingerprint: e.configFingerprint, state: e.state.clone()}
	draft.tick(n)
	results := make([]Result, 0, len(admissions))
	for _, admission := range admissions {
		result := draft.ingest(admission.Event, admission.Channel, n, admission.Options)
		if result.Status == "rejected" {
			return nil, rejectionError{reason: result.Reason}
		}
		results = append(results, result)
	}
	e.state = draft.state
	return results, nil
}
