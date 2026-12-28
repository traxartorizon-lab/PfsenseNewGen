// SPDX-License-Identifier: AGPL-3.0-only
package noc

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
)

var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
var ifacePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,31}$`)
var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var aliases = map[string]string{"block_source": "AI_SUSPECT_SOURCES", "block_destination": "AI_SUSPECT_DESTS", "quarantine_host": "AI_QUARANTINE"}

func printable(s string, lo, hi int) bool {
	if !utf8.ValidString(s) || utf8.RuneCountInString(s) < lo || utf8.RuneCountInString(s) > hi || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func validTime(t time.Time) bool { return !t.IsZero() && t.Year() >= 2000 && t.Year() <= 2100 }

// Match policy's stable, lowercase uncompressed IPv6 representation. Alternate
// spellings, zones, mapped IPv4, CIDRs and hostnames cannot create scope aliases.
func canonicalIP(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" || a.Is4In6() {
		return netip.Addr{}, false
	}
	canonical := a.String()
	if a.Is6() {
		b := a.As16()
		canonical = fmt.Sprintf("%x:%x:%x:%x:%x:%x:%x:%x", uint16(b[0])<<8|uint16(b[1]), uint16(b[2])<<8|uint16(b[3]), uint16(b[4])<<8|uint16(b[5]), uint16(b[6])<<8|uint16(b[7]), uint16(b[8])<<8|uint16(b[9]), uint16(b[10])<<8|uint16(b[11]), uint16(b[12])<<8|uint16(b[13]), uint16(b[14])<<8|uint16(b[15]))
	}
	return a, s == canonical
}

func digest(s string) string { d := sha256.Sum256([]byte(s)); return hex.EncodeToString(d[:]) }

// BlockID returns the exact containment scope identity. It accepts only the
// action allowlist, a single canonical numeric address, and an interface name.
func BlockID(action, ip, iface string) (string, error) {
	if aliases[action] == "" || !ifacePattern.MatchString(iface) {
		return "", ErrObservation
	}
	if _, ok := canonicalIP(ip); !ok {
		return "", ErrObservation
	}
	return digest(action + "\x00" + ip + "\x00" + iface), nil
}

// DecodeCommand rejects unknown, duplicated, case-aliased and action-irrelevant
// fields, including irrelevant fields explicitly supplied with zero values.
func DecodeCommand(data []byte) (Command, error) {
	var c Command
	if safejson.Decode(data, &c, MaxRequestBytes, false) != nil {
		return Command{}, ErrCommand
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil {
		return Command{}, ErrCommand
	}
	allowed := map[string]bool{"action": true}
	if c.Action != "snapshot" {
		for _, k := range []string{"blockId", "expectedRevision", "reason", "requestId"} {
			allowed[k] = true
		}
		switch c.Action {
		case "release_temporary":
			allowed["minutes"] = true
		case "add_exception":
		case "remove_exception":
			allowed["exceptionId"] = true
		default:
			return Command{}, ErrCommand
		}
	}
	for k := range fields {
		if !allowed[k] {
			return Command{}, ErrCommand
		}
	}
	if validateCommand(c) != nil {
		return Command{}, ErrCommand
	}
	return c, nil
}

func validateCommand(c Command) error {
	if c.Action == "snapshot" {
		if c.BlockID != "" || c.ExpectedRevision != 0 || c.Minutes != 0 || c.Reason != "" || c.ExceptionID != "" || c.RequestID != "" {
			return ErrCommand
		}
		return nil
	}
	if !digestPattern.MatchString(c.BlockID) || c.ExpectedRevision == 0 || c.ExpectedRevision > MaxRevision || !printable(c.Reason, 3, 160) || !tokenPattern.MatchString(c.RequestID) {
		return ErrCommand
	}
	switch c.Action {
	case "release_temporary":
		if (c.Minutes != 15 && c.Minutes != 30 && c.Minutes != 60) || c.ExceptionID != "" {
			return ErrCommand
		}
	case "add_exception":
		if c.Minutes != 0 || c.ExceptionID != "" {
			return ErrCommand
		}
	case "remove_exception":
		if c.Minutes != 0 || !digestPattern.MatchString(c.ExceptionID) {
			return ErrCommand
		}
	default:
		return ErrCommand
	}
	return nil
}

func validateObservation(o Observation, now time.Time) error {
	if o.OriginInterface != "" && !ifacePattern.MatchString(o.OriginInterface) {
		return ErrObservation
	}
	b := o.Block
	a, canonical := canonicalIP(b.IP)
	if !canonical || aliases[b.Action] == "" || b.Alias != aliases[b.Action] || !ifacePattern.MatchString(o.Interface) || b.Revision == 0 || b.Revision > MaxRevision || o.Generation > MaxRevision || !tokenPattern.MatchString(b.EventID) || !tokenPattern.MatchString(b.EvidenceID) || b.ApplicationStatus != "simulation_only" {
		return ErrObservation
	}
	if (a.Is4() && b.Family != 4) || (a.Is6() && b.Family != 6) {
		return ErrObservation
	}
	if o.Risk != "suspected" && o.Risk != "high" && o.Risk != "critical" {
		return ErrObservation
	}
	if (o.AssetID != "" && !tokenPattern.MatchString(o.AssetID)) || (o.BindingID != "" && !tokenPattern.MatchString(o.BindingID)) {
		return ErrObservation
	}
	if !validTime(now) || !validTime(o.ObservedAt) || o.ObservedAt.Before(now.Add(-5*time.Minute)) || o.ObservedAt.After(now.Add(30*time.Second)) {
		return ErrObservation
	}
	expires, err := time.Parse(time.RFC3339Nano, b.ExpiresAt)
	if err != nil || !validTime(expires) || !expires.After(now) || expires.After(o.ObservedAt.Add(24*time.Hour)) || !expires.After(o.ObservedAt) {
		return ErrObservation
	}
	i := b.StateInvalidation
	if b.Action == "quarantine_host" {
		if !tokenPattern.MatchString(o.AssetID) || !tokenPattern.MatchString(o.BindingID) || o.Generation == 0 || i.Intent != "matching_host_states" || i.Host != b.IP || i.Remote != "" {
			return ErrObservation
		}
	} else if i.Intent != "matching_remote_states" || i.Remote != b.IP || i.Host != "" {
		return ErrObservation
	}
	return nil
}

func validateState(s State) error {
	if s.Mode != "" && s.Mode != "synthetic_lab" && s.Mode != "defense" {
		return ErrState
	}
	if s.Version != 1 || s.Sequence > MaxRevision || len(s.Blocks) > MaxBlocks || len(s.Exceptions) > MaxExceptions || len(s.Audit) > MaxAudit || len(s.Replay) > MaxReplay || len(s.Pending) > MaxBlocks || (s.Sequence > 0 && !validTime(s.LastNow)) {
		return ErrState
	}
	if s.Sequence == 0 && (!s.LastNow.IsZero() || len(s.Blocks)+len(s.Exceptions)+len(s.Audit)+len(s.Replay)+len(s.Pending) > 0) {
		return ErrState
	}
	blocks := map[string]Block{}
	for _, b := range s.Blocks {
		if b.BindingInvalidated && b.Action != "quarantine_host" {
			return ErrState
		}
		if s.Mode == "defense" && b.Interface != "global" {
			return ErrState
		}
		id, err := BlockID(b.Action, b.IP, b.Interface)
		if err != nil || b.ID != id || b.Revision == 0 || b.Revision > s.Sequence || b.SourceRevision == 0 || b.Policy.Revision != b.SourceRevision || b.Action != b.Policy.Action || b.Alias != b.Policy.Alias || b.IP != b.Policy.IP || b.Alias != aliases[b.Action] || !validTime(b.ObservedAt) || !validTime(b.ExpiresAt) || !b.ExpiresAt.After(b.ObservedAt) || b.ExpiresAt.Sub(b.ObservedAt) > 24*time.Hour+5*time.Minute || !printable(b.Reason, 3, 160) {
			return ErrState
		}
		if _, dup := blocks[id]; dup {
			return ErrState
		}
		if b.ObservedAt.After(s.LastNow.Add(30 * time.Second)) {
			return ErrState
		}
		// Validate the stored evidence shape without requiring it to remain fresh.
		o := Observation{Block: b.Policy, Interface: b.Interface, OriginInterface: b.OriginInterface, Risk: b.Risk, ObservedAt: b.ObservedAt, AssetID: b.AssetID, BindingID: b.BindingID, Generation: b.Generation}
		if validateObservation(o, b.ObservedAt) != nil {
			return ErrState
		}
		pExpires, _ := time.Parse(time.RFC3339Nano, b.Policy.ExpiresAt)
		if !b.ExpiresAt.Equal(pExpires) {
			return ErrState
		}
		if !b.ReleasedUntil.IsZero() && (!validTime(b.ReleasedUntil) || b.ReleasedUntil.After(s.LastNow.Add(time.Hour))) {
			return ErrState
		}
		switch b.Status {
		case "blocked", "released", "exception", "expired", "pending", "failed":
		default:
			return ErrState
		}
		blocks[id] = b
	}
	exceptions := map[string]bool{}
	for _, e := range s.Exceptions {
		b, ok := blocks[e.BlockID]
		if !ok || !digestPattern.MatchString(e.ID) || exceptions[e.ID] || e.Action != b.Action || e.IP != b.IP || e.Interface != b.Interface || !printable(e.Reason, 3, 160) || !printable(e.Operator, 1, 64) || !validTime(e.CreatedAt) || e.CreatedAt.After(s.LastNow) {
			return ErrState
		}
		if e.Action == "quarantine_host" && (!tokenPattern.MatchString(e.AssetID) || !tokenPattern.MatchString(e.BindingID) || e.Generation == 0) {
			return ErrState
		}
		exceptions[e.ID] = true
	}
	audits := map[string]Audit{}
	for _, a := range s.Audit {
		_, dup := audits[a.ID]
		_, blockExists := blocks[a.BlockID]
		if !digestPattern.MatchString(a.ID) || dup || !blockExists || !validTime(a.At) || a.At.After(s.LastNow) || !printable(a.Operator, 1, 64) || !printable(a.Reason, 3, 160) || !digestPattern.MatchString(a.BlockID) {
			return ErrState
		}
		if a.Action != "observe" && a.Action != "reconcile" && a.Action != "expire" && a.Action != "resume" && a.Action != "release_temporary" && a.Action != "add_exception" && a.Action != "remove_exception" {
			return ErrState
		}
		if a.Result != "pending" && a.Result != "applied" && a.Result != "failed" {
			return ErrState
		}
		audits[a.ID] = a
	}
	pending := map[string]bool{}
	for _, p := range s.Pending {
		b, ok := blocks[p.BlockID]
		a, auditExists := audits[p.AuditID]
		if !ok || pending[p.BlockID] || !auditExists || a.BlockID != p.BlockID || a.Result == "applied" || b.Desired != p.Desired {
			return ErrState
		}
		if p.FinalStatus != "blocked" && p.FinalStatus != "released" && p.FinalStatus != "exception" && p.FinalStatus != "expired" {
			return ErrState
		}
		if p.Desired != (p.FinalStatus == "blocked") {
			return ErrState
		}
		pending[p.BlockID] = true
	}
	requests := map[string]bool{}
	for _, r := range s.Replay {
		if !tokenPattern.MatchString(r.RequestID) || requests[r.RequestID] || !validTime(r.At) || r.At.After(s.LastNow) {
			return ErrState
		}
		requests[r.RequestID] = true
	}
	return nil
}
