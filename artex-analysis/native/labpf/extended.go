// SPDX-License-Identifier: AGPL-3.0-only
package labpf

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
)

var extendedAnchorPattern = regexp.MustCompile(`^(userrules|natearly)/artex_ext_[0-9a-f]{16}$`)

func extendedOwnedAnchor(name string) bool { return extendedAnchorPattern.MatchString(name) }

const extendedReadAttempts = 3

// Extended is a separate LAB adapter. Its only mutable scope is the existing
// empty child Anchor and an empty child of an already invoked NAT parent.
// TCP state cleanup uses private random rule labels, never an address/global
// state flush. It deliberately does not exercise the production PF adapter.
type Extended struct {
	r                                                                        runner
	guard                                                                    func() error
	unlock                                                                   func() error
	lan, wan, label, filterAnchor, natAnchor                                 string
	main, nat, child, natChild                                               [32]byte
	mainRaw, observedMain, observedNAT                                       [32]byte
	filterDrift, natDrift                                                    ExtendedRootDrift
	tapIdentities                                                            [2]ExtendedTAPIdentity
	filterTouched, natTouched, installed, closed, childVerified, natVerified bool
	filterProofs, natProofs                                                  map[[32]byte]bool
	deadline                                                                 time.Time
	quarantine                                                               bool
}

func extendedParent(data []byte, kind, parent string) bool {
	for _, line := range strings.Split(canonicalRules(data), "\n") {
		if line == kind+` "`+parent+`/*"` || line == kind+` "`+parent+`/*" all` {
			return true
		}
	}
	return false
}
func newExtended(lan, wan, label string, r runner, guard func() error) (*Extended, error) {
	if !tapInterface(lan) || !tapInterface(wan) || lan == wan || !regexp.MustCompile(`^ARTEX_EXT_[0-9a-f]{16}$`).MatchString(label) || r == nil || guard == nil {
		return nil, ErrScope
	}
	leaf := "artex_ext_" + strings.TrimPrefix(label, "ARTEX_EXT_")
	a := &Extended{lan: lan, wan: wan, label: label, r: r, guard: guard, filterAnchor: "userrules/" + leaf, natAnchor: "natearly/" + leaf, filterProofs: map[[32]byte]bool{}, natProofs: map[[32]byte]bool{}}
	if err := guard(); err != nil {
		return nil, ErrScope
	}
	main, err := a.run([]string{"-sr"}, nil)
	if err != nil {
		return nil, err
	}
	nat, err := a.run([]string{"-sn"}, nil)
	if err != nil {
		return nil, err
	}
	if !extendedParent(main, "anchor", "userrules") || !extendedParent(nat, "nat-anchor", "natearly") {
		return nil, ErrScope
	}
	// Only the existing, tightly scoped native default-deny logging digest
	// normalization applies to the root filter. NAT and child rules stay exact.
	a.main = sha256.Sum256([]byte(canonicalNativeRootRules(main)))
	a.mainRaw = sha256.Sum256([]byte(canonicalRules(main)))
	a.observedMain = a.mainRaw
	a.nat = sha256.Sum256([]byte(canonicalRules(nat)))
	a.observedNAT = a.nat
	a.filterDrift, a.natDrift = ExtendedRootUnchanged, ExtendedRootUnchanged
	if err = a.verifyEmpty(); err != nil {
		return nil, err
	}
	return a, nil
}
func tapInterface(name string) bool { return regexp.MustCompile(`^tap[0-9]{1,4}$`).MatchString(name) }
func (a *Extended) run(args []string, input []byte) ([]byte, error) {
	data, err := a.r.run(args, input)
	if len(data) > maxOutput {
		return nil, ErrOutputLimit
	}
	if err != nil {
		return nil, errors.Join(ErrPF, err)
	}
	return data, nil
}

// Only read-only commands are retried. A failed mutation may already have
// committed, so its result must be reconciled against exact expected content.
func (a *Extended) read(args []string) ([]byte, error) {
	var err error
	for attempt := 0; attempt < extendedReadAttempts; attempt++ {
		var data []byte
		data, err = a.run(args, nil)
		if err == nil {
			return data, nil
		}
	}
	return nil, err
}
func (a *Extended) verifyEmpty() error {
	for _, q := range [][]string{{"-a", a.filterAnchor, "-sr"}, {"-a", a.filterAnchor, "-sn"}, {"-a", a.filterAnchor, "-s", "Tables"}, {"-a", a.natAnchor, "-sr"}, {"-a", a.natAnchor, "-sn"}, {"-a", a.natAnchor, "-s", "Tables"}} {
		data, err := a.read(q)
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(data)) != "" {
			return ErrOccupied
		}
	}
	return nil
}
func (a *Extended) VerifyUnchangedMain() error {
	if a == nil {
		return ErrScope
	}
	a.filterDrift, a.natDrift = ExtendedRootNotChecked, ExtendedRootNotChecked
	if err := a.guard(); err != nil {
		return ErrScope
	}
	for _, q := range []struct {
		args   []string
		hash   [32]byte
		filter bool
	}{{[]string{"-sr"}, a.main, true}, {[]string{"-sn"}, a.nat, false}} {
		data, err := a.read(q.args)
		if err != nil {
			if q.filter {
				a.filterDrift = ExtendedRootUnavailable
			} else {
				a.natDrift = ExtendedRootUnavailable
			}
			return err
		}
		canonical := canonicalRules(data)
		rawHash := sha256.Sum256([]byte(canonical))
		if q.filter {
			a.observedMain = rawHash
			a.filterDrift = ExtendedRootUnchanged
			if rawHash != a.mainRaw {
				a.filterDrift = ExtendedRootNativeMetadata
			}
			canonical = canonicalNativeRootRules(data)
		} else {
			a.observedNAT = rawHash
			a.natDrift = ExtendedRootUnchanged
		}
		if sha256.Sum256([]byte(canonical)) != q.hash {
			if q.filter {
				a.filterDrift = ExtendedRootSemanticChange
			} else {
				a.natDrift = ExtendedRootSemanticChange
			}
			return ErrMainChanged
		}
	}
	return nil
}
func (a *Extended) reconcileRuleset(anchor, kind string) ([32]byte, error) {
	var zero [32]byte
	proofs, touched := a.filterProofs, a.filterTouched
	if anchor == a.natAnchor {
		proofs, touched = a.natProofs, a.natTouched
	} else if anchor != a.filterAnchor {
		return zero, ErrScope
	}
	data, err := a.read([]string{"-a", anchor, kind})
	if err != nil {
		return zero, err
	}
	content := canonicalRules(data)
	hash := sha256.Sum256([]byte(content))
	// An empty result also proves that a failed load/flush left nothing behind.
	// Labels alone never authorize a flush: every byte of canonical PF output
	// must match a dry-run of our fixed rules, including all scopes and labels.
	if content != "" && (!touched || !proofs[hash]) {
		return zero, ErrOccupied
	}
	if anchor == a.filterAnchor {
		a.child = hash
		a.childVerified = true
	} else {
		a.natChild = hash
		a.natVerified = true
	}
	return hash, nil
}
func (a *Extended) reconcileOwned() error {
	if err := a.VerifyUnchangedMain(); err != nil {
		return err
	}
	if _, err := a.reconcileRuleset(a.filterAnchor, "-sr"); err != nil {
		return err
	}
	if _, err := a.reconcileRuleset(a.natAnchor, "-sn"); err != nil {
		return err
	}
	for _, q := range [][]string{{"-a", a.filterAnchor, "-sn"}, {"-a", a.natAnchor, "-sr"}, {"-a", a.filterAnchor, "-s", "Tables"}, {"-a", a.natAnchor, "-s", "Tables"}} {
		data, err := a.read(q)
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(data)) != "" {
			return ErrOccupied
		}
	}
	return nil
}
func (a *Extended) verifyOwned() error {
	if err := a.VerifyUnchangedMain(); err != nil {
		return err
	}
	if a.filterTouched && !a.childVerified || a.natTouched && !a.natVerified {
		return ErrOccupied
	}
	for _, q := range []struct {
		anchor, kind string
		hash         [32]byte
		verified     bool
	}{{a.filterAnchor, "-sr", a.child, a.childVerified}, {a.natAnchor, "-sn", a.natChild, a.natVerified}} {
		if !q.verified {
			continue
		}
		data, err := a.run([]string{"-a", q.anchor, q.kind}, nil)
		if err != nil {
			return err
		}
		if sha256.Sum256([]byte(canonicalRules(data))) != q.hash {
			return ErrOccupied
		}
	}
	// Neither test child uses tables or a second ruleset class.
	for _, q := range [][]string{{"-a", a.filterAnchor, "-sn"}, {"-a", a.natAnchor, "-sr"}, {"-a", a.filterAnchor, "-s", "Tables"}, {"-a", a.natAnchor, "-s", "Tables"}} {
		data, err := a.run(q, nil)
		if err != nil {
			return err
		}
		if strings.TrimSpace(string(data)) != "" {
			return ErrOccupied
		}
	}
	return nil
}
func (a *Extended) rules(quarantine bool) []byte {
	var b strings.Builder
	// Keep neighbor discovery available; it carries no application payload.
	fmt.Fprintf(&b, "pass quick on %s inet6 proto ipv6-icmp from { 2001:db8:100::1, 2001:db8:100::10, 2001:db8:100::11 } to { 2001:db8:100::1, 2001:db8:100::10, 2001:db8:100::11, ff02::1:ff00:10, ff02::1:ff00:11 } icmp6-type { neighbrsol, neighbradv } no state\n", a.lan)
	if quarantine {
		for _, q := range []struct{ family, ip string }{{"inet", "192.0.2.10"}, {"inet6", "2001:db8:100::10"}} {
			fmt.Fprintf(&b, "block in quick on %s %s from %s to any\nblock out quick on %s %s from any to %s\n", a.lan, q.family, q.ip, a.lan, q.family, q.ip)
		}
	}
	for _, source := range []int{10, 11} {
		fmt.Fprintf(&b, "pass in quick on %s inet proto tcp from 192.0.2.%d port 49152:65535 to 198.51.100.9 port 45090 flags S/SA keep state (if-bound) label \"%s_%d\"\n", a.lan, source, a.label, source)
	}
	fmt.Fprintf(&b, "pass out quick on %s inet proto tcp from 198.51.100.1 to 198.51.100.9 port 45090 flags S/SA keep state (if-bound) label \"%s_NAT\"\n", a.wan, a.label)
	fmt.Fprintf(&b, "pass in quick on %s inet6 proto ipv6-icmp from { 2001:db8:100::10, 2001:db8:100::11 } to 2001:db8:100::1 icmp6-type echoreq no state\n", a.lan)
	fmt.Fprintf(&b, "pass out quick on %s inet6 proto ipv6-icmp from 2001:db8:100::1 to { 2001:db8:100::10, 2001:db8:100::11 } icmp6-type echorep no state\n", a.lan)
	return []byte(b.String())
}
func (a *Extended) natRules() []byte {
	return []byte(fmt.Sprintf("nat on %s inet proto tcp from { 192.0.2.10, 192.0.2.11 } to 198.51.100.9 port 45090 -> 198.51.100.1\n", a.wan))
}
func (a *Extended) load(anchor, kind string, rules []byte) error {
	if anchor != a.filterAnchor && anchor != a.natAnchor || anchor == a.filterAnchor && kind != "-sr" || anchor == a.natAnchor && kind != "-sn" {
		return ErrScope
	}
	// pfctl prints the parsed, expanded rules during a verbose dry-run. Use
	// that same representation for readback, with optimization disabled in
	// both invocations. Missing/changed output fails before any mutation.
	expected, err := a.run([]string{"-n", "-v", "-o", "none", "-a", anchor, "-f", "-"}, rules)
	if err != nil {
		return err
	}
	content := canonicalRules(expected)
	if content == "" {
		return ErrScope
	}
	hash := sha256.Sum256([]byte(content))
	if anchor == a.filterAnchor {
		a.filterProofs[hash] = true
	} else {
		a.natProofs[hash] = true
	}
	if anchor == a.filterAnchor {
		a.filterTouched = true
		a.childVerified = false
	} else {
		a.natTouched = true
		a.natVerified = false
	}
	_, loadErr := a.run([]string{"-o", "none", "-a", anchor, "-f", "-"}, rules)
	actual, readErr := a.reconcileRuleset(anchor, kind)
	if loadErr != nil || readErr != nil {
		return errors.Join(loadErr, readErr)
	}
	if actual != hash {
		return ErrScope
	}
	return a.VerifyUnchangedMain()
}
func (a *Extended) Install() error {
	if a == nil || a.closed || a.installed || a.filterTouched || a.natTouched {
		return ErrScope
	}
	if err := a.VerifyUnchangedMain(); err != nil {
		return err
	}
	if err := a.verifyEmpty(); err != nil {
		return err
	}
	if err := a.load(a.natAnchor, "-sn", a.natRules()); err != nil {
		return err
	}
	if err := a.load(a.filterAnchor, "-sr", a.rules(false)); err != nil {
		return err
	}
	a.installed = true
	return a.verifyOwned()
}
func validExtendedBlocks(blocks []policy.Block, now time.Time) bool {
	if len(blocks) != 2 || now.IsZero() {
		return false
	}
	seen := map[int]bool{}
	for _, b := range blocks {
		expected := "192.0.2.10"
		if b.Family == 6 {
			expected = "2001:db8:100:0:0:0:0:10"
		} else if b.Family != 4 {
			return false
		}
		expires, err := time.Parse(time.RFC3339Nano, b.ExpiresAt)
		if seen[b.Family] || b.IP != expected || b.Action != "quarantine_host" || b.Alias != "AI_QUARANTINE" || b.ApplicationStatus != "simulation_only" || b.Revision == 0 || !idPattern.MatchString(b.EventID) || !idPattern.MatchString(b.EvidenceID) || b.StateInvalidation != (policy.StateInvalidation{Intent: "matching_host_states", Host: expected}) || err != nil || !expires.After(now) {
			return false
		}
		seen[b.Family] = true
	}
	return true
}
func (a *Extended) ApplyQuarantine(blocks []policy.Block, now time.Time) error {
	if a == nil || !a.installed || a.closed || a.quarantine || !validExtendedBlocks(blocks, now) {
		return ErrInvalidBlock
	}
	if err := a.verifyOwned(); err != nil {
		return err
	}
	// Reserve expiry before a potentially partial load. The harness must clean
	// up even when the adapter reports a command failure.
	a.deadline = now.Add(MaxLease)
	for _, b := range blocks {
		e, _ := time.Parse(time.RFC3339Nano, b.ExpiresAt)
		if e.Before(a.deadline) {
			a.deadline = e
		}
	}
	a.quarantine = true
	if err := a.load(a.filterAnchor, "-sr", a.rules(true)); err != nil {
		return err
	}
	_, err := a.run([]string{"-k", "label", "-k", a.label + "_10"}, nil)
	return err
}
func (a *Extended) ReleaseQuarantine() error {
	if a == nil || !a.installed || a.closed {
		return ErrNotInstalled
	}
	if err := a.verifyOwned(); err != nil {
		return err
	}
	if err := a.load(a.filterAnchor, "-sr", a.rules(false)); err != nil {
		return err
	}
	a.quarantine = false
	a.deadline = time.Time{}
	return a.verifyOwned()
}
func (a *Extended) Expire(now time.Time) error {
	if a == nil || now.IsZero() {
		return ErrScope
	}
	if a.quarantine && !now.Before(a.deadline) {
		return a.ReleaseQuarantine()
	}
	return a.verifyOwned()
}
func (a *Extended) Cleanup() error {
	if a == nil {
		return ErrScope
	}
	if a.closed {
		return nil
	}
	// A foreign child is never flushed, even if that leaves LAB cleanup blocked.
	if err := a.reconcileOwned(); err != nil {
		return err
	}
	if a.filterTouched {
		for _, suffix := range []string{"_10", "_11", "_NAT"} {
			if _, err := a.run([]string{"-k", "label", "-k", a.label + suffix}, nil); err != nil {
				return err
			}
		}
	}
	for _, q := range []struct {
		anchor, kind, query string
		touched             bool
	}{{a.filterAnchor, "rules", "-sr", a.filterTouched}, {a.natAnchor, "nat", "-sn", a.natTouched}} {
		if q.touched {
			if _, err := a.reconcileRuleset(q.anchor, q.query); err != nil {
				return err
			}
			_, flushErr := a.run([]string{"-a", q.anchor, "-F", q.kind}, nil)
			data, err := a.read([]string{"-a", q.anchor, q.query})
			if err != nil {
				return errors.Join(flushErr, err)
			}
			if canonicalRules(data) != "" {
				return errors.Join(flushErr, ErrOccupied)
			}
			if q.anchor == a.filterAnchor {
				a.filterTouched = false
				a.childVerified = false
			} else {
				a.natTouched = false
				a.natVerified = false
			}
		}
	}
	a.filterTouched = false
	a.natTouched = false
	a.childVerified = false
	a.natVerified = false
	if err := a.verifyEmpty(); err != nil {
		return err
	}
	a.closed = true
	var unlockErr error
	if a.unlock != nil {
		unlockErr = a.unlock()
	}
	return errors.Join(a.VerifyUnchangedMain(), unlockErr)
}
