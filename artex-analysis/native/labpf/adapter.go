// SPDX-License-Identifier: AGPL-3.0-only
// Package labpf is an explicit, IPv4-only PF experiment for an owned LAB.
// It never installs production firewall policy. Expire must be called by the
// harness; process death is not an independent lease-expiry mechanism.
package labpf

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
)

const (
	HostIP           = "203.0.113.1"
	AttackerIP       = "203.0.113.9"
	ControlIP        = "203.0.113.10"
	Anchor           = "userrules/artex_lab"
	SourceTable      = "AI_SUSPECT_SOURCES"
	DestinationTable = "AI_SUSPECT_DESTS"
	MaxLease         = 10 * time.Second
	maxOutput        = 64 * 1024
)

var (
	ErrUnsupportedPlatform = errors.New("lab_pf_requires_freebsd")
	ErrScope               = errors.New("invalid_lab_pf_scope")
	ErrPF                  = errors.New("lab_pf_command_failed")
	ErrOccupied            = errors.New("lab_pf_anchor_occupied")
	ErrMainChanged         = errors.New("lab_pf_main_rules_changed")
	ErrNotInstalled        = errors.New("lab_pf_not_installed")
	ErrInvalidBlock        = errors.New("invalid_lab_pf_block")
	ErrStaleRevision       = errors.New("stale_lab_pf_revision")
	ErrRollback            = errors.New("lab_pf_rollback_failed")
	ErrOutputLimit         = errors.New("lab_pf_output_limit")
	ErrModeConflict        = errors.New("mixed_lab_pf_operation_modes")
	ifacePattern           = regexp.MustCompile(`^(epair[0-9]{1,4}a|tap[0-9]{1,4})$`)
	idPattern              = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
)

type runner interface {
	run(args []string, input []byte) ([]byte, error)
}

// Error text contains only a fixed internal stage, never command output or
// runner error strings. Unwrap preserves errors.Is for the stable causes.
type preflightError struct {
	stage string
	cause error
}

func (e *preflightError) Error() string       { return "lab_pf_preflight_" + e.stage }
func (e *preflightError) Unwrap() error       { return e.cause }
func atStage(stage string, cause error) error { return &preflightError{stage: stage, cause: cause} }

type lease struct {
	revision uint64
	deadline time.Time
}

type Adapter struct {
	mu                         sync.Mutex
	iface                      string
	runner                     runner
	guard                      func() error
	releaseLock                func() error
	mainHash                   [32]byte
	childHash                  [32]byte
	childVerified              bool
	installed, touched, closed bool
	leases                     map[string]lease
	revisions                  map[string]uint64
	seen                       map[string]bool
	lastNow                    time.Time
	mode                       operationMode
	operators                  map[string]operatorIntent
	nativeAllowance            bool
}

// NewNativeAllowance is only for the native-rule LAB harness. Its fixed pass
// rules do not terminate evaluation before the native floating containment.
// Both child block tables remain empty throughout that harness.
func NewNativeAllowance(iface string) (*Adapter, error) {
	a, err := New(iface)
	if err != nil {
		return nil, err
	}
	main, err := a.run([]string{"-sr"}, nil)
	if err != nil || sha256.Sum256([]byte(canonicalNativeRootRules(main))) != a.mainHash {
		return nil, errors.Join(ErrMainChanged, err, a.Cleanup())
	}
	a.nativeAllowance = true
	a.mainHash = sha256.Sum256([]byte(canonicalNativeRootRules(main)))
	return a, nil
}

// The native filter reload adds its xxh3 configuration digest as a logging label
// on four default-deny rules. Alias persistence legitimately changes that label.
// Normalize only this exact native label: actions, scope, order, identifiers,
// every other label and all actual packet tags remain integrity-checked.
var nativeDenyDigest = regexp.MustCompile(`(?m)^(block drop (?:in|out) log inet6? all label "descr=Default deny rule IPv[46]" label "tags=ruleset:)[0-9a-f]{16}(" ridentifier 100000010[3-6])$`)

func canonicalNativeRootRules(data []byte) string {
	return nativeDenyDigest.ReplaceAllString(canonicalRules(data), "${1}CONFIG_DIGEST${2}")
}

// newWithRunner is private: only the platform constructor can install the real
// executor and interface guard. Tests use an in-memory PF model.
func newWithRunner(iface string, r runner, guard func() error) (*Adapter, error) {
	if !ifacePattern.MatchString(iface) || r == nil || guard == nil {
		return nil, atStage("interface_guard", ErrScope)
	}
	a := &Adapter{iface: iface, runner: r, guard: guard, leases: map[string]lease{}, revisions: map[string]uint64{}, seen: map[string]bool{}}
	if err := guard(); err != nil {
		return nil, atStage("interface_guard", ErrScope)
	}
	main, err := a.run([]string{"-sr"}, nil)
	if err != nil {
		return nil, atStage("main_rules", err)
	}
	canonical := canonicalNativeRootRules(main)
	parent := false
	for _, line := range strings.Split(canonical, "\n") {
		if line == `anchor "userrules/*" all` || line == `anchor "userrules/*"` {
			parent = true
		}
	}
	if !parent {
		return nil, atStage("parent_anchor", ErrScope)
	}
	a.mainHash = sha256.Sum256([]byte(canonical))
	if err := a.emptyChild(); err != nil {
		return nil, err
	}
	return a, nil
}

func canonicalRules(data []byte) string {
	var lines []string
	for _, line := range strings.Split(string(data), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, "\n")
}

// pfSense reports an absent child anchor as an error for these two read-only
// queries. Only the exact fixed English diagnostic and exact owned scope may
// represent an empty result; all mutation and post-install checks stay strict.
func absentChildQuery(args []string, stdout, stderr []byte) bool {
	if len(stdout) != 0 || string(stderr) != "pfctl: Anchor does not exist.\n" {
		return false
	}
	if len(args) == 3 {
		return args[0] == "-a" && (args[1] == Anchor || extendedOwnedAnchor(args[1])) && (args[2] == "-sr" || args[2] == "-sn")
	}
	return len(args) == 4 && args[0] == "-a" && (args[1] == Anchor || extendedOwnedAnchor(args[1])) && args[2] == "-s" && args[3] == "Tables"
}

func (a *Adapter) run(args []string, input []byte) ([]byte, error) {
	if a == nil || a.runner == nil {
		return nil, ErrScope
	}
	output, err := a.runner.run(args, input)
	if len(output) > maxOutput {
		return nil, ErrOutputLimit
	}
	if err != nil {
		return nil, errors.Join(ErrPF, err)
	}
	return output, nil
}

func (a *Adapter) emptyChild() error {
	rules, err := a.run([]string{"-a", Anchor, "-sr"}, nil)
	if err != nil {
		return atStage("child_rules", err)
	}
	if canonicalRules(rules) != "" {
		return atStage("child_rules", ErrOccupied)
	}
	tables, err := a.run([]string{"-a", Anchor, "-s", "Tables"}, nil)
	if err != nil {
		return atStage("child_tables", err)
	}
	// Refusing even pre-existing empty tables preserves their ownership.
	if strings.TrimSpace(string(tables)) != "" {
		return atStage("child_tables", ErrOccupied)
	}
	return nil
}

func (a *Adapter) rules() []byte {
	rules := fmt.Sprintf(`table <%s> persist counters
table <%s> persist counters
block in log quick on %s inet proto icmp from <%s> to %s label "ARTEX_LAB_BLOCK_SOURCE"
block out log quick on %s inet proto icmp from %s to <%s> label "ARTEX_LAB_BLOCK_DESTINATION"
block in log quick on %s inet proto icmp from %s to <%s> label "ARTEX_LAB_BLOCK_DESTINATION_LAN"
pass in quick on %s inet proto icmp from { %s, %s } to %s no state label "ARTEX_LAB_BASELINE_IN"
pass out quick on %s inet proto icmp from %s to { %s, %s } no state label "ARTEX_LAB_BASELINE_OUT"
pass in quick on %s inet proto icmp from %s to %s no state label "ARTEX_LAB_UPLOAD_IN"
pass out quick on %s inet proto icmp from %s to %s no state label "ARTEX_LAB_UPLOAD_OUT"
`, SourceTable, DestinationTable, a.iface, SourceTable, HostIP, a.iface, HostIP, DestinationTable,
		a.iface, ControlIP, DestinationTable,
		a.iface, AttackerIP, ControlIP, HostIP, a.iface, HostIP, AttackerIP, ControlIP,
		a.iface, ControlIP, AttackerIP, a.iface, ControlIP, AttackerIP)
	if a.nativeAllowance {
		rules = strings.ReplaceAll(rules, "pass in quick ", "pass in ")
		rules = strings.ReplaceAll(rules, "pass out quick ", "pass out ")
	}
	return []byte(rules)
}

func (a *Adapter) verifyMain() error {
	main, err := a.run([]string{"-sr"}, nil)
	if err != nil {
		return err
	}
	canonical := canonicalNativeRootRules(main)
	if sha256.Sum256([]byte(canonical)) != a.mainHash {
		return ErrMainChanged
	}
	return nil
}

func (a *Adapter) VerifyUnchangedMain() error {
	if a == nil {
		return ErrScope
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.verifyMain()
}

func (a *Adapter) Install() error {
	if a == nil || a.guard == nil || a.runner == nil {
		return ErrScope
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed || a.installed || a.touched {
		return ErrOccupied
	}
	if err := a.guard(); err != nil {
		return ErrScope
	}
	if err := a.verifyMain(); err != nil {
		return err
	}
	if err := a.emptyChild(); err != nil {
		return err
	}
	rules := a.rules()
	if _, err := a.run([]string{"-n", "-a", Anchor, "-f", "-"}, rules); err != nil {
		return err
	}
	a.touched = true
	if _, err := a.run([]string{"-a", Anchor, "-f", "-"}, rules); err != nil {
		return a.installFailure(err)
	}
	if err := a.verifyMain(); err != nil {
		return a.installFailure(err)
	}
	child, err := a.run([]string{"-a", Anchor, "-sr"}, nil)
	if err != nil {
		return a.installFailure(err)
	}
	for _, label := range []string{"ARTEX_LAB_BLOCK_SOURCE", "ARTEX_LAB_BLOCK_DESTINATION", "ARTEX_LAB_BLOCK_DESTINATION_LAN", "ARTEX_LAB_BASELINE_IN", "ARTEX_LAB_BASELINE_OUT", "ARTEX_LAB_UPLOAD_IN", "ARTEX_LAB_UPLOAD_OUT"} {
		if !strings.Contains(string(child), `label "`+label+`"`) {
			return a.installFailure(ErrScope)
		}
	}
	if !strings.Contains(string(child), " on "+a.iface+" ") || strings.Contains(string(child), "keep state") || strings.Count(string(child), "no state") < 4 {
		return a.installFailure(ErrScope)
	}
	a.childHash, a.childVerified = sha256.Sum256([]byte(canonicalRules(child))), true
	for _, table := range []string{SourceTable, DestinationTable} {
		if err := a.verifyTable(table, false); err != nil {
			return a.installFailure(err)
		}
	}
	a.installed = true
	return nil
}

func (a *Adapter) installFailure(cause error) error {
	if err := a.cleanupOwned(); err != nil {
		return errors.Join(cause, ErrRollback, err)
	}
	a.closed = true
	return errors.Join(cause, a.unlock())
}

func (a *Adapter) unlock() error {
	if a.releaseLock == nil {
		return nil
	}
	if err := a.releaseLock(); err != nil {
		return err
	}
	a.releaseLock = nil
	return nil
}

func (a *Adapter) verifyChild() error {
	if !a.childVerified {
		return nil
	}
	child, err := a.run([]string{"-a", Anchor, "-sr"}, nil)
	if err != nil {
		return err
	}
	if sha256.Sum256([]byte(canonicalRules(child))) != a.childHash {
		return ErrOccupied
	}
	return nil
}

func (a *Adapter) ownedTables(strict bool) (map[string]bool, error) {
	if err := a.verifyChild(); err != nil {
		return nil, err
	}
	output, err := a.run([]string{"-a", Anchor, "-s", "Tables"}, nil)
	if err != nil {
		return nil, err
	}
	tables := map[string]bool{}
	for _, name := range strings.Fields(string(output)) {
		// pfSense may qualify table listings with their owning anchor. Only
		// this exact suffix is equivalent to our unqualified fixed names.
		name = strings.TrimSuffix(name, "@"+Anchor)
		if name != SourceTable && name != DestinationTable || tables[name] {
			return nil, ErrOccupied
		}
		tables[name] = true
	}
	if strict && len(tables) != 2 {
		return nil, ErrOccupied
	}
	for _, action := range []string{"block_source", "block_destination"} {
		table := tableFor(action)
		if !tables[table] {
			continue
		}
		output, err := a.run([]string{"-a", Anchor, "-t", table, "-T", "show"}, nil)
		if err != nil {
			return nil, err
		}
		fields := strings.Fields(string(output))
		if len(fields) > 1 || len(fields) == 1 && fields[0] != AttackerIP {
			return nil, ErrOccupied
		}
		_, present := a.leases[action]
		if strict && present != (len(fields) == 1) {
			return nil, ErrOccupied
		}
	}
	return tables, nil
}

func tableFor(action string) string {
	switch action {
	case "block_source":
		return SourceTable
	case "block_destination":
		return DestinationTable
	default:
		return ""
	}
}

func (a *Adapter) verifyTable(table string, present bool) error {
	output, err := a.run([]string{"-a", Anchor, "-t", table, "-T", "show"}, nil)
	if err != nil {
		return err
	}
	fields := strings.Fields(string(output))
	if !present && len(fields) == 0 || present && len(fields) == 1 && fields[0] == AttackerIP {
		return nil
	}
	return ErrOccupied
}

func (a *Adapter) Apply(block policy.Block, now time.Time) error {
	if a == nil {
		return ErrScope
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.installed || a.closed {
		return ErrNotInstalled
	}
	if a.mode == operatorMode {
		return ErrModeConflict
	}
	table := tableFor(block.Action)
	expires, err := time.Parse(time.RFC3339Nano, block.ExpiresAt)
	if table == "" || block.Alias != table || block.IP != AttackerIP || block.Family != 4 || block.ApplicationStatus != "simulation_only" ||
		block.Revision == 0 || block.Revision > policy.MaxSafeInteger || !idPattern.MatchString(block.EventID) || !idPattern.MatchString(block.EvidenceID) ||
		block.StateInvalidation != (policy.StateInvalidation{Intent: "matching_remote_states", Remote: AttackerIP}) ||
		err != nil || now.IsZero() || !expires.After(now) || expires.After(now.Add(604800*time.Second)) || now.Before(a.lastNow) {
		return ErrInvalidBlock
	}
	key := block.Action + "|" + block.EventID + "|" + block.EvidenceID
	if block.Revision <= a.revisions[block.Action] || a.seen[key] {
		return ErrStaleRevision
	}
	if len(a.seen) >= 128 {
		return ErrInvalidBlock
	}
	a.mode = regularMode
	if err := a.guard(); err != nil {
		return ErrScope
	}
	if err := a.verifyMain(); err != nil {
		return err
	}
	if _, err := a.ownedTables(true); err != nil {
		return err
	}
	_, existed := a.leases[block.Action]
	if err := a.verifyTable(table, existed); err != nil {
		return err
	}
	rollback := func(cause error) error {
		if existed {
			return cause
		}
		if _, err := a.ownedTables(false); err != nil {
			return errors.Join(cause, ErrRollback, err)
		}
		if _, err := a.run([]string{"-a", Anchor, "-t", table, "-T", "delete", AttackerIP}, nil); err != nil {
			return errors.Join(cause, ErrRollback, err)
		}
		if err := a.verifyTable(table, false); err != nil {
			return errors.Join(cause, ErrRollback, err)
		}
		return cause
	}
	if _, err := a.run([]string{"-a", Anchor, "-t", table, "-T", "add", AttackerIP}, nil); err != nil {
		return rollback(err)
	}
	if err := a.verifyTable(table, true); err != nil {
		return rollback(err)
	}
	if err := a.verifyMain(); err != nil {
		return rollback(err)
	}
	if err := a.verifyChild(); err != nil {
		return rollback(err)
	}
	deadline := now.Add(MaxLease)
	if expires.Before(deadline) {
		deadline = expires
	}
	a.leases[block.Action] = lease{revision: block.Revision, deadline: deadline}
	a.revisions[block.Action], a.seen[key], a.lastNow = block.Revision, true, now
	return nil
}

func (a *Adapter) release(action string, revision uint64) error {
	entry, ok := a.leases[action]
	if tableFor(action) == "" || revision == 0 {
		return ErrInvalidBlock
	}
	if !ok || entry.revision != revision {
		return ErrStaleRevision
	}
	table := tableFor(action)
	if err := a.verifyTable(table, true); err != nil {
		return err
	}
	if _, err := a.run([]string{"-a", Anchor, "-t", table, "-T", "delete", AttackerIP}, nil); err != nil {
		return err
	}
	if err := a.verifyTable(table, false); err != nil {
		return err
	}
	delete(a.leases, action)
	return nil
}

func (a *Adapter) Release(action string, revision uint64) error {
	if a == nil {
		return ErrScope
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.installed || a.closed {
		return ErrNotInstalled
	}
	if a.mode == operatorMode {
		return ErrModeConflict
	}
	if err := a.verifyMain(); err != nil {
		return err
	}
	if _, err := a.ownedTables(true); err != nil {
		return err
	}
	if err := a.release(action, revision); err != nil {
		return err
	}
	return a.verifyMain()
}

func (a *Adapter) Expire(now time.Time) error {
	if a == nil {
		return ErrScope
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.installed || a.closed {
		return ErrNotInstalled
	}
	if now.IsZero() || now.Before(a.lastNow) {
		return ErrInvalidBlock
	}
	if a.mode == operatorMode {
		return a.expireOperator(now)
	}
	if err := a.verifyMain(); err != nil {
		return err
	}
	if _, err := a.ownedTables(true); err != nil {
		return err
	}
	for _, action := range []string{"block_source", "block_destination"} {
		if entry, ok := a.leases[action]; ok && !now.Before(entry.deadline) {
			if err := a.release(action, entry.revision); err != nil {
				return err
			}
		}
	}
	a.lastNow = now
	return a.verifyMain()
}

func (a *Adapter) cleanupOwned() error {
	if !a.touched {
		return nil
	}
	tables, err := a.ownedTables(false)
	if err != nil {
		return err
	}
	// Only our fixed child is affected. No state, NAT, main-rule, or global
	// table flush is available anywhere in this adapter.
	if _, err := a.run([]string{"-a", Anchor, "-F", "rules"}, nil); err != nil {
		return err
	}
	a.childHash, a.childVerified = sha256.Sum256(nil), true
	var result error
	for _, table := range []string{SourceTable, DestinationTable} {
		if !tables[table] {
			continue
		}
		if _, err := a.run([]string{"-a", Anchor, "-t", table, "-T", "kill"}, nil); err != nil {
			result = errors.Join(result, err)
		}
	}
	if result == nil {
		a.touched, a.installed = false, false
		a.childVerified = false
		clear(a.leases)
		clear(a.operators)
	}
	return result
}

func (a *Adapter) Cleanup() error {
	if a == nil {
		return ErrScope
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	mainErr := a.verifyMain()
	if err := a.cleanupOwned(); err != nil {
		return errors.Join(mainErr, err)
	}
	a.closed = true
	return errors.Join(mainErr, a.verifyMain(), a.unlock())
}
