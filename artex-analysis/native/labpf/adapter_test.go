// SPDX-License-Identifier: AGPL-3.0-only
package labpf

import (
	"crypto/sha256"
	"errors"
	"io"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
)

type invocation struct {
	args  []string
	input string
}
type fakePF struct {
	main, rules                          string
	tables                               map[string]bool
	entries                              map[string]bool
	foreign                              map[string]string
	listOverride                         *string
	calls                                []invocation
	fail                                 map[string]int
	afterAddFailure, afterInstallFailure bool
}

func modelPF() *fakePF {
	return &fakePF{main: "block all\nanchor \"userrules/*\" all\n", tables: map[string]bool{}, entries: map[string]bool{}, foreign: map[string]string{}, fail: map[string]int{}}
}
func key(args ...string) string { return strings.Join(args, " ") }
func (f *fakePF) run(args []string, input []byte) ([]byte, error) {
	f.calls = append(f.calls, invocation{append([]string(nil), args...), string(input)})
	k := key(args...)
	if f.fail[k] > 0 {
		f.fail[k]--
		return nil, errors.New("injected_failure")
	}
	if reflect.DeepEqual(args, []string{"-sr"}) {
		return []byte(f.main), nil
	}
	if len(args) == 5 && reflect.DeepEqual(args, []string{"-n", "-a", Anchor, "-f", "-"}) {
		return nil, nil
	}
	if len(args) < 3 || args[0] != "-a" || args[1] != Anchor {
		return nil, errors.New("unsafe_scope")
	}
	if reflect.DeepEqual(args[2:], []string{"-sr"}) {
		return []byte(f.rules), nil
	}
	if reflect.DeepEqual(args[2:], []string{"-s", "Tables"}) {
		if f.listOverride != nil {
			return []byte(*f.listOverride), nil
		}
		var names []string
		for name := range f.tables {
			names = append(names, name)
		}
		sort.Strings(names)
		return []byte(strings.Join(names, "\n")), nil
	}
	if reflect.DeepEqual(args[2:], []string{"-f", "-"}) {
		f.rules = string(input)
		f.tables[SourceTable], f.tables[DestinationTable] = true, true
		if f.afterInstallFailure {
			f.afterInstallFailure = false
			return nil, errors.New("partial_install")
		}
		return nil, nil
	}
	if reflect.DeepEqual(args[2:], []string{"-F", "rules"}) {
		f.rules = ""
		return nil, nil
	}
	if len(args) < 6 || args[2] != "-t" || (args[3] != SourceTable && args[3] != DestinationTable) || args[4] != "-T" {
		return nil, errors.New("unsafe_table")
	}
	table := args[3]
	switch args[5] {
	case "show":
		if output, ok := f.foreign[table]; ok {
			return []byte(output), nil
		}
		if f.entries[table] {
			return []byte("   " + AttackerIP + "\n"), nil
		}
		return nil, nil
	case "kill":
		delete(f.entries, table)
		delete(f.tables, table)
		return nil, nil
	case "add", "delete":
		if len(args) != 7 || args[6] != AttackerIP || !f.tables[table] {
			return nil, errors.New("unsafe_ip")
		}
		if args[5] == "add" {
			f.entries[table] = true
			if f.afterAddFailure {
				f.afterAddFailure = false
				return nil, errors.New("uncertain_add")
			}
		} else {
			delete(f.entries, table)
		}
		return nil, nil
	}
	return nil, errors.New("unexpected_command")
}

var testNow = time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC)

func block(action string, rev uint64) policy.Block {
	return policy.Block{Action: action, Alias: tableFor(action), IP: AttackerIP, Family: 4, ExpiresAt: testNow.Add(900 * time.Second).Format(time.RFC3339Nano), Revision: rev, EventID: "event-1", EvidenceID: "eve-1", ApplicationStatus: "simulation_only", StateInvalidation: policy.StateInvalidation{Intent: "matching_remote_states", Remote: AttackerIP}}
}
func installed(t *testing.T) (*Adapter, *fakePF) {
	t.Helper()
	f := modelPF()
	a, err := newWithRunner("epair7a", f, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if err = a.Install(); err != nil {
		t.Fatal(err)
	}
	return a, f
}

func TestPreflightAndOwnership(t *testing.T) {
	for _, iface := range []string{"", "em0", "epair1b", "epair12345a", "epair1a;id", "epair1a\n", "tap", "tap12345", "tap1;id", "tap1\n", "tap1a"} {
		f := modelPF()
		if _, err := newWithRunner(iface, f, func() error { return nil }); err == nil || len(f.calls) != 0 {
			t.Fatalf("accepted interface %q", iface)
		}
	}
	for _, iface := range []string{"epair1a", "tap0", "tap1234"} {
		f := modelPF()
		a, err := newWithRunner(iface, f, func() error { return nil })
		if err != nil {
			t.Fatalf("valid owned lab interface %q: %v", iface, err)
		}
		if err := a.Install(); err != nil || !strings.Contains(f.rules, " on "+iface+" ") {
			t.Fatalf("interface scope not rendered for %q: %v", iface, err)
		}
		if err := a.Cleanup(); err != nil {
			t.Fatal(err)
		}
	}
	for name, mutate := range map[string]func(*fakePF){
		"uninvoked anchor":   func(f *fakePF) { f.main = "block all\n" },
		"conditional parent": func(f *fakePF) { f.main = `anchor "userrules/*" on em0 all` },
		"existing rules":     func(f *fakePF) { f.rules = "pass all" },
		"existing table":     func(f *fakePF) { f.tables[SourceTable] = true },
		"oversized output":   func(f *fakePF) { f.main = strings.Repeat("x", maxOutput+1) },
	} {
		t.Run(name, func(t *testing.T) {
			f := modelPF()
			mutate(f)
			if _, err := newWithRunner("epair1a", f, func() error { return nil }); err == nil {
				t.Fatal("accepted unsafe preflight")
			}
			if f.rules == "" && len(f.tables) != 0 && name != "existing table" {
				t.Fatal("preflight mutated state")
			}
		})
	}
	f := modelPF()
	if _, err := newWithRunner("epair1a", f, func() error { return ErrScope }); err == nil || len(f.calls) != 0 {
		t.Fatal("guard ignored")
	}
	a, f := installed(t)
	if strings.Count(f.rules, "no state") != 4 || strings.Contains(f.rules, "keep state") || strings.Contains(f.rules, "pass all") || !strings.Contains(f.rules, ControlIP) {
		t.Fatal("unsafe lab rules")
	}
	for _, line := range []string{
		`block in log quick on epair7a inet proto icmp from ` + ControlIP + ` to <` + DestinationTable + `> label "ARTEX_LAB_BLOCK_DESTINATION_LAN"`,
		`pass in quick on epair7a inet proto icmp from ` + ControlIP + ` to ` + AttackerIP + ` no state label "ARTEX_LAB_UPLOAD_IN"`,
		`pass out quick on epair7a inet proto icmp from ` + ControlIP + ` to ` + AttackerIP + ` no state label "ARTEX_LAB_UPLOAD_OUT"`,
	} {
		if !strings.Contains(f.rules, line) {
			t.Fatalf("missing scoped upload rule: %s", line)
		}
	}
	for _, call := range f.calls {
		if len(call.args) == 1 && call.args[0] == "-sr" {
			continue
		}
		if call.args[0] == "-n" {
			continue
		}
		if call.args[0] != "-a" || call.args[1] != Anchor {
			t.Fatalf("escaped child scope: %#v", call)
		}
	}
	f.main += "pass in quick on em0 all\n"
	if !errors.Is(a.VerifyUnchangedMain(), ErrMainChanged) {
		t.Fatal("main change ignored")
	}
	if err := a.Cleanup(); !errors.Is(err, ErrMainChanged) || f.rules != "" || len(f.tables) != 0 {
		t.Fatalf("cleanup did not preserve/check main: %v", err)
	}
}

func TestBothActionsTTLAndCAS(t *testing.T) {
	a, f := installed(t)
	for _, action := range []string{"block_source", "block_destination"} {
		if err := a.Apply(block(action, 1), testNow); err != nil {
			t.Fatal(err)
		}
	}
	if !f.entries[SourceTable] || !f.entries[DestinationTable] {
		t.Fatal("both native actions not installed")
	}
	if err := a.Release("block_source", 2); !errors.Is(err, ErrStaleRevision) || !f.entries[SourceTable] {
		t.Fatal("stale release removed lease")
	}
	if err := a.Expire(testNow.Add(9 * time.Second)); err != nil || len(f.entries) != 2 {
		t.Fatal("expired early")
	}
	if err := a.Expire(testNow.Add(10 * time.Second)); err != nil || len(f.entries) != 0 {
		t.Fatalf("did not expire at independent cap: %v", err)
	}
	b := block("block_source", 2)
	if err := a.Apply(b, testNow.Add(11*time.Second)); !errors.Is(err, ErrStaleRevision) {
		t.Fatal("replayed identity renewed")
	}
	b.EventID, b.EvidenceID = "event-2", "eve-2"
	b.ExpiresAt = testNow.Add(13 * time.Second).Format(time.RFC3339Nano)
	if err := a.Apply(b, testNow.Add(11*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := a.Expire(testNow.Add(13 * time.Second)); err != nil || f.entries[SourceTable] {
		t.Fatal("ignored earlier policy expiry")
	}
	if err := a.Cleanup(); err != nil || f.rules != "" || len(f.tables) != 0 {
		t.Fatal("owned cleanup incomplete")
	}
}

func TestInvalidBlockNeverInvokesPF(t *testing.T) {
	a, f := installed(t)
	for _, mutate := range []func(*policy.Block){
		func(b *policy.Block) { b.Action = "quarantine_host" }, func(b *policy.Block) { b.Alias = "sshguard" },
		func(b *policy.Block) { b.IP = ControlIP }, func(b *policy.Block) { b.IP = AttackerIP + "/32" }, func(b *policy.Block) { b.Family = 6 },
		func(b *policy.Block) { b.ApplicationStatus = "applied" }, func(b *policy.Block) { b.Revision = 0 }, func(b *policy.Block) { b.Revision = policy.MaxSafeInteger + 1 },
		func(b *policy.Block) { b.EventID = "" }, func(b *policy.Block) { b.EvidenceID = "bad\n" },
		func(b *policy.Block) { b.ExpiresAt = testNow.Format(time.RFC3339Nano) }, func(b *policy.Block) { b.ExpiresAt = testNow.Add(604801 * time.Second).Format(time.RFC3339Nano) },
		func(b *policy.Block) { b.StateInvalidation.Host = HostIP }, func(b *policy.Block) { b.StateInvalidation.Remote = ControlIP },
		func(b *policy.Block) { b.StateInvalidation.Intent = "matching_host_states" },
	} {
		b := block("block_source", 1)
		mutate(&b)
		count := len(f.calls)
		if err := a.Apply(b, testNow); !errors.Is(err, ErrInvalidBlock) || len(f.calls) != count {
			t.Fatalf("unsafe block reached PF: %#v %v", b, err)
		}
	}
}

func TestFailureRollbackAndRetry(t *testing.T) {
	t.Run("uncertain add", func(t *testing.T) {
		a, f := installed(t)
		f.afterAddFailure = true
		if err := a.Apply(block("block_source", 1), testNow); err == nil || len(f.entries) != 0 || len(a.leases) != 0 {
			t.Fatal("failed add not rolled back")
		}
		if err := a.Apply(block("block_source", 1), testNow); err != nil {
			t.Fatal("rollback consumed revision")
		}
	})
	t.Run("rollback failure", func(t *testing.T) {
		a, f := installed(t)
		f.afterAddFailure = true
		f.fail[key("-a", Anchor, "-t", SourceTable, "-T", "delete", AttackerIP)] = 1
		if err := a.Apply(block("block_source", 1), testNow); !errors.Is(err, ErrRollback) {
			t.Fatal("rollback failure hidden")
		}
		if err := a.Cleanup(); err != nil || len(f.entries) != 0 {
			t.Fatal("cleanup failed after rollback failure")
		}
	})
	t.Run("install failure", func(t *testing.T) {
		f := modelPF()
		a, err := newWithRunner("epair1a", f, func() error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		f.afterInstallFailure = true
		if err := a.Install(); err == nil || f.rules != "" || len(f.tables) != 0 {
			t.Fatal("partial install not rolled back")
		}
	})
	t.Run("release failure", func(t *testing.T) {
		a, f := installed(t)
		b := block("block_source", 1)
		if err := a.Apply(b, testNow); err != nil {
			t.Fatal(err)
		}
		f.fail[key("-a", Anchor, "-t", SourceTable, "-T", "delete", AttackerIP)] = 1
		if err := a.Release(b.Action, b.Revision); err == nil || len(a.leases) != 1 {
			t.Fatal("failed release consumed lease")
		}
		if err := a.Release(b.Action, b.Revision); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("guard changed", func(t *testing.T) {
		a, f := installed(t)
		a.guard = func() error { return ErrScope }
		count := len(f.calls)
		if err := a.Apply(block("block_source", 1), testNow); !errors.Is(err, ErrScope) || count != len(f.calls) {
			t.Fatal("changed interface reached PF")
		}
	})
	t.Run("new occupancy", func(t *testing.T) {
		f := modelPF()
		a, err := newWithRunner("epair1a", f, func() error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		f.tables[SourceTable] = true
		if err := a.Install(); !errors.Is(err, ErrOccupied) || f.rules != "" {
			t.Fatal("install overwrote new occupancy")
		}
	})
}

func TestSharedBoundedOutput(t *testing.T) {
	budget := &outputBudget{}
	stdout, stderr := &boundedOutput{budget: budget}, &boundedOutput{budget: budget}
	if _, ok := any(stdout).(io.ReaderFrom); ok {
		t.Fatal("ReaderFrom bypass exposed")
	}
	if n, err := io.Copy(stdout, strings.NewReader(strings.Repeat("x", maxOutput-1))); err != nil || n != maxOutput-1 {
		t.Fatal("normal bounded copy failed")
	}
	if _, err := stderr.Write([]byte("xx")); !errors.Is(err, ErrOutputLimit) || !budget.exceeded || stdout.data.Len() != maxOutput-1 || stderr.data.Len() != 0 {
		t.Fatal("shared output cap bypassed")
	}
}

func TestCleanupPreservesChangedChild(t *testing.T) {
	a, f := installed(t)
	original := f.rules
	f.rules += "block in quick on em0 all\n"
	if err := a.Cleanup(); !errors.Is(err, ErrOccupied) || f.rules != original+"block in quick on em0 all\n" || len(f.tables) != 2 {
		t.Fatal("cleanup removed changed child ownership")
	}
	f.rules = original
	if err := a.Cleanup(); err != nil {
		t.Fatal(err)
	}
}

func TestMainHashPreservesQuotedWhitespace(t *testing.T) {
	a, f := installed(t)
	f.main += `pass on em0 all label "two  spaces"`
	a.mainHash = sha256.Sum256([]byte(canonicalRules([]byte(f.main))))
	f.main = strings.ReplaceAll(f.main, "two  spaces", "two spaces")
	if err := a.VerifyUnchangedMain(); !errors.Is(err, ErrMainChanged) {
		t.Fatal("quoted rule content change hidden by canonicalization")
	}
}

func TestOwnershipDriftRefusesMutationAndRetainsLock(t *testing.T) {
	for _, drift := range []string{"rules", "table entries", "extra table"} {
		t.Run(drift, func(t *testing.T) {
			a, f := installed(t)
			released := 0
			a.releaseLock = func() error { released++; return nil }
			original := f.rules
			switch drift {
			case "rules":
				f.rules += "pass all\n"
			case "table entries":
				f.foreign[SourceTable] = ControlIP
			case "extra table":
				f.tables["FOREIGN_TABLE"] = true
			}
			before := len(f.calls)
			if err := a.Apply(block("block_source", 1), testNow); !errors.Is(err, ErrOccupied) {
				t.Fatal("ownership drift accepted")
			}
			if err := a.Cleanup(); !errors.Is(err, ErrOccupied) || released != 0 {
				t.Fatal("cleanup changed foreign state or released ownership lock")
			}
			for _, call := range f.calls[before:] {
				for _, arg := range call.args {
					if arg == "-f" || arg == "-F" || arg == "add" || arg == "delete" || arg == "kill" {
						t.Fatalf("mutated after drift: %#v", call.args)
					}
				}
			}
			f.rules = original
			delete(f.foreign, SourceTable)
			delete(f.tables, "FOREIGN_TABLE")
			if err := a.Cleanup(); err != nil || released != 1 {
				t.Fatal("restored ownership did not clean and unlock")
			}
			if err := a.Cleanup(); err != nil || released != 1 {
				t.Fatal("duplicate cleanup unlocked twice")
			}
		})
	}
}

func TestPreflightStaticStagesPreserveCauses(t *testing.T) {
	for _, test := range []struct {
		name, stage string
		cause       error
		mutate      func(*fakePF)
	}{
		{"main command", "main_rules", ErrPF, func(f *fakePF) { f.fail["-sr"] = 1 }},
		{"parent absent", "parent_anchor", ErrScope, func(f *fakePF) { f.main = "block all" }},
		{"child rules command", "child_rules", ErrPF, func(f *fakePF) { f.fail[key("-a", Anchor, "-sr")] = 1 }},
		{"child rules occupied", "child_rules", ErrOccupied, func(f *fakePF) { f.rules = "pass all" }},
		{"child tables command", "child_tables", ErrPF, func(f *fakePF) { f.fail[key("-a", Anchor, "-s", "Tables")] = 1 }},
		{"child tables occupied", "child_tables", ErrOccupied, func(f *fakePF) { f.tables[SourceTable] = true }},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := modelPF()
			test.mutate(f)
			_, err := newWithRunner("tap0", f, func() error { return nil })
			if err == nil || err.Error() != "lab_pf_preflight_"+test.stage || !errors.Is(err, test.cause) {
				t.Fatalf("wrong diagnostic/cause: %v", err)
			}
		})
	}
	_, err := newWithRunner("tap0", modelPF(), func() error { return errors.New("untrusted diagnostic content") })
	if err == nil || err.Error() != "lab_pf_preflight_interface_guard" || !errors.Is(err, ErrScope) {
		t.Fatal("interface diagnostic/cause missing")
	}
	cause := errors.Join(ErrOccupied, errors.New("untrusted stderr content"))
	err = atStage("lock", cause)
	if err.Error() != "lab_pf_preflight_lock" || !errors.Is(err, ErrOccupied) {
		t.Fatal("lock diagnostic leaked cause text or lost errors.Is")
	}
}

func TestOnlyExactAbsentOwnedChildQueriesAreEmpty(t *testing.T) {
	message := []byte("pfctl: Anchor does not exist.\n")
	for _, args := range [][]string{{"-a", Anchor, "-sr"}, {"-a", Anchor, "-s", "Tables"}} {
		if !absentChildQuery(args, nil, message) {
			t.Fatalf("expected absent read-only child query: %v", args)
		}
		for _, stdout := range [][]byte{[]byte(" "), []byte("pass all\n")} {
			if absentChildQuery(args, stdout, message) {
				t.Fatal("ignored nonempty stdout")
			}
		}
		for _, stderr := range []string{"pfctl: Anchor does not exist.", "pfctl: Anchor does not exist.\r\n", "pfctl: Anchor does not exist.\nextra\n", "pfctl: Permission denied.\n", "", "pfctl: anchor does not exist.\n"} {
			if absentChildQuery(args, nil, []byte(stderr)) {
				t.Fatalf("ignored unexpected diagnostic %q", stderr)
			}
		}
	}
	for _, args := range [][]string{{"-sr"}, {"-a", "foreign", "-sr"}, {"-a", Anchor, "-sTables"}, {"-a", Anchor, "-s", "rules"}, {"-a", Anchor, "-F", "rules"}, {"-a", Anchor, "-f", "-"}, {"-a", Anchor, "-t", SourceTable, "-T", "show"}, {"-a", Anchor, "-sr", "extra"}} {
		if absentChildQuery(args, nil, message) {
			t.Fatalf("ignored nonexact/unsafe scope: %v", args)
		}
	}
}

func TestUnexpectedChildDisappearanceStillRefusesMutation(t *testing.T) {
	a, f := installed(t)
	f.rules = ""
	clear(f.tables)
	if err := a.Apply(block("block_source", 1), testNow); !errors.Is(err, ErrOccupied) {
		t.Fatal("lost installed child treated as empty preflight")
	}
	if err := a.Cleanup(); !errors.Is(err, ErrOccupied) {
		t.Fatal("cleanup ignored installed ownership disappearance")
	}
}

func TestOwnedQualifiedTableNames(t *testing.T) {
	a, f := installed(t)
	listing := SourceTable + "@" + Anchor + "\n" + DestinationTable + "@" + Anchor + "\n"
	f.listOverride = &listing
	b := block("block_source", 1)
	if err := a.Apply(b, testNow); err != nil {
		t.Fatalf("qualified owned tables rejected: %v", err)
	}
	if err := a.Release(b.Action, b.Revision); err != nil {
		t.Fatal(err)
	}
	if err := a.Cleanup(); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsForeignOrDuplicateQualifiedTables(t *testing.T) {
	for _, listing := range []string{
		SourceTable + "@foreign\n" + DestinationTable,
		SourceTable + "@" + Anchor + "/child\n" + DestinationTable,
		SourceTable + "@" + Anchor + "@foreign\n" + DestinationTable,
		SourceTable + "@foreign@" + Anchor + "\n" + DestinationTable,
		"UNKNOWN@" + Anchor + "\n" + DestinationTable,
		SourceTable + "\n" + SourceTable + "@" + Anchor + "\n" + DestinationTable,
		SourceTable + "@" + Anchor + "\n" + SourceTable + "@" + Anchor + "\n" + DestinationTable,
	} {
		t.Run(listing, func(t *testing.T) {
			a, f := installed(t)
			f.listOverride = &listing
			before := len(f.calls)
			if err := a.Apply(block("block_source", 1), testNow); !errors.Is(err, ErrOccupied) {
				t.Fatalf("unsafe table listing accepted: %v", err)
			}
			if err := a.Cleanup(); !errors.Is(err, ErrOccupied) {
				t.Fatal("unsafe table listing permitted cleanup")
			}
			for _, call := range f.calls[before:] {
				for _, arg := range call.args {
					if arg == "-F" || arg == "add" || arg == "delete" || arg == "kill" {
						t.Fatal("unsafe table listing reached mutation")
					}
				}
			}
		})
	}
}
