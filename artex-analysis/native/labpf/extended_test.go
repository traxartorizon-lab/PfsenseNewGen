// SPDX-License-Identifier: AGPL-3.0-only
package labpf

import (
	"errors"
	"strings"
	"testing"
)

type extendedFakePF struct {
	main, nat string
	children  map[string]map[string]string
	calls     [][]string
	hook      func([]string, []byte) (bool, []byte, error)
}

func extendedArgument(args []string, name string) string {
	for i, arg := range args {
		if arg == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}
func extendedHasArgument(args []string, name string) bool {
	for _, arg := range args {
		if arg == name {
			return true
		}
	}
	return false
}
func (f *extendedFakePF) child(anchor string) map[string]string {
	if f.children[anchor] == nil {
		f.children[anchor] = map[string]string{}
	}
	return f.children[anchor]
}
func (f *extendedFakePF) load(anchor string, input []byte) {
	kind := "-sr"
	if strings.HasPrefix(string(input), "nat ") {
		kind = "-sn"
	}
	// Simulate PF's normalized representation rather than echoing the input.
	f.child(anchor)[kind] = strings.ReplaceAll(string(input), "proto tcp", "proto 6")
}
func (f *extendedFakePF) run(args []string, input []byte) ([]byte, error) {
	f.calls = append(f.calls, append([]string(nil), args...))
	if f.hook != nil {
		if handled, data, err := f.hook(args, input); handled {
			return data, err
		}
	}
	anchor := extendedArgument(args, "-a")
	if anchor == "" {
		switch {
		case extendedHasArgument(args, "-k"):
			return nil, nil
		case extendedHasArgument(args, "-sr"):
			return []byte(f.main), nil
		case extendedHasArgument(args, "-sn"):
			return []byte(f.nat), nil
		}
	}
	if extendedHasArgument(args, "-f") {
		if extendedHasArgument(args, "-n") {
			return []byte(strings.ReplaceAll(string(input), "proto tcp", "proto 6")), nil
		}
		f.load(anchor, input)
		return nil, nil
	}
	if kind := extendedArgument(args, "-F"); kind != "" {
		query := "-sr"
		if kind == "nat" {
			query = "-sn"
		} else if kind != "rules" {
			return nil, errors.New("unexpected_flush")
		}
		f.child(anchor)[query] = ""
		return nil, nil
	}
	for _, query := range []string{"-sr", "-sn"} {
		if extendedHasArgument(args, query) {
			return []byte(f.child(anchor)[query]), nil
		}
	}
	if extendedArgument(args, "-s") == "Tables" {
		return []byte(f.child(anchor)["tables"]), nil
	}
	return nil, errors.New("unexpected_extended_command")
}
func newExtendedTest(t *testing.T) (*Extended, *extendedFakePF) {
	t.Helper()
	f := &extendedFakePF{main: `anchor "userrules/*" all`, nat: `nat-anchor "natearly/*" all`, children: map[string]map[string]string{}}
	a, err := newExtended("tap41", "tap42", "ARTEX_EXT_0123456789abcdef", f, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	return a, f
}
func assertExtendedEmpty(t *testing.T, a *Extended, f *extendedFakePF) {
	t.Helper()
	for _, anchor := range []string{a.filterAnchor, a.natAnchor} {
		for _, kind := range []string{"-sr", "-sn", "tables"} {
			if strings.TrimSpace(f.child(anchor)[kind]) != "" {
				t.Fatalf("left %s %s installed", anchor, kind)
			}
		}
	}
	for _, args := range f.calls {
		if extendedHasArgument(args, "-F") && !extendedOwnedAnchor(extendedArgument(args, "-a")) {
			t.Fatalf("unscoped flush: %v", args)
		}
		if extendedHasArgument(args, "-k") && (len(args) != 4 || args[1] != "label" || !strings.HasPrefix(args[3], a.label+"_")) {
			t.Fatalf("unscoped state kill: %v", args)
		}
	}
}
func assertExtendedNoCleanupMutation(t *testing.T, f *extendedFakePF, start int) {
	t.Helper()
	for _, args := range f.calls[start:] {
		if extendedHasArgument(args, "-F") || extendedHasArgument(args, "-k") {
			t.Fatalf("cleanup mutated unproved scope: %v", args)
		}
	}
}

func TestExtendedCleanupReconcilesCommittedLoadError(t *testing.T) {
	for _, kind := range []string{"filter", "nat"} {
		t.Run(kind, func(t *testing.T) {
			a, f := newExtendedTest(t)
			target := a.filterAnchor
			if kind == "nat" {
				target = a.natAnchor
			}
			injected := errors.New("load_failed_after_commit")
			failed := false
			f.hook = func(args []string, input []byte) (bool, []byte, error) {
				if !failed && extendedArgument(args, "-a") == target && extendedHasArgument(args, "-f") && !extendedHasArgument(args, "-n") {
					failed = true
					f.load(target, input)
					return true, nil, injected
				}
				return false, nil, nil
			}
			if err := a.Install(); !errors.Is(err, injected) {
				t.Fatalf("lost load failure: %v", err)
			}
			if err := a.Cleanup(); err != nil {
				t.Fatalf("owned committed rules not recovered: %v", err)
			}
			assertExtendedEmpty(t, a, f)
		})
	}
}

func TestExtendedCleanupRetriesReadbackAfterBoundedLoadFailure(t *testing.T) {
	a, f := newExtendedTest(t)
	injected := errors.New("readback_failed")
	remaining, failed := 0, 0
	f.hook = func(args []string, input []byte) (bool, []byte, error) {
		if extendedArgument(args, "-a") != a.filterAnchor {
			return false, nil, nil
		}
		if extendedHasArgument(args, "-f") && !extendedHasArgument(args, "-n") {
			f.load(a.filterAnchor, input)
			remaining = extendedReadAttempts
			return true, nil, nil
		}
		if extendedHasArgument(args, "-sr") && remaining > 0 {
			remaining--
			failed++
			return true, nil, injected
		}
		return false, nil, nil
	}
	if err := a.Install(); !errors.Is(err, injected) {
		t.Fatalf("readback failure not reported: %v", err)
	}
	if failed != extendedReadAttempts {
		t.Fatalf("unbounded/absent retries: %d", failed)
	}
	if err := a.Cleanup(); err != nil {
		t.Fatalf("cleanup did not recheck ownership: %v", err)
	}
	assertExtendedEmpty(t, a, f)
}

func TestExtendedCleanupPreservesUnprovedRulesAfterPersistentReadFailure(t *testing.T) {
	a, f := newExtendedTest(t)
	if err := a.Install(); err != nil {
		t.Fatal(err)
	}
	injected := errors.New("persistent_read_failure")
	reads := 0
	start := len(f.calls)
	f.hook = func(args []string, _ []byte) (bool, []byte, error) {
		if extendedArgument(args, "-a") == a.filterAnchor && extendedHasArgument(args, "-sr") {
			reads++
			return true, nil, injected
		}
		return false, nil, nil
	}
	if err := a.Cleanup(); !errors.Is(err, injected) {
		t.Fatalf("missing cleanup failure: %v", err)
	}
	if reads != extendedReadAttempts {
		t.Fatalf("cleanup read count = %d", reads)
	}
	assertExtendedNoCleanupMutation(t, f, start)
	if f.child(a.natAnchor)["-sn"] == "" || f.child(a.filterAnchor)["-sr"] == "" {
		t.Fatal("unproved rules unexpectedly removed")
	}
}

func TestExtendedCleanupRejectsForeignContentWithOwnedLabels(t *testing.T) {
	for _, kind := range []string{"filter", "nat", "tables"} {
		t.Run(kind, func(t *testing.T) {
			a, f := newExtendedTest(t)
			if err := a.Install(); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "filter":
				f.child(a.filterAnchor)["-sr"] = strings.ReplaceAll(f.child(a.filterAnchor)["-sr"], "from 192.0.2.10 ", "from 192.0.2.99 ")
			case "nat":
				f.child(a.natAnchor)["-sn"] = strings.ReplaceAll(f.child(a.natAnchor)["-sn"], "198.51.100.9", "198.51.100.90")
			case "tables":
				f.child(a.natAnchor)["tables"] = "foreign_table"
			}
			start := len(f.calls)
			if err := a.Cleanup(); !errors.Is(err, ErrOccupied) {
				t.Fatalf("foreign content accepted: %v", err)
			}
			assertExtendedNoCleanupMutation(t, f, start)
		})
	}
}

func TestExtendedCleanupRejectsForeignReplacementAfterFailedLoad(t *testing.T) {
	a, f := newExtendedTest(t)
	replaced := false
	f.hook = func(args []string, input []byte) (bool, []byte, error) {
		if !replaced && extendedArgument(args, "-a") == a.filterAnchor && extendedHasArgument(args, "-f") && !extendedHasArgument(args, "-n") {
			replaced = true
			f.load(a.filterAnchor, []byte(strings.ReplaceAll(string(input), "from 192.0.2.10 ", "from 192.0.2.99 ")))
			return true, nil, errors.New("uncertain_load")
		}
		return false, nil, nil
	}
	if err := a.Install(); !errors.Is(err, ErrOccupied) {
		t.Fatalf("foreign replacement not detected: %v", err)
	}
	start := len(f.calls)
	if err := a.Cleanup(); !errors.Is(err, ErrOccupied) {
		t.Fatalf("foreign replacement accepted at cleanup: %v", err)
	}
	assertExtendedNoCleanupMutation(t, f, start)
}

func TestExtendedCleanupReconcilesCommittedFlushError(t *testing.T) {
	a, f := newExtendedTest(t)
	if err := a.Install(); err != nil {
		t.Fatal(err)
	}
	failed := false
	f.hook = func(args []string, _ []byte) (bool, []byte, error) {
		if !failed && extendedArgument(args, "-a") == a.filterAnchor && extendedArgument(args, "-F") == "rules" {
			failed = true
			f.child(a.filterAnchor)["-sr"] = ""
			return true, nil, errors.New("flush_failed_after_commit")
		}
		return false, nil, nil
	}
	if err := a.Cleanup(); err != nil {
		t.Fatalf("proved empty flush rejected: %v", err)
	}
	assertExtendedEmpty(t, a, f)
}

func TestExtendedMissingDryRunProofRefusesMutation(t *testing.T) {
	a, f := newExtendedTest(t)
	f.hook = func(args []string, _ []byte) (bool, []byte, error) {
		if extendedHasArgument(args, "-n") {
			return true, nil, nil
		}
		return false, nil, nil
	}
	if err := a.Install(); !errors.Is(err, ErrScope) {
		t.Fatalf("missing dry-run content accepted: %v", err)
	}
	for _, args := range f.calls {
		if extendedHasArgument(args, "-f") && !extendedHasArgument(args, "-n") {
			t.Fatalf("mutated without expected content: %v", args)
		}
	}
	if err := a.Cleanup(); err != nil {
		t.Fatal(err)
	}
}
