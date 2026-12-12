// SPDX-License-Identifier: AGPL-3.0-only
package labpf

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func extendedNativeMain() string {
	var lines []string
	for i, rule := range []struct{ direction, family string }{{"in", "4"}, {"out", "4"}, {"in", "6"}, {"out", "6"}} {
		inet := "inet"
		if rule.family == "6" {
			inet = "inet6"
		}
		lines = append(lines, fmt.Sprintf(`block drop %s log %s all label "descr=Default deny rule IPv%s" label "tags=ruleset:ca3742f7ea51ddb3" ridentifier %d`, rule.direction, inet, rule.family, 1000000103+i))
	}
	return strings.Join(lines, "\n") + "\n" + `anchor "userrules/*" all`
}

func extendedNativeTest(t *testing.T) (*Extended, *extendedFakePF) {
	t.Helper()
	f := &extendedFakePF{main: extendedNativeMain(), nat: `nat-anchor "natearly/*" all`, children: map[string]map[string]string{}}
	a, err := newExtended("tap41", "tap42", "ARTEX_EXT_0123456789abcdef", f, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	return a, f
}

func TestExtendedOnlyNativeDefaultDenyDigestRefreshAccepted(t *testing.T) {
	a, f := extendedNativeTest(t)
	if err := a.Install(); err != nil {
		t.Fatal(err)
	}
	f.main = strings.ReplaceAll(f.main, "ca3742f7ea51ddb3", "57722df7976092ea")
	if err := a.VerifyUnchangedMain(); err != nil {
		t.Fatal("native logging metadata rejected", err)
	}
	audit := a.Audit()
	if audit.FilterRootDrift != ExtendedRootNativeMetadata || audit.NATRootDrift != ExtendedRootUnchanged || audit.FilterRootOriginalSHA256 == audit.FilterRootObservedSHA256 {
		t.Fatal("missing typed metadata-only diagnostic", audit)
	}
	if err := a.Cleanup(); err != nil {
		t.Fatal("proved owned cleanup blocked by logging metadata", err)
	}
	assertExtendedEmpty(t, a, f)
}

func TestExtendedForeignRootChangesStillRefuseCleanup(t *testing.T) {
	for name, change := range map[string]func(*extendedFakePF){
		"action": func(f *extendedFakePF) { f.main = strings.Replace(f.main, "block drop", "pass", 1) },
		"scope": func(f *extendedFakePF) {
			f.main = strings.Replace(f.main, "inet all", "inet from 192.0.2.99 to any", 1)
		},
		"label":      func(f *extendedFakePF) { f.main = strings.Replace(f.main, "Default deny rule", "Foreign rule", 1) },
		"identifier": func(f *extendedFakePF) { f.main = strings.Replace(f.main, "1000000103", "1900010101", 1) },
		"packet tag": func(f *extendedFakePF) { f.main += ` tag "ruleset:57722df7976092ea"` },
		"order": func(f *extendedFakePF) {
			lines := strings.Split(f.main, "\n")
			lines[0], lines[1] = lines[1], lines[0]
			f.main = strings.Join(lines, "\n")
		},
		"nat": func(f *extendedFakePF) { f.nat += "\n" + `nat on tap42 inet from 192.0.2.99 to any -> 198.51.100.1` },
	} {
		t.Run(name, func(t *testing.T) {
			a, f := extendedNativeTest(t)
			if err := a.Install(); err != nil {
				t.Fatal(err)
			}
			change(f)
			if err := a.VerifyUnchangedMain(); !errors.Is(err, ErrMainChanged) {
				t.Fatalf("foreign root change accepted: %v", err)
			}
			audit := a.Audit()
			if name == "nat" {
				if audit.NATRootDrift != ExtendedRootSemanticChange || audit.NATRootOriginalSHA256 == audit.NATRootObservedSHA256 {
					t.Fatal("NAT drift not reported", audit)
				}
			} else if audit.FilterRootDrift != ExtendedRootSemanticChange || audit.NATRootDrift != ExtendedRootNotChecked {
				t.Fatal("filter drift not reported precisely", audit)
			}
			start := len(f.calls)
			if err := a.Cleanup(); !errors.Is(err, ErrMainChanged) {
				t.Fatalf("foreign cleanup accepted: %v", err)
			}
			assertExtendedNoCleanupMutation(t, f, start)
		})
	}
}

func TestExtendedNATNeverUsesFilterMetadataNormalization(t *testing.T) {
	a, f := extendedNativeTest(t)
	// Even a line resembling the special filter label remains exact in NAT.
	f.nat += "\n" + strings.Split(extendedNativeMain(), "\n")[0]
	var err error
	a, err = newExtended("tap41", "tap42", "ARTEX_EXT_0123456789abcdef", f, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	f.nat = strings.Replace(f.nat, "ca3742f7ea51ddb3", "57722df7976092ea", 1)
	if err := a.VerifyUnchangedMain(); !errors.Is(err, ErrMainChanged) || a.Audit().NATRootDrift != ExtendedRootSemanticChange {
		t.Fatal("NAT metadata incorrectly normalized", err)
	}
}

func TestExtendedAuditIsBoundedAndRecordsOwnedRuleHashes(t *testing.T) {
	a, _ := extendedNativeTest(t)
	if err := a.Install(); err != nil {
		t.Fatal(err)
	}
	audit := a.Audit()
	if audit.TAPs[0].Name != "tap41" || audit.TAPs[1].Name != "tap42" || audit.FilterAnchor != a.filterAnchor || audit.NATAnchor != a.natAnchor || !audit.RuleProofsComplete || len(audit.ExpectedFilterRulesSHA256) != 1 || len(audit.ExpectedNATRulesSHA256) != 1 {
		t.Fatal("ownership provenance missing", audit)
	}
	data, err := json.Marshal(audit)
	if err != nil || len(data) > 4096 || strings.Contains(string(data), "pass ") || strings.Contains(string(data), "block ") {
		t.Fatal("audit is not a bounded typed record", err)
	}
	a.filterProofs[sha256.Sum256([]byte("foreign one"))] = true
	a.filterProofs[sha256.Sum256([]byte("foreign two"))] = true
	if audit = a.Audit(); audit.RuleProofsComplete || len(audit.ExpectedFilterRulesSHA256) != 0 {
		t.Fatal("audit proof bound ignored", audit)
	}
}

func TestExtendedAuditReadFailureIsExplicit(t *testing.T) {
	a, f := extendedNativeTest(t)
	f.hook = func(args []string, _ []byte) (bool, []byte, error) {
		if len(args) == 1 && args[0] == "-sr" {
			return true, nil, errors.New("read_failed")
		}
		return false, nil, nil
	}
	if err := a.VerifyUnchangedMain(); err == nil {
		t.Fatal("failed read accepted")
	}
	audit := a.Audit()
	if audit.FilterRootDrift != ExtendedRootUnavailable || audit.NATRootDrift != ExtendedRootNotChecked {
		t.Fatal("failed read concealed", audit)
	}
}
