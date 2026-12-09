// SPDX-License-Identifier: AGPL-3.0-only
package labpf

import (
	"errors"
	"strings"
	"testing"
)

func TestNativeDigestNormalizationPreservesRuleIntegrity(t *testing.T) {
	original := `block drop in log inet all label "descr=Default deny rule IPv4" label "tags=ruleset:ca3742f7ea51ddb3" ridentifier 1000000103`
	changed := strings.Replace(original, "ca3742f7ea51ddb3", "57722df7976092ea", 1)
	if canonicalNativeRootRules([]byte(original)) != canonicalNativeRootRules([]byte(changed)) {
		t.Fatal("native bookkeeping digest rejected")
	}
	for _, rule := range []string{strings.Replace(changed, "block drop", "pass", 1), strings.Replace(changed, "inet all", "inet from 1.2.3.4 to any", 1), strings.Replace(changed, "1000000103", "1900010101", 1), changed + ` tag "ruleset:ca3742f7ea51ddb3"`, strings.Replace(changed, "Default deny rule", "Different rule", 1)} {
		if canonicalNativeRootRules([]byte(original)) == canonicalNativeRootRules([]byte(rule)) {
			t.Fatal("semantic or unrelated metadata change ignored")
		}
	}
	if canonicalRules([]byte(original)) == canonicalRules([]byte(changed)) {
		t.Fatal("original LAB exact check was weakened")
	}
}

func TestNativeMetadataRefreshDoesNotBreakAuthenticatedLabService(t *testing.T) {
	f := modelPF()
	f.main = `block drop in log inet all label "descr=Default deny rule IPv4" label "tags=ruleset:ca3742f7ea51ddb3" ridentifier 1000000103` + "\n" + `anchor "userrules/*" all` + "\n"
	a, err := newWithRunner("tap0", f, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	f.main = strings.Replace(f.main, "ca3742f7ea51ddb3", "57722df7976092ea", 1)
	if err = a.VerifyUnchangedMain(); err != nil {
		t.Fatal("legitimate native metadata refresh rejected", err)
	}
	f.main = strings.Replace(f.main, "block drop in", "pass in", 1)
	if err = a.VerifyUnchangedMain(); !errors.Is(err, ErrMainChanged) {
		t.Fatal("actual filtering change accepted", err)
	}
}
