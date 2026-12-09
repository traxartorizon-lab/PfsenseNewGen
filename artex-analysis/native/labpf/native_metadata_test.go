// SPDX-License-Identifier: AGPL-3.0-only
package labpf

import (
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
