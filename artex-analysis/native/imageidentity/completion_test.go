// SPDX-License-Identifier: AGPL-3.0-only
package imageidentity

import (
	"strings"
	"testing"
)

func TestCompletionProofRefusesInterruptedOrForeignInitialization(t *testing.T) {
	id := strings.Repeat("a", 32)
	valid := `{"buildId":"` + id + `","identityReady":true,"passwordVerified":true,"certificateSha256":"` + strings.Repeat("b", 64) + `","labOnly":true}`
	if !initializationComplete([]byte(valid), id) {
		t.Fatal("complete proof refused")
	}
	for _, proof := range []string{
		"", `{"identityReady":false}`, strings.Replace(valid, `"identityReady":true`, `"identityReady":false`, 1),
		strings.Replace(valid, `"passwordVerified":true`, `"passwordVerified":false`, 1),
		strings.Replace(valid, `"labOnly":true`, `"labOnly":false`, 1),
		strings.Replace(valid, id, strings.Repeat("c", 32), 1),
		strings.Replace(valid, strings.Repeat("b", 64), "invalid", 1),
		strings.Replace(valid, `"identityReady":true`, `"identityReady":false,"identityReady":true`, 1),
		valid + `{}`, strings.Repeat(" ", 4097) + valid,
	} {
		if initializationComplete([]byte(proof), id) {
			t.Fatal("uncommitted initialization accepted")
		}
	}
}
