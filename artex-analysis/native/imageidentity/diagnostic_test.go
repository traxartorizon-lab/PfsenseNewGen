// SPDX-License-Identifier: AGPL-3.0-only
package imageidentity

import (
	"strings"
	"testing"
)

func TestNativeDiagnosticsExposeOnlyExactFixedStages(t *testing.T) {
	for _, phase := range []string{"imports", "request", "lock", "read", "transform", "write", "permissions", "readback", "recover"} {
		got := FailureCode(nativeConfigurationFailure("image_identity_configuration_refused:" + phase + "\n"))
		if got != "image_identity_stage_native_configuration_"+phase {
			t.Fatal("fixed diagnostic was not classified")
		}
	}
	for _, output := range []string{"", "private-secret", "image_identity_configuration_refused:private-secret\n", "image_identity_configuration_refused:imports\nprivate-secret", strings.Repeat("private-secret", 400)} {
		if got := FailureCode(nativeConfigurationFailure(output)); got != "image_identity_stage_native_configuration" {
			t.Fatal("untrusted diagnostic escaped fixed fallback")
		}
	}
}
