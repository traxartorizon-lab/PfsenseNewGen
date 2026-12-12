// SPDX-License-Identifier: AGPL-3.0-only
package imageidentity

// Never expose interpreter output: it may contain a request or private data.
// Only an exact fixed label from our adapter can refine the failure stage.
func nativeConfigurationFailure(diagnostic string) error {
	stages := map[string]string{
		"imports":     "native_configuration_imports",
		"request":     "native_configuration_request",
		"lock":        "native_configuration_lock",
		"read":        "native_configuration_read",
		"transform":   "native_configuration_transform",
		"write":       "native_configuration_write",
		"permissions": "native_configuration_permissions",
		"readback":    "native_configuration_readback",
		"recover":     "native_configuration_recover",
	}
	for label, stage := range stages {
		if diagnostic == "image_identity_configuration_refused:"+label+"\n" {
			return stageFailure{stage}
		}
	}
	return stageFailure{"native_configuration"}
}
