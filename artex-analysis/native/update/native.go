// SPDX-License-Identifier: AGPL-3.0-only
package update

type InputPaths struct{ Manifest, Signature, Payload string }

const maxInstallationJSONBytes = 4*MaxPayloadBytes + 512*1024

// RunNative never downloads anything. It accepts only bounded local inputs,
// verifies pinned release trust and the actual base, and holds the same lock as
// the runtime while replacing this integration's fixed set of files.
func RunNative(action string, paths InputPaths) error { return platformInstall(action, paths) }

// NativeInstallationReady must be called while holding the runtime lock.
func NativeInstallationReady() error { return platformReady() }
