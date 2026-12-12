//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"encoding/json"
	"os"
	"time"
)

// stageFactoryRelease transports the complete signed fourteen-file bundle, but
// never extracts it into active paths, registers an installation, runs a binary,
// enables a service or relaxes the updater's production approval requirement.
func stageFactoryRelease(root *os.Root, inputs map[string][]byte, now time.Time) error {
	record, err := verifyFactoryRelease(inputs, now)
	if err != nil {
		return err
	}
	const directory = "usr/local/share/artex-factory-release"
	if root.MkdirAll("usr/local/share", 0755) != nil || root.Mkdir(directory, 0700) != nil {
		return ErrSource
	}
	for name := range factoryReleaseDigests {
		// Store the verifier as non-executable, like the archive. An operator
		// must explicitly provision it for a later isolated verification.
		if stageWrite(root, directory+"/"+name, inputs[name], 0400) != nil {
			return ErrSource
		}
	}
	data, err := json.Marshal(record)
	if err != nil || stageWrite(root, directory+"/staging.json", data, 0400) != nil {
		return ErrSource
	}
	return nil
}
