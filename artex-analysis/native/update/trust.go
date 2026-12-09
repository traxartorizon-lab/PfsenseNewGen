// SPDX-License-Identifier: AGPL-3.0-only
package update

import (
	"crypto/ed25519"
	"encoding/hex"
)

// Provisioned once by the offline maintainer, never by a downloaded manifest.
const releasePublicKeyHex = "a10424d39ffdcc0b8017166553858dafefa459cb5a30971c9f89b2a3b2760f7a"

func ReleasePublicKey() (ed25519.PublicKey, error) {
	key, err := hex.DecodeString(releasePublicKeyHex)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, ErrRelease
	}
	return ed25519.PublicKey(key), nil
}
