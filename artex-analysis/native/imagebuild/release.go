// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/update"
)

// This is the independently verified, unapproved laboratory package, not a
// moving latest release. Replacing it requires a reviewed source change.
var factoryReleaseDigests = map[string]string{
	"manifest.json":        "35970cda57e48aad72cbd11c5c2fcad0dda46bb784755d7b1a6785bb8d721d00",
	"manifest.sig":         "1b05488ec9b59656f266ea04c2f8b0b04673752334b6e37374ff44e9e3244062",
	"payload.tar":          "e01d7dc168f388d9e8315514d1c368bc3053a3d3c593b76a26d45a15b555e1ef",
	"artexd-freebsd-amd64": "0e1228a69b9f2dd69edaf7bbb95c9c82fc44516a7c6b89dd3b73140f6c814d63",
}

const factoryReleaseSource = "56365141e72f11145686c0d37f06a5ae72e00589980a6e8b1e4cc3f9bbcea6c0"

type factoryReleaseRecord struct {
	SchemaVersion               int    `json:"schemaVersion"`
	Version                     string `json:"version"`
	Sequence                    uint64 `json:"sequence"`
	SourceCommit                string `json:"sourceCommit"`
	FileCount                   int    `json:"fileCount"`
	LabOnly                     bool   `json:"labOnly"`
	SignatureAndPayloadVerified bool   `json:"signatureAndPayloadVerified"`
	Installed                   bool   `json:"installed"`
	Activated                   bool   `json:"activated"`
	ProductionApproved          bool   `json:"productionApproved"`
}

func verifyFactoryRelease(inputs map[string][]byte, now time.Time) (factoryReleaseRecord, error) {
	if len(inputs) != len(factoryReleaseDigests) {
		return factoryReleaseRecord{}, ErrSource
	}
	for name, expected := range factoryReleaseDigests {
		digest := sha256.Sum256(inputs[name])
		if hex.EncodeToString(digest[:]) != expected {
			return factoryReleaseRecord{}, ErrSource
		}
	}
	key, err := update.ReleasePublicKey()
	if err != nil {
		return factoryReleaseRecord{}, ErrSource
	}
	return verifyFactoryReleaseSignature(inputs, key, now)
}

func verifyFactoryReleaseSignature(inputs map[string][]byte, key ed25519.PublicKey, now time.Time) (factoryReleaseRecord, error) {
	target := update.Target{Edition: "CE", Version: "2.9.2", Arch: "amd64", KernelABI: 1600018, PHPMajorMinor: "8.5"}
	release, err := update.Verify(inputs["manifest.json"], inputs["manifest.sig"], key, target, 0, now)
	if err != nil {
		return factoryReleaseRecord{}, ErrSource
	}
	m := release.Metadata()
	if m.Version != "0.1.1" || m.Sequence != 2 || m.SourceCommit != factoryReleaseSource || m.ProductionReady || len(m.Files) != 14 {
		return factoryReleaseRecord{}, ErrSource
	}
	if _, err = release.VerifyPayload(bytes.NewReader(inputs["payload.tar"])); err != nil {
		return factoryReleaseRecord{}, ErrSource
	}
	// The standalone verifier must also be the executable authenticated by the
	// signed archive; it is not executed during construction.
	digest := sha256.Sum256(inputs["artexd-freebsd-amd64"])
	matched := false
	for _, file := range m.Files {
		if file.Name == "artexd" && file.Bytes == int64(len(inputs["artexd-freebsd-amd64"])) && file.SHA256 == hex.EncodeToString(digest[:]) {
			matched = true
		}
	}
	if !matched {
		return factoryReleaseRecord{}, ErrSource
	}
	return factoryReleaseRecord{SchemaVersion: 1, Version: m.Version, Sequence: m.Sequence, SourceCommit: m.SourceCommit, FileCount: len(m.Files), LabOnly: true, SignatureAndPayloadVerified: true}, nil
}
