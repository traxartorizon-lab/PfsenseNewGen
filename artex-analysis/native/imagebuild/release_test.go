// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"testing"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/update"
)

func factoryReleaseFixture(t *testing.T) (map[string][]byte, ed25519.PublicKey, ed25519.PrivateKey, time.Time) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	now := time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)
	files := map[string][]byte{}
	for name := range update.ReleaseFiles() {
		files[name] = []byte("benign-test:" + name)
	}
	m := update.Manifest{SchemaVersion: 1, Product: "artex-pfsense", Version: "0.1.1", Sequence: 2, SourceCommit: factoryReleaseSource, CreatedAt: now, ExpiresAt: now.Add(time.Hour), Targets: []update.Target{{Edition: "CE", Version: "2.9.2", Arch: "amd64", KernelABI: 1600018, PHPMajorMinor: "8.5"}}}
	manifest, payload, err := update.AssembleRelease(m, files)
	if err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{"manifest.json": manifest, "manifest.sig": ed25519.Sign(key, manifest), "payload.tar": payload, "artexd-freebsd-amd64": files["artexd"]}, key.Public().(ed25519.PublicKey), key, now
}

func TestFactoryReleaseStagingVerifiesWithoutApprovalOrActivation(t *testing.T) {
	inputs, key, _, now := factoryReleaseFixture(t)
	r, err := verifyFactoryReleaseSignature(inputs, key, now)
	if err != nil || !r.LabOnly || !r.SignatureAndPayloadVerified || r.FileCount != 14 || r.Installed || r.Activated || r.ProductionApproved {
		t.Fatal("invalid staging result", err)
	}
	// Correct signatures from another maintainer do not satisfy the immutable
	// package pins used by the actual builder.
	if _, err := verifyFactoryRelease(inputs, now); err == nil {
		t.Fatal("foreign package accepted")
	}
}

func TestFactoryReleaseStagingRefusesTamperingAndWrongApproval(t *testing.T) {
	for _, name := range []string{"manifest.json", "manifest.sig", "payload.tar", "artexd-freebsd-amd64"} {
		t.Run(name, func(t *testing.T) {
			inputs, key, _, now := factoryReleaseFixture(t)
			inputs[name] = append([]byte(nil), inputs[name]...)
			inputs[name][0] ^= 1
			if _, err := verifyFactoryReleaseSignature(inputs, key, now); err == nil {
				t.Fatal("tampered package accepted")
			}
		})
	}
	inputs, key, private, now := factoryReleaseFixture(t)
	var m update.Manifest
	if json.Unmarshal(inputs["manifest.json"], &m) != nil {
		t.Fatal("fixture")
	}
	m.ProductionReady = true
	inputs["manifest.json"], _ = json.Marshal(m)
	inputs["manifest.sig"] = ed25519.Sign(private, inputs["manifest.json"])
	if _, err := verifyFactoryReleaseSignature(inputs, key, now); err == nil {
		t.Fatal("production package silently promoted")
	}
	inputs, key, _, now = factoryReleaseFixture(t)
	if _, err := verifyFactoryReleaseSignature(inputs, key, now.Add(2*time.Hour)); err == nil {
		t.Fatal("expired package accepted")
	}
}
