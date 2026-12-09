// SPDX-License-Identifier: AGPL-3.0-only
package update

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func TestReproduciblePackageUsesTargetVerifier(t *testing.T) {
	now := time.Date(2026, 12, 9, 13, 0, 0, 0, time.UTC)
	target := Target{Edition: "CE", Version: "2.9.2", Arch: "amd64", KernelABI: 1600018, PHPMajorMinor: "8.5"}
	b := testBundle(1)
	m := b.release.Metadata()
	m.Files = nil
	m.Targets = []Target{target}
	m.CreatedAt = now
	m.ExpiresAt = now.Add(24 * time.Hour)
	manifest, archive, err := AssembleRelease(m, b.files)
	if err != nil {
		t.Fatal(err)
	}
	manifest2, archive2, err := AssembleRelease(m, b.files)
	if err != nil || !bytes.Equal(manifest, manifest2) || !bytes.Equal(archive, archive2) {
		t.Fatal("package_not_reproducible")
	}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	verified, err := Verify(manifest, ed25519.Sign(key, manifest), pub, target, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = verified.VerifyPayload(bytes.NewReader(archive)); err != nil {
		t.Fatal(err)
	}
	delete(ReleaseFiles(), "artexd")
	if len(ReleaseFiles()) != len(permitted) {
		t.Fatal("caller_mutated_allowlist")
	}
	b.files["../escape"] = []byte("extra")
	if _, _, err = AssembleRelease(m, b.files); err == nil {
		t.Fatal("extra_input_accepted")
	}
}
