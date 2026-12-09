// SPDX-License-Identifier: AGPL-3.0-only
package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

func TestReleaseTrustAndCompatibility(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Date(2026, 12, 8, 23, 0, 0, 0, time.UTC)
	target := Target{Edition: "CE", Version: "2.9.2", Arch: "amd64", KernelABI: 1600018, PHPMajorMinor: "8.5"}
	makeManifest := func() Manifest {
		m := Manifest{SchemaVersion: 1, Product: "artex-pfsense", Version: "0.1.0", Sequence: 2, CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour), Targets: []Target{target}}
		hash := sha256.Sum256([]byte("test-only"))
		for name, mode := range permitted {
			m.Files = append(m.Files, File{Name: name, Bytes: 9, Mode: mode, SHA256: hex.EncodeToString(hash[:])})
		}
		return m
	}
	check := func(m Manifest, target Target, floor uint64, when time.Time, want bool) {
		t.Helper()
		data, _ := json.Marshal(m)
		sig := ed25519.Sign(key, data)
		_, err := Verify(data, sig, pub, target, floor, when)
		if (err == nil) != want {
			t.Fatalf("acceptance=%v want %v", err == nil, want)
		}
	}
	check(makeManifest(), target, 1, now, true)
	check(makeManifest(), target, 2, now, false)
	changed := target
	changed.Version = "2.10.0"
	check(makeManifest(), changed, 1, now, false)
	changed = target
	changed.KernelABI++
	check(makeManifest(), changed, 1, now, false)
	changed = target
	changed.PHPMajorMinor = "8.6"
	check(makeManifest(), changed, 1, now, false)
	check(makeManifest(), target, 1, now.Add(25*time.Hour), false)
	m := makeManifest()
	m.Files[0].Name = "../../etc/rc"
	check(m, target, 1, now, false)
	m = makeManifest()
	m.Files[0].Name = "etc/pkg/FreeBSD.conf"
	check(m, target, 1, now, false)
	m = makeManifest()
	m.Files[0].Mode = 04755
	check(m, target, 1, now, false)
	m = makeManifest()
	m.Files[0].Bytes = MaxPayloadBytes
	check(m, target, 1, now, false)
	data, _ := json.Marshal(makeManifest())
	sig := ed25519.Sign(key, data)
	data[len(data)-2] ^= 1
	if _, err := Verify(data, sig, pub, target, 1, now); err == nil {
		t.Fatal("tampered release accepted")
	}
	_, foreign, _ := ed25519.GenerateKey(rand.Reader)
	sig = ed25519.Sign(foreign, data)
	if _, err := Verify(data, sig, pub, target, 1, now); err == nil {
		t.Fatal("foreign key accepted")
	}
	// Even a valid signer cannot exploit duplicate-key interpretation.
	data = []byte(`{"schemaVersion":1,"schemaVersion":2}`)
	sig = ed25519.Sign(key, data)
	if _, err := Verify(data, sig, pub, target, 1, now); err == nil {
		t.Fatal("duplicate key accepted")
	}
}
