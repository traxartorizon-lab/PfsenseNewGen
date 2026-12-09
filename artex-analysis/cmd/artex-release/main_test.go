// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestOfflineIdentityMatchesAndCannotOverwrite(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := keygen(dir); err != nil {
		t.Fatal(err)
	}
	private, err := os.ReadFile(filepath.Join(dir, "release-private.key"))
	if err != nil {
		t.Fatal(err)
	}
	public, err := os.ReadFile(filepath.Join(dir, "release-public.pem"))
	if err != nil {
		t.Fatal(err)
	}
	privBlock, _ := pem.Decode(private)
	pubBlock, _ := pem.Decode(public)
	if privBlock == nil || pubBlock == nil {
		t.Fatal("invalid encoding")
	}
	privValue, err := x509.ParsePKCS8PrivateKey(privBlock.Bytes)
	if err != nil {
		t.Fatal("invalid private identity")
	}
	pubValue, err := x509.ParsePKIXPublicKey(pubBlock.Bytes)
	if err != nil {
		t.Fatal("invalid public identity")
	}
	priv, ok := privValue.(ed25519.PrivateKey)
	if !ok {
		t.Fatal("wrong private algorithm")
	}
	pub, ok := pubValue.(ed25519.PublicKey)
	if !ok || !ed25519.Verify(pub, []byte("test"), ed25519.Sign(priv, []byte("test"))) {
		t.Fatal("mismatched identity")
	}
	if err := keygen(dir); err == nil {
		t.Fatal("existing identity overwritten")
	}
	after, _ := os.ReadFile(filepath.Join(dir, "release-private.key"))
	if string(after) != string(private) {
		t.Fatal("identity changed")
	}
}
