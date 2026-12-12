//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imageidentity

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrivateRecoveryStateRefusesUnsafeFiles(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("private recovery state requires native root ownership")
	}
	directory := t.TempDir()
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal("private test root unavailable")
	}
	defer root.Close()
	if _, exists, err := privateRead(root, "missing", 16); err != nil || exists {
		t.Fatal("missing recovery state was not distinguished")
	}
	path := filepath.Join(directory, "state")
	if os.WriteFile(path, []byte("state"), 0600) != nil {
		t.Fatal("private test state unavailable")
	}
	if data, exists, err := privateRead(root, "state", 16); err != nil || !exists || string(data) != "state" {
		t.Fatal("protected recovery state refused")
	}
	if _, _, err := privateRead(root, "state", 4); err == nil {
		t.Fatal("oversized recovery state accepted")
	}
	if os.Chmod(path, 0644) != nil {
		t.Fatal("test permissions unavailable")
	}
	if _, _, err := privateRead(root, "state", 16); err == nil {
		t.Fatal("publicly readable recovery state accepted")
	}
	if os.Chmod(path, 0600) != nil || os.Symlink("state", filepath.Join(directory, "symbolic")) != nil {
		t.Fatal("test symbolic link unavailable")
	}
	if _, _, err := privateRead(root, "symbolic", 16); err == nil {
		t.Fatal("symbolic recovery state accepted")
	}
	if os.Link(path, filepath.Join(directory, "hard")) != nil {
		t.Fatal("test hard link unavailable")
	}
	if _, _, err := privateRead(root, "state", 16); err == nil {
		t.Fatal("multiply linked recovery state accepted")
	}
	if _, _, err := privateRead(root, ".", 16); err == nil {
		t.Fatal("nonregular recovery state accepted")
	}
}
