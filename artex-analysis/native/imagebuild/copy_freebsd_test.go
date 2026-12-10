//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNativeFactoryCopyVerifiesEachHardlinkAndNeverCopiesMismatch(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("isolated root laboratory required")
	}
	source, err := os.MkdirTemp("/usr/local/share", "artex-source-test-")
	if err != nil {
		t.Fatal(err)
	}
	output, err := os.MkdirTemp("/root", "artex-factory-test-")
	if err != nil {
		os.Remove(source)
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(source); os.RemoveAll(output) })
	a, b := filepath.Join(source, "a"), filepath.Join(source, "b")
	data := []byte("owned benign factory fixture\n")
	if os.WriteFile(a, data, 0444) != nil || os.Link(a, b) != nil {
		t.Fatal("fixture_failed")
	}
	sum := sha256.Sum256(data)
	report, err := CopyVerified([]Entry{{a, hex.EncodeToString(sum[:])}, {b, strings.Repeat("0", 64)}}, output)
	if err == nil || report.Copied != 1 || report.RequiredPresent {
		t.Fatal("incomplete_source_not_refused")
	}
	if _, err = os.Lstat(filepath.Join(output, strings.TrimPrefix(b, "/"))); err == nil {
		t.Fatal("mismatched_hardlink_created")
	}
	copied, err := os.ReadFile(filepath.Join(output, strings.TrimPrefix(a, "/")))
	if err != nil || string(copied) != string(data) {
		t.Fatal("verified_copy_failed")
	}
}

func TestNativeFactoryCopyRefusesNonemptyOutput(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("isolated root laboratory required")
	}
	output, err := os.MkdirTemp("/root", "artex-factory-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(output) })
	if os.WriteFile(filepath.Join(output, "foreign"), []byte("fixture"), 0600) != nil {
		t.Fatal("fixture_failed")
	}
	if _, err = CopyVerified(nil, output); err == nil {
		t.Fatal("unverified_existing_tree_accepted")
	}
}
