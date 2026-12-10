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

func TestNativeServiceOwnedSourceCannotTransferPrivilegeBitsByHardlink(t *testing.T) {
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
	service := filepath.Join(source, "service")
	if os.Mkdir(service, 0700) != nil || os.Chown(service, 65534, 65534) != nil {
		t.Fatal("service_fixture")
	}
	a, b := filepath.Join(source, "a"), filepath.Join(service, "b")
	data := []byte("benign non-program test bytes\n")
	if os.WriteFile(a, data, 0555) != nil || os.Chmod(a, 0555|os.ModeSetuid) != nil || os.Link(a, b) != nil {
		t.Fatal("mode_fixture")
	}
	sum := sha256.Sum256(data)
	expected := hex.EncodeToString(sum[:])
	report, _ := CopyVerified([]Entry{{a, expected}, {b, expected}}, output)
	if report.Copied != 2 {
		t.Fatal("verified_service_data_not_copied")
	}
	first, e := os.Stat(filepath.Join(output, strings.TrimPrefix(a, "/")))
	second, f := os.Stat(filepath.Join(output, strings.TrimPrefix(b, "/")))
	if e != nil || f != nil || first.Mode()&os.ModeSetuid == 0 || second.Mode()&os.ModeSetuid != 0 || os.SameFile(first, second) {
		t.Fatal("source_directory_transferred_privilege_bits")
	}
}
