//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/trustedexec"
	"os"
	"path/filepath"
	"testing"
)

func TestNativeSystemCommandChecksEverySymlinkHop(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("native root laboratory required")
	}
	directory, err := os.MkdirTemp("/root", "artex-exec-fixture-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	alias := filepath.Join(directory, "tar")
	if os.Symlink("/usr/bin/tar", alias) != nil || !trustedexec.Check(alias) {
		t.Fatal("protected_native_alias_refused")
	}
	unsafe := filepath.Join(directory, "unsafe")
	if os.Mkdir(unsafe, 0700) != nil || os.Chmod(unsafe, 0777) != nil || os.Symlink("/usr/bin/tar", filepath.Join(unsafe, "hop")) != nil || os.Remove(alias) != nil || os.Symlink(filepath.Join(unsafe, "hop"), alias) != nil {
		t.Fatal("hop_fixture")
	}
	if trustedexec.Check(alias) {
		t.Fatal("writable_intermediate_hop_accepted")
	}
	if os.Remove(alias) != nil || os.Symlink("/usr/bin/tar", alias) != nil || os.Lchown(alias, 65534, 65534) != nil {
		t.Fatal("owner_fixture")
	}
	if trustedexec.Check(alias) {
		t.Fatal("untrusted_symlink_owner_accepted")
	}
}
