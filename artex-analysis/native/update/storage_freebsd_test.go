//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package update

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestNativeGUIReleaseDestinations(t *testing.T) {
	for name, want := range map[string]string{
		"pfsense/artex_ai.inc":       "/usr/local/pkg/artex_ai.inc",
		"pfsense/services_artex.php": "/usr/local/www/services_artex.php",
	} {
		if destinations[name] != want || permitted[name] != 0444 {
			t.Fatal("incorrect_gui_release_destination", name)
		}
	}
}

// These tests use only a new private /root directory, never real installation
// paths, firmware, pfSense configuration, tables or existing integration files.
func TestNativeStorageProtection(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("owned isolated root laboratory required")
	}
	dir, err := os.MkdirTemp("/root", ".artex-update-test-")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "file")
	link := filepath.Join(dir, "link")
	lock := filepath.Join(dir, "lock")
	t.Cleanup(func() { os.Remove(link); os.Remove(file); os.Remove(lock); os.Remove(dir) })
	if atomicFile(file, []byte("before"), 0444) != nil || atomicFile(file, []byte("after"), 0444) != nil {
		t.Fatal("atomic_replace")
	}
	data, mode, err := readProtected(file, 16)
	if err != nil || !bytes.Equal(data, []byte("after")) || mode != 0444 {
		t.Fatal("durable_readback")
	}
	if _, _, err = readProtected(file, 2); err == nil {
		t.Fatal("unbounded_read")
	}
	if os.Symlink(file, link) != nil {
		t.Fatal("symlink_fixture")
	}
	if _, _, err = readProtected(link, 16); err == nil || atomicFile(link, []byte("unsafe"), 0444) == nil {
		t.Fatal("symlink_accepted")
	}
	if os.Remove(link) != nil || os.Link(file, link) != nil {
		t.Fatal("hardlink_fixture")
	}
	if _, _, err = readProtected(file, 16); err == nil {
		t.Fatal("hardlink_accepted")
	}
	if os.Remove(link) != nil || os.Chmod(file, 0666) != nil {
		t.Fatal("mode_fixture")
	}
	if _, _, err = readProtected(file, 16); err == nil {
		t.Fatal("writable_file_accepted")
	}
	first, err := lockNative(lock)
	if err != nil {
		t.Fatal("first_lock")
	}
	defer first.Close()
	if second, err := lockNative(lock); err == nil {
		second.Close()
		t.Fatal("concurrent_installer_accepted")
	}
}
