//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNativeFactoryDevicesCannotExposeDisks(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("ARTEX_ISOLATED_LAB") != "1" {
		t.Skip("explicitly isolated native laboratory required")
	}
	directory, err := os.MkdirTemp("/root", "artex-devfs-fixture-")
	if err != nil {
		t.Fatal(err)
	}
	if os.Mkdir(filepath.Join(directory, "dev"), 0755) != nil {
		t.Fatal("device_fixture")
	}
	cleanup, err := minimalDevices(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if e := cleanup(); e != nil {
			t.Error("private_device_cleanup_failed")
			return
		}
		os.RemoveAll(directory)
	})
	file, err := os.OpenFile(filepath.Join(directory, "dev/null"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if n, e := file.Write([]byte("benign-discard-test")); e != nil || n != 19 {
		file.Close()
		t.Fatal("null_device_write")
	}
	var byte [1]byte
	if n, _ := file.Read(byte[:]); n != 0 {
		file.Close()
		t.Fatal("null_device_not_empty")
	}
	file.Close()
	if err = cleanup(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(filepath.Join(directory, "dev"))
	if err != nil || len(entries) != 0 {
		t.Fatal("device_mount_not_removed")
	}
}
