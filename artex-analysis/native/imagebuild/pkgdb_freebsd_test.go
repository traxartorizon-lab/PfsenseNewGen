//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
)

func TestNativePackageDatabaseCanBeSnapshottedWithoutSourceChanges(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("native root laboratory required")
	}
	catalog, err := packageCatalog()
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(catalog)
	directory, err := os.MkdirTemp("/root", "artex-pkg-fixture-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	before, _, err := hashImage("/var/db/pkg/local.sqlite", 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	if err = snapshotPackageDB(root, hex.EncodeToString(hash[:])); err != nil {
		t.Fatal(err)
	}
	source, _, err := hashImage("/var/db/pkg/local.sqlite", 64<<20)
	if err != nil {
		t.Fatal(err)
	}
	if source != before {
		t.Fatal("source_package_database_modified")
	}
}
