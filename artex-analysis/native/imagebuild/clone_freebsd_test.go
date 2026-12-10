//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNativeClonePreservesSeedAcrossAtomicReplacement(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("native root laboratory required")
	}
	seed, stage := t.TempDir(), t.TempDir()
	if os.Mkdir(filepath.Join(seed, "tmp"), 0700) != nil || os.Chmod(filepath.Join(seed, "tmp"), os.ModeSticky|0777) != nil || os.WriteFile(filepath.Join(seed, "original"), []byte("verified"), 0444) != nil || os.Link(filepath.Join(seed, "original"), filepath.Join(seed, "alias")) != nil || os.Symlink("/outside/not/followed", filepath.Join(seed, "link")) != nil {
		t.Fatal("clone_fixture")
	}
	before, err := TreeDigest(seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := cloneSeed(seed, stage); err != nil {
		t.Fatal(err)
	}
	after, err := TreeDigest(stage)
	if err != nil || after != before {
		t.Fatal("clone_metadata_or_links_changed")
	}
	root, err := os.OpenRoot(stage)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if stageWrite(root, "replacement", []byte("new"), 0444) != nil || root.Rename("replacement", "original") != nil {
		t.Fatal("replacement_failed")
	}
	preserved, err := TreeDigest(seed)
	if err != nil || preserved != before {
		t.Fatal("verified_seed_mutated")
	}
	if value, err := os.ReadFile(filepath.Join(stage, "alias")); err != nil || string(value) != "verified" {
		t.Fatal("replacement_modified_shared_inode")
	}
	if detachGenerated(root, "alias") != nil {
		t.Fatal("configuration_detach_failed")
	}
	mutated, err := root.OpenFile("alias", os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = mutated.Write([]byte("vendor-generated")); err != nil {
		mutated.Close()
		t.Fatal(err)
	}
	mutated.Close()
	if preserved, err = TreeDigest(seed); err != nil || preserved != before {
		t.Fatal("in_place_configuration_write_mutated_seed")
	}
}
