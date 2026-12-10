//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"
)

func TestNativeMakefsNestedFlagSpecification(t *testing.T) {
	if os.Getenv("ARTEX_ISOLATED_LAB") != "1" || os.Geteuid() != 0 {
		t.Skip("isolated root laboratory required")
	}
	work := t.TempDir()
	root := filepath.Join(work, "source")
	if err := os.MkdirAll(filepath.Join(root, "lib", "nested"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "lib", "nested", "benign"), []byte("factory fixture\n"), 0644); err != nil {
		t.Fatal(err)
	}
	before, err := TreeDigest(root)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := filesystemSpec(root, map[string]string{"lib/nested/benign": "uarch"})
	if err != nil {
		t.Fatal(err)
	}
	specPath := filepath.Join(work, "filesystem.mtree")
	if err = os.WriteFile(specPath, spec, 0600); err != nil {
		t.Fatal(err)
	}
	image := filepath.Join(work, "fixture.ufs")
	if _, err = fixedCommand(time.Minute, "/usr/sbin/makefs", "-t", "ffs", "-s", "8m", "-o", "version=2", "-F", specPath, image, root); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(image)
	if err != nil || !info.Mode().IsRegular() || info.Size() != 8<<20 {
		t.Fatal("makefs did not create the expected regular image")
	}
	if err = os.Chmod(image, 0400); err != nil {
		t.Fatal(err)
	}
	if err = verifyFilesystem(image, specPath, before); err != nil {
		t.Fatal(err)
	}
	t.Run("FreshFilesystemIdentityPreservesVerifiedFiles", func(t *testing.T) {
		previous := ""
		for installation := 0; installation < 2; installation++ {
			if _, err := fixedCommand(time.Minute, "/sbin/fsck_ffs", "-n", image); err != nil {
				t.Fatal("private fixture did not pass read-only fsck")
			}
			if os.Chmod(image, 0600) != nil {
				t.Fatal("private fixture mode change failed")
			}
			if _, err := fixedCommand(time.Minute, "/sbin/fsirand", image); err != nil {
				t.Fatal("private fixture identity randomization failed")
			}
			if os.Chmod(image, 0400) != nil {
				t.Fatal("private fixture read-only mode restoration failed")
			}
			output, err := fixedCommand(time.Minute, "/sbin/fsirand", "-p", image)
			// Some native fsirand builds print a failed ctime conversion without
			// a newline before "fsid:". Bind the ID itself, not the date display.
			identities := regexp.MustCompile(`fsid: [0-9a-f]{1,8} [0-9a-f]{1,8}(?:\r?\n|$)`).FindAllString(string(output), -1)
			identity := ""
			if len(identities) == 1 {
				identity = identities[0]
			}
			if err != nil {
				t.Fatal(err)
			}
			if identity == "" {
				if len(output) > 256 {
					output = output[:256]
				}
				t.Fatalf("private fixture identity report missing: %q", output)
			}
			if identity == previous {
				t.Fatal("filesystem identity reused after randomization")
			}
			previous = identity
			if err := verifyFilesystem(image, specPath, before); err != nil {
				t.Fatal("identity rotation changed verified files or flags")
			}
		}
	})
	after, err := TreeDigest(root)
	if err != nil || before != after {
		t.Fatal("makefs changed its source tree")
	}
}
