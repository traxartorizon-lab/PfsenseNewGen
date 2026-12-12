//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestNativeFactoryConfigurationRequiresPrivateUnlinkedRootFile(t *testing.T) {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		t.Skip("requires root to prove ownership checks")
	}
	for _, name := range []string{"valid", "public", "special_mode", "foreign_owner", "symlink", "hardlink", "directory", "empty", "oversized", "missing"} {
		t.Run(name, func(t *testing.T) {
			directory := t.TempDir()
			configuration := filepath.Join(directory, "cf", "conf", "config.xml")
			if err := os.MkdirAll(filepath.Dir(configuration), 0700); err != nil {
				t.Fatal(err)
			}
			const contents = "<pfsense><system/></pfsense>\n"
			if name != "missing" {
				if err := os.WriteFile(configuration, []byte(contents), 0600); err != nil {
					t.Fatal(err)
				}
			}
			var setupError error
			switch name {
			case "public":
				setupError = os.Chmod(configuration, 0644)
			case "special_mode":
				setupError = os.Chmod(configuration, os.ModeSetuid|0600)
			case "foreign_owner":
				setupError = os.Chown(configuration, 65534, 65534)
			case "symlink":
				target := filepath.Join(directory, "target.xml")
				if err := os.Rename(configuration, target); err != nil {
					t.Fatal(err)
				}
				setupError = os.Symlink(target, configuration)
			case "hardlink":
				setupError = os.Link(configuration, filepath.Join(directory, "alias.xml"))
			case "directory":
				if err := os.Remove(configuration); err != nil {
					t.Fatal(err)
				}
				setupError = os.Mkdir(configuration, 0600)
			case "empty":
				setupError = os.Truncate(configuration, 0)
			case "oversized":
				setupError = os.Truncate(configuration, maximumFactoryConfigurationBytes+1)
			}
			if setupError != nil {
				t.Fatal(setupError)
			}
			root, err := os.OpenRoot(directory)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			data, err := readPrivateFactoryConfiguration(root)
			if name == "valid" {
				if err != nil || string(data) != contents {
					t.Fatalf("private configuration refused: %v", err)
				}
			} else if err == nil || data != nil {
				t.Fatal("unsafe configuration accepted")
			}
		})
	}
}

func TestNativeFactoryConfigurationRejectsPipeWithoutOpeningIt(t *testing.T) {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		t.Skip("requires root to prove ownership checks")
	}
	directory := t.TempDir()
	configuration := filepath.Join(directory, "cf", "conf", "config.xml")
	if err := os.MkdirAll(filepath.Dir(configuration), 0700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(configuration, 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if data, err := readPrivateFactoryConfiguration(root); err == nil || data != nil {
		t.Fatal("pipe accepted as configuration")
	}
}
