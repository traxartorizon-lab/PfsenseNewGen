//go:build freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package labpf

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestFreeBSDExclusiveLock(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root plus protected TMPDIR ancestry required")
	}
	name := filepath.Join(t.TempDir(), "exclusive.lock")
	first, err := acquireLock(name)
	if err != nil {
		t.Fatalf("protected TMPDIR ancestry required: %v", err)
	}
	defer first()
	if second, err := acquireLock(name); second != nil || !errors.Is(err, ErrOccupied) {
		if second != nil {
			second()
		}
		t.Fatalf("second executor acquired held lock: %v", err)
	}
	var before syscall.Stat_t
	if syscall.Lstat(name, &before) != nil || !trustedLock(before) {
		t.Fatal("untrusted lock inode")
	}
	if err := first(); err != nil {
		t.Fatal(err)
	}
	second, err := acquireLock(name)
	if err != nil {
		t.Fatal(err)
	}
	defer second()
	var after syscall.Stat_t
	if syscall.Lstat(name, &after) != nil || before.Ino != after.Ino || before.Dev != after.Dev {
		t.Fatal("lock inode replaced or unlinked")
	}
}

func TestFreeBSDRejectsUnsafeLock(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root plus protected TMPDIR ancestry required")
	}
	for _, kind := range []string{"symlink", "hardlink", "fifo", "mode", "owner"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			name := filepath.Join(dir, "unsafe.lock")
			if kind == "fifo" {
				if err := syscall.Mkfifo(name, 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.WriteFile(name, nil, 0600); err != nil {
					t.Fatal(err)
				}
				switch kind {
				case "symlink":
					if err := os.Rename(name, name+".target"); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink(name+".target", name); err != nil {
						t.Fatal(err)
					}
				case "hardlink":
					if err := os.Link(name, name+".second"); err != nil {
						t.Fatal(err)
					}
				case "mode":
					if err := os.Chmod(name, 0660); err != nil {
						t.Fatal(err)
					}
				case "owner":
					if err := os.Chown(name, 65534, -1); err != nil {
						t.Fatal(err)
					}
				}
			}
			if unlock, err := acquireLock(name); unlock != nil || err == nil {
				if unlock != nil {
					unlock()
				}
				t.Fatal("accepted unsafe lock")
			}
		})
	}
}
