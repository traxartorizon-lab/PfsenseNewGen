//go:build freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package localinput

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"syscall"
	"testing"
	"time"
)

type fixture struct {
	dir, configPath string
	config          Config
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires FreeBSD root and TMPDIR below root-owned non-writable ancestors")
	}
	dir := t.TempDir()
	f := fixture{dir: dir, configPath: filepath.Join(dir, "source.json"), config: testConfig()}
	f.config.PolicyPath = filepath.Join(dir, "policy.json")
	f.config.RulesPath = filepath.Join(dir, "rules.json")
	f.config.EVEPath = filepath.Join(dir, "eve.jsonl")
	for path, content := range map[string]string{f.config.PolicyPath: "{}\n", f.config.RulesPath: "{}\n", f.config.EVEPath: "{\"event_type\":\"alert\"}\n"} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	f.writeConfig(t)
	return f
}

func (f fixture) writeConfig(t *testing.T) {
	t.Helper()
	raw, err := json.Marshal(f.config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.configPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func rejectFixture(t *testing.T, f fixture) {
	t.Helper()
	snapshot, err := LoadPath(f.configPath)
	if err == nil || !reflect.DeepEqual(snapshot, Snapshot{}) {
		t.Fatalf("accepted or leaked partial snapshot: %#v %v", snapshot, err)
	}
}

func TestFreeBSDSnapshot(t *testing.T) {
	f := newFixture(t)
	before := map[string][]byte{}
	for _, path := range []string{f.configPath, f.config.PolicyPath, f.config.RulesPath, f.config.EVEPath} {
		var err error
		before[path], err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
	}
	snapshot, err := LoadPath(f.configPath)
	if err != nil {
		t.Fatalf("valid fixture requires a protected TMPDIR ancestry: %v", err)
	}
	if snapshot.Config != f.config || !bytes.Equal(snapshot.PolicyJSON, before[f.config.PolicyPath]) || !bytes.Equal(snapshot.RulesJSON, before[f.config.RulesPath]) || !bytes.Equal(snapshot.EVEJSONL, before[f.config.EVEPath]) {
		t.Fatal("snapshot bytes/config differ")
	}
	if snapshot.Channel.CollectorID != f.config.CollectorID || snapshot.Channel.InterfaceID != f.config.InterfaceID || snapshot.Channel.SensorBootID != snapshot.Provenance.SessionID {
		t.Fatal("channel not bound to trusted config/session")
	}
	if !regexp.MustCompile(`^session-[0-9a-f]{32}$`).MatchString(snapshot.Provenance.SessionID) || snapshot.Provenance.Kind != "local_unix_mode_snapshot" || !snapshot.Provenance.Verified || snapshot.Provenance.Purpose != "synthetic_lab" || snapshot.Provenance.SensorBootAuthenticated {
		t.Fatal("misleading provenance")
	}
	second, err := LoadPath(f.configPath)
	if err != nil || second.Provenance.SessionID == snapshot.Provenance.SessionID {
		t.Fatal("session not fresh")
	}
	for path, expected := range before {
		actual, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(actual, expected) {
			t.Fatalf("input changed: %s", path)
		}
	}
}

func TestFreeBSDRejectsUnsafeSources(t *testing.T) {
	cases := map[string]func(*testing.T, *fixture){
		"file symlink": func(t *testing.T, f *fixture) {
			if err := os.Remove(f.config.EVEPath); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(f.config.RulesPath, f.config.EVEPath); err != nil {
				t.Fatal(err)
			}
		},
		"config symlink": func(t *testing.T, f *fixture) {
			target := filepath.Join(f.dir, "real-config.json")
			if err := os.Rename(f.configPath, target); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, f.configPath); err != nil {
				t.Fatal(err)
			}
		},
		"ancestor symlink": func(t *testing.T, f *fixture) {
			if err := os.Symlink(f.dir, filepath.Join(f.dir, "redirect")); err != nil {
				t.Fatal(err)
			}
			f.config.EVEPath = filepath.Join(f.dir, "redirect", "eve.jsonl")
			f.writeConfig(t)
		},
		"group writable file":     func(t *testing.T, f *fixture) { mustChmod(t, f.config.EVEPath, 0660) },
		"other writable file":     func(t *testing.T, f *fixture) { mustChmod(t, f.config.EVEPath, 0602) },
		"setuid file":             func(t *testing.T, f *fixture) { mustChmod(t, f.config.EVEPath, 0600|os.ModeSetuid) },
		"setgid file":             func(t *testing.T, f *fixture) { mustChmod(t, f.config.EVEPath, 0600|os.ModeSetgid) },
		"group writable ancestor": func(t *testing.T, f *fixture) { mustChmod(t, f.dir, 0770) },
		"other writable ancestor": func(t *testing.T, f *fixture) { mustChmod(t, f.dir, 0702) },
		"setgid ancestor":         func(t *testing.T, f *fixture) { mustChmod(t, f.dir, 0700|os.ModeSetgid) },
		"nonroot file": func(t *testing.T, f *fixture) {
			if err := os.Chown(f.config.EVEPath, 65534, -1); err != nil {
				t.Fatal(err)
			}
		},
		"nonroot ancestor": func(t *testing.T, f *fixture) {
			if err := os.Chown(f.dir, 65534, -1); err != nil {
				t.Fatal(err)
			}
		},
		"hardlink": func(t *testing.T, f *fixture) {
			if err := os.Link(f.config.EVEPath, filepath.Join(f.dir, "second-link")); err != nil {
				t.Fatal(err)
			}
		},
		"directory": func(t *testing.T, f *fixture) {
			if err := os.Remove(f.config.EVEPath); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(f.config.EVEPath, 0700); err != nil {
				t.Fatal(err)
			}
		},
		"fifo": func(t *testing.T, f *fixture) {
			if err := os.Remove(f.config.EVEPath); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(f.config.EVEPath, 0600); err != nil {
				t.Fatal(err)
			}
		},
		"duplicate config": func(t *testing.T, f *fixture) {
			raw, err := os.ReadFile(f.configPath)
			if err != nil {
				t.Fatal(err)
			}
			raw = append([]byte(`{"schemaVersion":1,`), raw[1:]...)
			if err := os.WriteFile(f.configPath, raw, 0600); err != nil {
				t.Fatal(err)
			}
		},
		"config too large": func(t *testing.T, f *fixture) { sparseSize(t, f.configPath, maxConfigBytes+1) },
		"policy too large": func(t *testing.T, f *fixture) { sparseSize(t, f.config.PolicyPath, maxDocumentBytes+1) },
		"rules too large":  func(t *testing.T, f *fixture) { sparseSize(t, f.config.RulesPath, maxDocumentBytes+1) },
		"eve too large":    func(t *testing.T, f *fixture) { sparseSize(t, f.config.EVEPath, maxEVEBytes+1) },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			mutate(t, &f)
			started := time.Now()
			rejectFixture(t, f)
			if time.Since(started) > 2*time.Second {
				t.Fatal("unsafe source blocked instead of failing promptly")
			}
		})
	}
}

func mustChmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func sparseSize(t *testing.T, path string, size int64) {
	t.Helper()
	if err := os.Truncate(path, size); err != nil {
		t.Fatal(err)
	}
}

func TestFreeBSDHeldSnapshotDetectsChanges(t *testing.T) {
	for _, name := range []string{"content", "replacement", "permissions", "ancestor replacement"} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			p, err := openTrusted(f.config.EVEPath, maxEVEBytes)
			if err != nil {
				t.Fatalf("protected TMPDIR required: %v", err)
			}
			defer p.close()
			if _, err := p.read(); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "content":
				if err := os.WriteFile(f.config.EVEPath, []byte("changed\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "replacement":
				if err := os.Rename(f.config.EVEPath, f.config.EVEPath+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(f.config.EVEPath, []byte("replacement\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "permissions":
				mustChmod(t, f.config.EVEPath, 0666)
			case "ancestor replacement":
				moved := f.dir + "-moved"
				if err := os.Rename(f.dir, moved); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { os.Rename(moved, f.dir) })
				if err := os.Symlink(moved, f.dir); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { os.Remove(f.dir) })
			}
			if err := p.validate(); err == nil {
				t.Fatal("changed held snapshot accepted")
			}
		})
	}
}

func TestFreeBSDExactSizeLimits(t *testing.T) {
	f := newFixture(t)
	for _, path := range []string{f.config.PolicyPath, f.config.RulesPath} {
		sparseSize(t, path, maxDocumentBytes)
	}
	sparseSize(t, f.config.EVEPath, maxEVEBytes)
	snapshot, err := LoadPath(f.configPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.PolicyJSON) != maxDocumentBytes || len(snapshot.RulesJSON) != maxDocumentBytes || len(snapshot.EVEJSONL) != maxEVEBytes {
		t.Fatal("exact cap rejected or truncated")
	}
}

func TestFreeBSDStatChangeComparison(t *testing.T) {
	base := syscall.Stat_t{Dev: 1, Ino: 2, Nlink: 1, Mode: syscall.S_IFREG | 0600, Uid: 0, Size: 4, Mtimespec: syscall.Timespec{Sec: 5}, Ctimespec: syscall.Timespec{Sec: 6}}
	if trustedStat(base, false, 4) != nil || !sameFile(base, base) {
		t.Fatal("valid stat rejected")
	}
	if !errors.Is(trustedStat(base, false, 3), ErrSourceTooLarge) {
		t.Fatal("size cap ignored")
	}
	for _, mutate := range []func(*syscall.Stat_t){
		func(s *syscall.Stat_t) { s.Dev++ }, func(s *syscall.Stat_t) { s.Ino++ }, func(s *syscall.Stat_t) { s.Nlink++ },
		func(s *syscall.Stat_t) { s.Mode++ }, func(s *syscall.Stat_t) { s.Uid++ }, func(s *syscall.Stat_t) { s.Gid++ },
		func(s *syscall.Stat_t) { s.Size++ }, func(s *syscall.Stat_t) { s.Mtimespec.Nsec++ }, func(s *syscall.Stat_t) { s.Ctimespec.Nsec++ },
		func(s *syscall.Stat_t) { s.Flags++ }, func(s *syscall.Stat_t) { s.Gen++ },
	} {
		changed := base
		mutate(&changed)
		if sameFile(base, changed) {
			t.Fatal("metadata change ignored")
		}
	}
}

func TestFreeBSDLocalFilesystemBoundary(t *testing.T) {
	for _, name := range []string{"ufs", "zfs", "tmpfs", "nfs", "smbfs", "devfs", "", "ufs-impostor"} {
		fs := syscall.Statfs_t{Flags: mountLocal}
		for i, b := range []byte(name) {
			fs.Fstypename[i] = int8(b)
		}
		want := name == "ufs" || name == "zfs" || name == "tmpfs"
		if localFilesystem(fs) != want {
			t.Fatalf("filesystem %q accepted=%v", name, !want)
		}
		fs.Flags = 0
		if localFilesystem(fs) {
			t.Fatalf("accepted nonlocal %q", name)
		}
	}
}
