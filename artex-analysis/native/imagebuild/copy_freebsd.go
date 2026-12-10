//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

type TreeReport struct {
	baseFlags        map[string]string
	BaseArchiveError string   `json:"baseArchiveError,omitempty"`
	Copied           int      `json:"copied"`
	Excluded         int      `json:"excluded"`
	Failed           int      `json:"failed"`
	FailedPaths      []string `json:"failedPaths"`
	RequiredPresent  bool     `json:"requiredPresent"`
	BaseArchiveFiles int      `json:"baseArchiveFiles"`
}

// CopyVerified writes only below an already-created private output directory.
// Absolute source symlinks are copied as links, never traversed into the source.
// No image is generated if even one included package file cannot be verified.
func CopyVerified(entries []Entry, output string) (TreeReport, error) {
	return copyVerified(entries, output, false)
}

func copyVerified(entries []Entry, output string, withBase bool) (TreeReport, error) {
	report := TreeReport{FailedPaths: []string{}}
	info, err := os.Lstat(output)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !strings.HasPrefix(output, "/root/artex-factory-") || filepath.Clean(output) != output || filepath.Dir(output) != "/root" {
		return report, ErrSource
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 {
		return report, ErrSource
	}
	contents, e := os.ReadDir(output)
	if e != nil || len(contents) != 0 {
		return report, ErrSource
	}
	destination, err := os.OpenRoot(output)
	if err != nil {
		return report, ErrSource
	}
	defer destination.Close()
	if withBase {
		var e error
		report.baseFlags = map[string]string{}
		report.BaseArchiveFiles, e = seedBaseArchive(destination, entries, report.baseFlags)
		if e != nil {
			report.BaseArchiveError = e.Error()
			return report, ErrSource
		}
	}
	parents := map[string]bool{}
	type copiedLink struct{ path, checksum string }
	hardlinks := map[[3]uint64]copiedLink{}
	sourceParents := map[string]bool{}
	fail := func(name string) {
		report.Failed++
		if len(report.FailedPaths) < 64 {
			report.FailedPaths = append(report.FailedPaths, name)
		}
	}
	for index, entry := range entries {
		if Excluded(entry.Path) {
			report.Excluded++
			continue
		}
		if !safeSourceParents(path.Dir(entry.Path), sourceParents) {
			fail(entry.Path)
			continue
		}
		source, err := os.Lstat(entry.Path)
		if err != nil {
			fail(entry.Path)
			continue
		}
		stat, ok := source.Sys().(*syscall.Stat_t)
		if !ok || !source.Mode().IsRegular() && source.Mode()&os.ModeSymlink == 0 {
			fail(entry.Path)
			continue
		}
		relative := strings.TrimPrefix(entry.Path, "/")
		temporary := path.Join(path.Dir(relative), ".artex-copy-"+strconv.Itoa(index))
		if destination.MkdirAll(path.Dir(relative), 0755) != nil {
			fail(entry.Path)
			continue
		}
		if source.Mode()&os.ModeSymlink != 0 {
			target, e := os.Readlink(entry.Path)
			matches := false
			if e == nil {
				if strings.HasPrefix(entry.Checksum, "2$") {
					data := []byte(target)
					if strings.HasPrefix(target, "/") {
						data = append([]byte(target[1:]), 0)
					}
					_, matches = copyMatching(io.Discard, strings.NewReader(string(data)), entry.Checksum)
				} else {
					matches = LinkMatches(target, entry.Checksum)
				}
			}
			if e != nil || !matches || destination.Symlink(target, temporary) != nil {
				fail(entry.Path)
				continue
			}
			if destination.Lchown(temporary, int(stat.Uid), int(stat.Gid)) != nil || destination.Rename(temporary, relative) != nil {
				destination.Remove(temporary)
				fail(entry.Path)
				continue
			}
			report.Copied++
			continue
		}
		mode := source.Mode() &^ 0022
		if stat.Uid != 0 || !trustedParents(path.Dir(entry.Path), parents) {
			mode &^= os.ModeSetuid | os.ModeSetgid
		}
		inode := [3]uint64{uint64(stat.Dev), uint64(stat.Ino), uint64(mode)}
		if previous, ok := hardlinks[inode]; ok {
			if previous.checksum != entry.Checksum || destination.Link(previous.path, temporary) != nil || destination.Rename(temporary, relative) != nil {
				destination.Remove(temporary)
				fail(entry.Path)
				continue
			}
			report.Copied++
			continue
		}
		fd, e := syscall.Open(entry.Path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			fail(entry.Path)
			continue
		}
		input := os.NewFile(uintptr(fd), entry.Path)
		actual, e := input.Stat()
		if e != nil || !os.SameFile(source, actual) || actual.Size() < 0 || actual.Size() > 256<<20 {
			input.Close()
			fail(entry.Path)
			continue
		}
		file, e := destination.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			input.Close()
			fail(entry.Path)
			continue
		}
		n, matched := copyMatching(file, io.LimitReader(input, actual.Size()+1), entry.Checksum)
		input.Close()
		verified := matched && n == actual.Size()
		if verified {
			verified = file.Chown(int(stat.Uid), int(stat.Gid)) == nil && file.Chmod(mode) == nil && file.Sync() == nil
		}
		closed := file.Close() == nil
		if !verified || !closed || destination.Rename(temporary, relative) != nil {
			destination.Remove(temporary)
			fail(entry.Path)
			continue
		}
		hardlinks[inode] = copiedLink{relative, entry.Checksum}
		report.Copied++
	}
	report.RequiredPresent = true
	for _, required := range []string{"bin/sh", "sbin/init", "etc/rc", "etc/rc.bootup", "etc/inc/config.inc", "boot/kernel/kernel", "usr/local/bin/php", "usr/local/sbin/pkg", "usr/local/www/index.php"} {
		f, e := destination.Open(required)
		if e != nil {
			report.RequiredPresent = false
			fail("/" + required)
			continue
		}
		f.Close()
	}
	if report.Failed > 0 {
		return report, ErrSource
	}
	return report, nil
}

// A service may own a package data directory. Its files still need the exact
// package digest; no parent symlink or world-writable directory is traversed.
// Privilege bits are stripped whenever the full parent chain is not root-owned.
func safeSourceParents(directory string, cache map[string]bool) bool {
	if value, ok := cache[directory]; ok {
		return value
	}
	if directory != "/" && !safeSourceParents(path.Dir(directory), cache) {
		return false
	}
	info, err := os.Lstat(directory)
	cache[directory] = err == nil && info.IsDir() && info.Mode().Perm()&0002 == 0
	return cache[directory]
}

func trustedParents(directory string, cache map[string]bool) bool {
	if known, ok := cache[directory]; ok {
		return known
	}
	if directory != "/" && !trustedParents(path.Dir(directory), cache) {
		return false
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
		cache[directory] = false
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	cache[directory] = ok && stat.Uid == 0
	return cache[directory]
}
