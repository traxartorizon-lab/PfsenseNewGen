//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
// Package trustedexec checks fixed system command paths selected by code.
// It authenticates filesystem ownership, not vendor signatures or user input.
package trustedexec

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func directories(path string) bool {
	for {
		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
			return false
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 {
			return false
		}
		if path == "/" {
			return true
		}
		path = filepath.Dir(path)
	}
}

// Check permits a root-owned final symlink such as /usr/bin/tar -> /rescue/tar.
// Both the original and resolved parent chains must be non-writable by others.
// Execute the original path afterwards, preserving rescue(8)'s argv[0].
func Check(command string) bool {
	if !filepath.IsAbs(command) || filepath.Clean(command) != command || !directories(filepath.Dir(command)) {
		return false
	}
	resolved := command
	for hops := 0; ; hops++ {
		if hops >= 40 || !directories(filepath.Dir(resolved)) {
			return false
		}
		info, err := os.Lstat(resolved)
		if err != nil {
			return false
		}
		owner, ok := info.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != 0 {
			return false
		}
		if info.Mode()&os.ModeSymlink == 0 {
			break
		}
		target, err := os.Readlink(resolved)
		if err != nil {
			return false
		}
		if filepath.IsAbs(target) {
			resolved = filepath.Clean(target)
		} else {
			resolved = filepath.Clean(filepath.Join(filepath.Dir(resolved), target))
		}
	}
	allowed := false
	for _, prefix := range []string{"/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/", "/rescue/"} {
		if strings.HasPrefix(resolved, prefix) {
			allowed = true
		}
	}
	if !allowed {
		return false
	}
	info, err := os.Lstat(resolved)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0 && stat.Nlink >= 1
}
