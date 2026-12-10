//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"os"
	"syscall"
)

func Lock() (*os.File, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 || !trustedParents("/root", map[string]bool{}) {
		return nil, ErrSource
	}
	fd, err := syscall.Open("/root/.artex-image-builder.lock", syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, ErrSource
	}
	file := os.NewFile(uintptr(fd), "image-builder-lock")
	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, ErrSource
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Nlink != 1 || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		file.Close()
		return nil, ErrSource
	}
	return file, nil
}
