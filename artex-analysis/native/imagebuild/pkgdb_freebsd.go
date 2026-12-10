//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"syscall"
)

// Hold a SQLite rollback-mode read lock across catalog verification and copy.
// WAL/journals are refused rather than shipping an inconsistent package database.
// Only local.sqlite is copied; repository caches and credentials are excluded.
func snapshotPackageDB(root *os.Root, expectedCatalog string) error {
	const source = "/var/db/pkg/local.sqlite"
	if !trustedParents("/var/db/pkg", map[string]bool{}) {
		return ErrSource
	}
	info, err := os.Lstat(source)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() < 100 || info.Size() > 64<<20 {
		return ErrSource
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Nlink != 1 {
		return ErrSource
	}
	fd, err := syscall.Open(source, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ErrSource
	}
	file := os.NewFile(uintptr(fd), source)
	defer file.Close()
	actual, err := file.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return ErrSource
	}
	lock := syscall.Flock_t{Type: syscall.F_RDLCK, Whence: 0, Start: 0, Len: 0}
	if syscall.FcntlFlock(file.Fd(), syscall.F_SETLK, &lock) != nil {
		return ErrSource
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, e := os.Lstat(source + suffix); !os.IsNotExist(e) {
			return ErrSource
		}
	}
	var header [100]byte
	if _, err = io.ReadFull(file, header[:]); err != nil || !bytes.Equal(header[:16], []byte("SQLite format 3\x00")) || header[18] != 1 || header[19] != 1 {
		return ErrSource
	}
	catalog, err := packageCatalog()
	digest := sha256.Sum256(catalog)
	if err != nil || hex.EncodeToString(digest[:]) != expectedCatalog {
		return ErrSource
	}
	if _, err = file.Seek(0, io.SeekStart); err != nil || root.MkdirAll("var/db/pkg", 0755) != nil {
		return ErrSource
	}
	output, err := root.OpenFile("var/db/pkg/local.sqlite", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return ErrSource
	}
	defer output.Close()
	count, err := io.Copy(output, io.LimitReader(file, info.Size()+1))
	after, statErr := file.Stat()
	if err != nil || statErr != nil || count != info.Size() || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) || output.Sync() != nil {
		return ErrSource
	}
	return output.Close()
}
