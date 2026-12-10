//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// Content, ownership, permissions, links and hardlink relationships are bound.
// Root's mode is normalized to the 0755 override applied by makefs, without
// making the private staging directory accessible on the builder.
func TreeDigest(directory string) (string, error) {
	hash := sha256.New()
	links := map[[2]uint64]string{}
	dataHashes := map[[2]uint64]string{}
	count := 0
	err := filepath.WalkDir(directory, func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return ErrSource
		}
		count++
		if count > 150000 {
			return ErrSource
		}
		relative, e := filepath.Rel(directory, name)
		if e != nil {
			return ErrSource
		}
		info, e := os.Lstat(name)
		if e != nil {
			return ErrSource
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return ErrSource
		}
		mode := info.Mode()
		if relative == "." {
			mode = os.ModeDir | 0755
		}
		record := struct {
			Path                   string
			Mode                   uint32
			UID, GID               uint32
			Size                   int64
			Digest, Link, Hardlink string
		}{Path: relative, Mode: uint32(mode), UID: stat.Uid, GID: stat.Gid}
		inode := [2]uint64{uint64(stat.Dev), uint64(stat.Ino)}
		switch {
		case info.Mode().IsRegular():
			record.Size = info.Size()
			if record.Size < 0 || record.Size > 256<<20 {
				return ErrSource
			}
			if previous, ok := links[inode]; ok {
				record.Hardlink = previous
				record.Digest = dataHashes[inode]
			} else {
				file, e := os.Open(name)
				if e != nil {
					return ErrSource
				}
				digest := sha256.New()
				n, e := io.Copy(digest, io.LimitReader(file, record.Size+1))
				file.Close()
				if e != nil || n != record.Size {
					return ErrSource
				}
				record.Digest = hex.EncodeToString(digest.Sum(nil))
				links[inode] = relative
				dataHashes[inode] = record.Digest
			}
		case info.Mode()&os.ModeSymlink != 0:
			record.Link, e = os.Readlink(name)
			if e != nil {
				return ErrSource
			}
		case info.IsDir():
		default:
			return ErrSource
		}
		encoded, e := json.Marshal(record)
		if e != nil {
			return ErrSource
		}
		hash.Write(encoded)
		hash.Write([]byte{'\n'})
		return nil
	})
	if err != nil {
		return "", ErrSource
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
