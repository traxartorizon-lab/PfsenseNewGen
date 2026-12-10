//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// The verified seed remains reusable after a failed assembly. Existing regular
// files are linked read-only in use; every planned replacement uses rename.
func cloneSeed(source, destination string) error {
	output, err := os.OpenRoot(destination)
	if err != nil {
		return ErrSource
	}
	defer output.Close()
	count := 0
	return filepath.WalkDir(source, func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return ErrSource
		}
		relative, e := filepath.Rel(source, name)
		if e != nil {
			return ErrSource
		}
		if relative == "." {
			return nil
		}
		count++
		if count%10000 == 0 {
			fmt.Fprintln(os.Stdout, "factory_seed_clone_entries", count)
		}
		info, e := os.Lstat(name)
		if e != nil {
			return ErrSource
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return ErrSource
		}
		switch {
		case info.IsDir():
			if e := output.Mkdir(relative, info.Mode().Perm()); e != nil {
				return fmt.Errorf("%w: clone_mkdir: %v", ErrSource, e)
			}
			if e := output.Chown(relative, int(stat.Uid), int(stat.Gid)); e != nil {
				return fmt.Errorf("%w: clone_chown: %v", ErrSource, e)
			}
			if e := output.Chmod(relative, info.Mode()&(os.ModePerm|os.ModeSticky|os.ModeSetgid|os.ModeSetuid)); e != nil {
				return fmt.Errorf("%w: clone_mode: %v", ErrSource, e)
			}
		case info.Mode().IsRegular():
			if e := os.Link(name, filepath.Join(destination, relative)); e != nil {
				return fmt.Errorf("%w: clone_link: %v", ErrSource, e)
			}
		case info.Mode()&os.ModeSymlink != 0:
			target, e := os.Readlink(name)
			if e != nil {
				return ErrSource
			}
			if e := output.Symlink(target, relative); e != nil {
				return fmt.Errorf("%w: clone_symlink: %v", ErrSource, e)
			}
			if e := output.Lchown(relative, int(stat.Uid), int(stat.Gid)); e != nil {
				return fmt.Errorf("%w: clone_symlink_owner: %v", ErrSource, e)
			}
		default:
			return ErrSource
		}
		return nil
	})
}
