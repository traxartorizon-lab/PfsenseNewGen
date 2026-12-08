//go:build freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package labpf

import (
	"errors"
	"os"
	"path"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

const lockPath = "/usr/local/share/pfsense-ligth-lab/.pf.lock"

func lockOpenat(parent int, name string, flags int, mode uint32) (int, error) {
	value, err := syscall.BytePtrFromString(name)
	if err != nil {
		return -1, err
	}
	fd, _, errno := syscall.Syscall6(syscall.SYS_OPENAT, uintptr(parent), uintptr(unsafe.Pointer(value)), uintptr(flags), uintptr(mode), 0, 0)
	runtime.KeepAlive(value)
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}

// The lock inode persists across runs: unlinking a held lock would let another
// process lock a replacement inode while the first process still owns its fd.
func acquireLock(name string) (func() error, error) {
	if !strings.HasPrefix(name, "/") || path.Clean(name) != name || len(name) > 1024 {
		return nil, ErrScope
	}
	parts := strings.Split(name[1:], "/")
	if len(parts) < 2 {
		return nil, ErrScope
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, ErrScope
	}
	directories := []int{fd}
	defer func() {
		for _, directory := range directories {
			syscall.Close(directory)
		}
	}()
	for i := 0; i < len(parts); i++ {
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&syscall.S_IFMT != syscall.S_IFDIR || st.Mode&(0022|syscall.S_ISUID|syscall.S_ISGID) != 0 {
			return nil, ErrScope
		}
		if i == len(parts)-1 {
			break
		}
		next, err := lockOpenat(fd, parts[i], syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
		if err != nil {
			return nil, ErrScope
		}
		directories = append(directories, next)
		fd = next
	}
	leaf := parts[len(parts)-1]
	flags := syscall.O_RDWR | syscall.O_CLOEXEC | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	fileFD, err := lockOpenat(fd, leaf, flags|syscall.O_CREAT|syscall.O_EXCL, 0600)
	if errors.Is(err, syscall.EEXIST) {
		var before syscall.Stat_t
		if syscall.Fstatat(fd, leaf, &before, 0x200) != nil || !trustedLock(before) {
			return nil, ErrScope
		}
		fileFD, err = lockOpenat(fd, leaf, flags, 0)
	}
	if err != nil {
		return nil, ErrScope
	}
	file := os.NewFile(uintptr(fileFD), "lab-pf-lock")
	if file == nil {
		syscall.Close(fileFD)
		return nil, ErrScope
	}
	ok := false
	defer func() {
		if !ok {
			file.Close()
		}
	}()
	var opened, bound syscall.Stat_t
	if syscall.Fstat(fileFD, &opened) != nil || !trustedLock(opened) || syscall.Fstatat(fd, leaf, &bound, 0x200) != nil || !trustedLock(bound) || opened.Dev != bound.Dev || opened.Ino != bound.Ino {
		return nil, ErrScope
	}
	if err := syscall.Flock(fileFD, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrOccupied
		}
		return nil, ErrScope
	}
	ok = true
	var once sync.Once
	var closeErr error
	return func() error {
		once.Do(func() { closeErr = errors.Join(syscall.Flock(fileFD, syscall.LOCK_UN), file.Close()) })
		return closeErr
	}, nil
}

func trustedLock(st syscall.Stat_t) bool {
	return st.Uid == 0 && st.Nlink == 1 && st.Mode&syscall.S_IFMT == syscall.S_IFREG && st.Mode&07777 == 0600
}
