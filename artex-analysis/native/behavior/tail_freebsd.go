//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package behavior

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const FilterPath = "/var/log/filter.log"

type Tail struct {
	file       *os.File
	identity   os.FileInfo
	partial    []byte
	dropping   bool
	backlogged bool
}

func protectedLog() (os.FileInfo, error) {
	current := "/"
	parts := strings.Split(strings.TrimPrefix(FilterPath, "/"), "/")
	for i, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return nil, ErrRecord
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || info.Mode().Perm()&0022 != 0 || info.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid) != 0 {
			return nil, ErrRecord
		}
		if i < len(parts)-1 {
			if !info.IsDir() {
				return nil, ErrRecord
			}
			continue
		}
		if !info.Mode().IsRegular() || st.Nlink != 1 {
			return nil, ErrRecord
		}
		return info, nil
	}
	return nil, ErrRecord
}
func (t *Tail) open(startAtEnd bool) error {
	bound, err := protectedLog()
	if err != nil {
		return err
	}
	fd, err := syscall.Open(FilterPath, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ErrRecord
	}
	f := os.NewFile(uintptr(fd), FilterPath)
	if f == nil {
		syscall.Close(fd)
		return ErrRecord
	}
	info, err := f.Stat()
	if err != nil || !os.SameFile(info, bound) {
		f.Close()
		return ErrRecord
	}
	if startAtEnd {
		if _, err := f.Seek(0, io.SeekEnd); err != nil {
			f.Close()
			return ErrRecord
		}
	}
	t.file = f
	t.identity = info
	t.partial = nil
	t.dropping = false
	t.backlogged = false
	return nil
}
func OpenTail() (*Tail, error) {
	t := &Tail{}
	if err := t.open(true); err != nil {
		return nil, err
	}
	return t, nil
}
func (t *Tail) Close() error {
	if t == nil || t.file == nil {
		return nil
	}
	err := t.file.Close()
	t.file = nil
	return err
}

// Poll never starts from old history on startup. Rotation is followed only after
// draining the previous descriptor. Parsing also enforces a fresh timestamp.
// At most 64KiB is read per call; oversized lines are discarded without growing
// the partial buffer. Consumers must report overload rather than fabricate data.
func (t *Tail) Poll() ([]string, error) {
	if t == nil || t.file == nil {
		return nil, ErrRecord
	}
	// Permission changes must be noticed even when a busy writer prevents EOF.
	if _, err := protectedLog(); err != nil {
		return nil, err
	}
	info, err := t.file.Stat()
	if err != nil {
		return nil, ErrRecord
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Nlink > 1 || info.Mode().Perm()&0022 != 0 || !info.Mode().IsRegular() {
		return nil, ErrRecord
	}
	t.backlogged = false
	lines := []string{}
	var data [4096]byte
	for budget := 0; budget < 65536; {
		n, err := t.file.Read(data[:])
		budget += n
		for _, b := range data[:n] {
			if b == '\n' {
				if !t.dropping && len(t.partial) > 0 {
					lines = append(lines, string(t.partial))
				}
				t.partial = nil
				t.dropping = false
				continue
			}
			if t.dropping {
				continue
			}
			if len(t.partial) >= 4096 {
				t.partial = nil
				t.dropping = true
				continue
			}
			t.partial = append(t.partial, b)
		}
		if err == io.EOF {
			current, e := protectedLog()
			if e != nil {
				return nil, e
			}
			if !os.SameFile(t.identity, current) {
				if t.file.Close() != nil {
					return nil, ErrRecord
				}
				t.file = nil
				if e = t.open(false); e != nil {
					return nil, e
				}
			} else {
				position, e := t.file.Seek(0, io.SeekCurrent)
				if e != nil {
					return nil, ErrRecord
				}
				if current.Size() < position {
					if _, e = t.file.Seek(0, io.SeekStart); e != nil {
						return nil, ErrRecord
					}
					t.partial = nil
					t.dropping = false
				}
			}
			return lines, nil
		}
		if err != nil || n == 0 {
			return nil, ErrRecord
		}
	}
	position, e := t.file.Seek(0, io.SeekCurrent)
	current, e2 := t.file.Stat()
	if e != nil || e2 != nil {
		return nil, ErrRecord
	}
	t.backlogged = current.Size() > position
	return lines, nil
}

func (t *Tail) Backlogged() bool { return t != nil && t.backlogged }
