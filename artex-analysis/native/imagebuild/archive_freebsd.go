//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"context"
	"fmt"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/trustedexec"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"
)

func seedBaseArchive(root *os.Root, entries []Entry, flags map[string]string) (int, error) {
	var archive *Entry
	for i := range entries {
		if entries[i].Path == "/usr/local/share/pfSense/base.txz" {
			archive = &entries[i]
			break
		}
	}
	if archive == nil || !trustedParents("/usr/local/share/pfSense", map[string]bool{}) {
		return 0, ErrSource
	}
	info, err := os.Lstat(archive.Path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 256<<20 {
		return 0, ErrSource
	}
	fd, err := syscall.Open(archive.Path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return 0, ErrSource
	}
	source := os.NewFile(uintptr(fd), archive.Path)
	defer source.Close()
	actual, err := source.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return 0, ErrSource
	}
	const temporary = ".verified-base.txz"
	file, err := root.OpenFile(temporary, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return 0, ErrSource
	}
	defer func() { file.Close(); root.Remove(temporary) }()
	n, matched := copyMatching(file, io.LimitReader(source, actual.Size()+1), archive.Checksum)
	if !matched || n != actual.Size() || file.Sync() != nil {
		return 0, fmt.Errorf("%w: base_archive_digest", ErrSource)
	}
	fmt.Fprintln(os.Stdout, "factory_base_archive_digest_verified")
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		return 0, ErrSource
	}
	if !trustedexec.Check("/usr/bin/tar") {
		return 0, fmt.Errorf("%w: base_archive_reader", ErrSource)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	// libarchive converts the authenticated vendor archive to a bounded stream.
	// Go owns all path checks and filesystem writes; no extraction runs in tar.
	cmd := exec.CommandContext(ctx, "/usr/bin/tar", "-cf", "-", "--format=pax", "@-")
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin", "LC_ALL=C"}
	cmd.Dir = "/"
	cmd.Stdin = file
	cmd.Stderr = io.Discard
	stream, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return 0, ErrSource
	}
	waited := false
	defer func() {
		stream.Close()
		if !waited {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	reader := &countedReader{Reader: io.LimitReader(stream, 4<<30+1)}
	count, err := extractBaseTar(reader, root, flags)
	if err != nil || reader.count > 4<<30 {
		return count, fmt.Errorf("%w: base_archive_entries: %v", ErrSource, err)
	}
	err = cmd.Wait()
	waited = true
	if err != nil || count == 0 {
		return count, fmt.Errorf("%w: base_archive_conversion", ErrSource)
	}
	return count, nil
}
