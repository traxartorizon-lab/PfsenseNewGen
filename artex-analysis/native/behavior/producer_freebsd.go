//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package behavior

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func NativeProducerSecure() bool {
	// /var/run is a root sticky directory on the tested platform. The fixed PID
	// file is opened without following links and verified through its descriptor.
	parent, err := os.Lstat("/var/run")
	if err != nil || !parent.IsDir() || parent.Mode()&os.ModeSymlink != 0 {
		return false
	}
	ps, ok := parent.Sys().(*syscall.Stat_t)
	if !ok || ps.Uid != 0 || parent.Mode().Perm()&0022 != 0 && parent.Mode()&os.ModeSticky == 0 {
		return false
	}
	fd, err := syscall.Open("/var/run/syslog.pid", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), "syslog.pid")
	if f == nil {
		syscall.Close(fd)
		return false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() > 16 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Nlink != 1 {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(f, 17))
	if err != nil || len(data) > 16 {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 1 {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/ps", "-ww", "-p", strconv.Itoa(pid), "-o", "uid=", "-o", "comm=", "-o", "args=")
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin", "LC_ALL=C"}
	cmd.WaitDelay = time.Second
	var output limitedProducer
	cmd.Stdout = &output
	cmd.Stderr = io.Discard
	if cmd.Run() != nil || ctx.Err() != nil || output.exceeded {
		return false
	}
	return SecureProducer(output.data.String())
}

type limitedProducer struct {
	data     bytes.Buffer
	exceeded bool
}

func (b *limitedProducer) Write(p []byte) (int, error) {
	if b.data.Len()+len(p) > 4096 {
		b.exceeded = true
		return len(p), nil
	}
	return b.data.Write(p)
}
