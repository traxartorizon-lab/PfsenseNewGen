//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/supervisor"
)

const supervisorLock = "/usr/local/share/pfsense-ligth-lab/.supervisor.lock"

func serviceLock() (*os.File, error) {
	if !trustedResource("/usr/local/share/pfsense-ligth-lab", true) {
		return nil, ErrRuntime
	}
	fd, err := syscall.Open(supervisorLock, syscall.O_RDWR|syscall.O_CREAT|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, ErrRuntime
	}
	f := os.NewFile(uintptr(fd), supervisorLock)
	if f == nil {
		syscall.Close(fd)
		return nil, ErrRuntime
	}
	info, err := f.Stat()
	bound, berr := os.Lstat(supervisorLock)
	if err != nil || berr != nil || !os.SameFile(info, bound) || !trusted(supervisorLock) || info.Mode().Perm() != 0600 || syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil, ErrRuntime
	}
	return f, nil
}

// The leader is deliberately NOT reaped in a background goroutine. Its PID
// remains reserved until the entire group has been signaled, avoiding PID reuse
// when a failed worker leaves a PHP/pfctl descendant behind.
func startWorker(ctx context.Context, executable string, arguments []string, environment []string) (supervisor.Process, error) {
	reader, writer, err := os.Pipe()
	if err != nil {
		return supervisor.Process{}, err
	}
	cmd := exec.Command(executable, arguments...)
	cmd.Dir = "/"
	cmd.Env = environment
	cmd.ExtraFiles = []*os.File{writer}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGUSR2}
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err = cmd.Start(); err != nil {
		reader.Close()
		writer.Close()
		return supervisor.Process{}, err
	}
	writer.Close()
	progress := make(chan byte, 64)
	reading, cancel := context.WithCancel(ctx)
	go func() {
		defer close(progress)
		var bytes [32]byte
		for {
			n, e := reader.Read(bytes[:])
			for _, lane := range bytes[:n] {
				select {
				case progress <- lane:
				case <-reading.Done():
					return
				}
			}
			if e != nil {
				return
			}
		}
	}()
	return supervisor.Process{Progress: progress, StopWait: func() error {
		cancel()
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		reader.Close()
		_ = cmd.Wait() // SIGKILL/ordinary exit is expected; cleanup errors are not.
		if err != nil && !errors.Is(err, syscall.ESRCH) {
			return ErrRuntime
		}
		return nil
	}}, nil
}

func platformSupervise() error {
	self, err := os.Executable()
	if err != nil || self != "/usr/local/sbin/artexd" || !trusted(self) || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getenv("ARTEX_SUPERVISED") != "" {
		return ErrRuntime
	}
	lock, err := serviceLock()
	if err != nil {
		return err
	}
	defer lock.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	for ctx.Err() == nil {
		// No controller/runtime lock can be held here. Recovery only removes
		// expired effects and never starts analysis or creates a new block.
		if ExpireOnce() == nil && ctx.Err() == nil {
			process, e := startWorker(ctx, self, []string{"--serve"}, []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin", "LC_ALL=C", "GOMEMLIMIT=96MiB", "ARTEX_SUPERVISED=1", "NORMA_DISABLE_RIPGREP=1", "NORMA_RIPGREP_NO_INSTALL=1"})
			if e == nil {
				_ = supervisor.Watch(ctx, process, supervisor.Limits{Startup: 180 * time.Second, Stalled: 90 * time.Second, Poll: time.Second})
			}
		}
		if ctx.Err() != nil {
			break
		}
		fmt.Fprintln(os.Stderr, "defensive_worker_unavailable; owned_expiry_recovery_retry")
		timer := time.NewTimer(5 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	return ExpireOnce()
}

type childProgress struct {
	pipe   *os.File
	lanes  chan byte
	done   chan struct{}
	parent chan os.Signal
	once   sync.Once
}

func supervisedChild() (*childProgress, error) {
	if os.Getenv("ARTEX_SUPERVISED") == "" {
		return &childProgress{}, nil
	}
	if os.Getenv("ARTEX_SUPERVISED") != "1" || syscall.Getpgrp() != os.Getpid() {
		return nil, ErrRuntime
	}
	pipe := os.NewFile(3, "artex-private-progress")
	info, err := pipe.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		pipe.Close()
		return nil, ErrRuntime
	}
	syscall.CloseOnExec(3)
	p := &childProgress{pipe: pipe, lanes: make(chan byte, 16), done: make(chan struct{}), parent: make(chan os.Signal, 1)}
	signal.Notify(p.parent, syscall.SIGUSR2)
	killGroup := func() { _ = syscall.Kill(-os.Getpid(), syscall.SIGKILL) }
	go func() {
		select {
		case <-p.parent:
			killGroup()
		case <-p.done:
		}
	}()
	// Also closes the fork/exec/Notify race if the parent has already exited.
	if os.Getppid() == 1 {
		killGroup()
	}
	go func() {
		for {
			select {
			case <-p.done:
				return
			case lane := <-p.lanes:
				if _, e := pipe.Write([]byte{lane}); e != nil {
					killGroup()
					return
				}
			}
		}
	}()
	return p, nil
}

func (p *childProgress) beat(lane byte) {
	if p.pipe != nil {
		select {
		case p.lanes <- lane:
		default:
		}
	}
}
func (p *childProgress) close() {
	if p.pipe != nil {
		p.once.Do(func() { close(p.done); signal.Stop(p.parent); p.pipe.Close() })
	}
}
