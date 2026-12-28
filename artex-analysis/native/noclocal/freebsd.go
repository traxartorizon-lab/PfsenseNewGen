//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package noclocal

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	analysis "github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/noc"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var errLocal = errors.New("unsafe_noc_local_resource")

const maxState = 1024 * 1024

type Store struct {
	mu        sync.Mutex
	dir       string
	statePath string
	lock      *os.File
	closed    bool
}

func protected(path string, dir bool) (os.FileInfo, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errLocal
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	current := "/"
	for i := -1; i < len(parts); i++ {
		if i >= 0 {
			current = filepath.Join(current, parts[i])
		}
		info, err := os.Lstat(current)
		if err != nil {
			return nil, errLocal
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || info.Mode().Perm()&0022 != 0 || info.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid) != 0 {
			return nil, errLocal
		}
		if i == len(parts)-1 {
			if dir && !info.IsDir() || !dir && (!info.Mode().IsRegular() || st.Nlink != 1 || info.Mode().Perm() != 0600) {
				return nil, errLocal
			}
			return info, nil
		}
		if !info.IsDir() {
			return nil, errLocal
		}
	}
	return nil, errLocal
}
func openPrivate(path string, flags int) (*os.File, error) {
	fd, err := syscall.Open(path, flags|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		syscall.Close(fd)
		return nil, errLocal
	}
	info, err := f.Stat()
	bound, berr := protected(path, false)
	if err != nil || berr != nil || !os.SameFile(info, bound) {
		f.Close()
		return nil, errLocal
	}
	return f, nil
}
func OpenStore() (*Store, error) {
	return openStore(StatePath)
}

func OpenDefenseStore() (*Store, error) {
	return openStore(DefenseStatePath)
}

func openStore(statePath string) (*Store, error) {
	if os.Geteuid() != 0 {
		return nil, errLocal
	}
	dir := filepath.Dir(StatePath)
	if _, err := protected(dir, true); err != nil {
		return nil, err
	}
	lock, err := openPrivate(filepath.Join(dir, ".noc.lock"), syscall.O_RDWR|syscall.O_CREAT)
	if err != nil {
		return nil, err
	}
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		lock.Close()
		return nil, errLocal
	}
	return &Store{dir: dir, statePath: statePath, lock: lock}, nil
}
func (s *Store) Load() (noc.State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return noc.State{}, errLocal
	}
	return readState(s.statePath)
}

func ReadDefenseState() (noc.State, error) { return readState(DefenseStatePath) }

func readState(statePath string) (noc.State, error) {
	if _, err := protected(filepath.Dir(statePath), true); err != nil {
		return noc.State{}, err
	}
	if _, err := os.Lstat(statePath); os.IsNotExist(err) {
		return noc.State{Version: 1}, nil
	} else if err != nil {
		return noc.State{}, err
	}
	f, err := openPrivate(statePath, syscall.O_RDONLY)
	if err != nil {
		return noc.State{}, err
	}
	defer f.Close()
	info, _ := f.Stat()
	if info == nil || info.Size() > maxState {
		return noc.State{}, errLocal
	}
	data, err := io.ReadAll(io.LimitReader(f, maxState+1))
	if err != nil || len(data) > maxState {
		return noc.State{}, errLocal
	}
	var state noc.State
	if safejson.Decode(data, &state, maxState, false) != nil {
		return noc.State{}, errLocal
	}
	return state, nil
}
func (s *Store) Save(state noc.State) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errLocal
	}
	data, err := json.Marshal(state)
	if err != nil || len(data) > maxState {
		return errLocal
	}
	return s.saveJSON(s.statePath, data)
}

// Caller holds the exclusive store mutex and native .noc.lock. Budget state is
// separate so file rollback does not change the older NOC journal schema.
func (s *Store) saveJSON(path string, data []byte) error {
	if _, err := protected(s.dir, true); err != nil {
		return err
	}
	if _, err := os.Lstat(path); err == nil {
		if _, err := protected(path, false); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	tmp := filepath.Join(s.dir, ".noc-state-"+hex.EncodeToString(nonce[:])+".tmp")
	f, err := openPrivate(tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL)
	if err != nil {
		return err
	}
	renamed := false
	defer func() {
		f.Close()
		if !renamed {
			os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	renamed = true
	dir, err := os.Open(s.dir)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (s *Store) LoadUsage() (analysis.UsageState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var state analysis.UsageState
	if s.closed {
		return state, errLocal
	}
	path := filepath.Join(s.dir, "openai-usage.json")
	if _, err := protected(s.dir, true); err != nil {
		return state, err
	}
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		return state, nil
	}
	f, err := openPrivate(path, syscall.O_RDONLY)
	if err != nil {
		return state, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || safejson.Decode(data, &state, 4096, false) != nil || !state.Valid() {
		return state, errLocal
	}
	return state, nil
}
func (s *Store) SaveUsage(state analysis.UsageState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !state.Valid() {
		return errLocal
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return s.saveJSON(filepath.Join(s.dir, "openai-usage.json"), data)
}
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return s.lock.Close()
}

// Only the exclusive durable-store owner may remove a dead root socket. A
// live listener, foreign inode, link, ownership/mode change or ambiguous dial
// error is refused. The persistent store lock is never unlinked.
func (s *Store) PrepareSocket() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errLocal
	}
	if _, err := protected(s.dir, true); err != nil {
		return err
	}
	info, err := os.Lstat(SocketPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0600 {
		return errLocal
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || st.Nlink != 1 {
		return errLocal
	}
	c, err := net.DialTimeout("unix", SocketPath, time.Second)
	if err == nil {
		c.Close()
		return errLocal
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return errLocal
	}
	current, err := os.Lstat(SocketPath)
	if err != nil || !os.SameFile(info, current) {
		return errLocal
	}
	return os.Remove(SocketPath)
}

// The version/uid prefix is fixed by FreeBSD sys/sys/ucred.h XUCRED_VERSION=0.
// Reject unknown layouts; no request-supplied identity is a peer credential.
func rootPeer(c *net.UnixConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	err = raw.Control(func(fd uintptr) {
		var credential [256]byte
		size := uint32(len(credential))
		_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, 0, 1, uintptr(unsafe.Pointer(&credential[0])), uintptr(unsafe.Pointer(&size)), 0)
		runtime.KeepAlive(&credential)
		ok = errno == 0 && size >= 12 && size <= 256 && binary.LittleEndian.Uint32(credential[:4]) == 0 && binary.LittleEndian.Uint32(credential[4:8]) == 0
	})
	return err == nil && ok
}
func serveOne(c *net.UnixConn, controller *noc.Controller) {
	defer c.Close()
	if !rootPeer(c) {
		return
	}
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	reader := bufio.NewReaderSize(io.LimitReader(c, MaxEnvelope+2), MaxEnvelope+2)
	data, err := reader.ReadBytes('\n')
	response := Response{Error: "invalid_request"}
	if err == nil && len(data) <= MaxEnvelope+1 && len(data) > 1 {
		response = Handle(data[:len(data)-1], controller, time.Now().UTC())
	}
	out, err := json.Marshal(response)
	if err != nil || len(out) > MaxResponse {
		out = []byte(`{"ok":false,"error":"response_too_large"}`)
	}
	_, _ = c.Write(append(out, '\n'))
}
func Serve(ctx context.Context, controller *noc.Controller) error {
	if os.Geteuid() != 0 || controller == nil {
		return errLocal
	}
	if _, err := protected(filepath.Dir(SocketPath), true); err != nil {
		return err
	}
	if _, err := os.Lstat(SocketPath); !os.IsNotExist(err) {
		return errLocal
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: SocketPath, Net: "unix"})
	if err != nil {
		return err
	}
	listener.SetUnlinkOnClose(false)
	info, err := os.Lstat(SocketPath)
	if err != nil {
		listener.Close()
		return errLocal
	}
	if err = os.Chmod(SocketPath, 0600); err != nil {
		listener.Close()
		return err
	}
	defer func() {
		listener.Close()
		if current, e := os.Lstat(SocketPath); e == nil && os.SameFile(info, current) {
			os.Remove(SocketPath)
		}
	}()
	go func() { <-ctx.Done(); listener.Close() }()
	slots := make(chan struct{}, 8)
	var workers sync.WaitGroup
	defer workers.Wait()
	for {
		connection, e := listener.AcceptUnix()
		if e != nil {
			if ctx.Err() != nil {
				return nil
			}
			return e
		}
		select {
		case slots <- struct{}{}:
			workers.Add(1)
			go func() { defer workers.Done(); defer func() { <-slots }(); serveOne(connection, controller) }()
		default:
			connection.Close()
		}
	}
}
