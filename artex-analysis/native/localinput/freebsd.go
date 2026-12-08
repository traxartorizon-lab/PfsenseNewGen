//go:build freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package localinput

import (
	"crypto/rand"
	"encoding/hex"
	"io"
	"os"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/eve"
)

const atSymlinkNoFollow = 0x200

// MNT_LOCAL in FreeBSD sys/sys/mount.h; syscall does not export this flag.
// https://raw.githubusercontent.com/freebsd/freebsd-src/releng/15.0/sys/sys/mount.h
const mountLocal = 0x1000

type heldNode struct {
	file   *os.File
	before syscall.Stat_t
	name   string
}

type heldPath struct {
	nodes []heldNode
	limit int
}

func loadPath(configPath string) (Snapshot, error) {
	if !canonicalPath(configPath) {
		return Snapshot{}, ErrInvalidConfig
	}
	config, err := openTrusted(configPath, maxConfigBytes)
	if err != nil {
		return Snapshot{}, err
	}
	defer config.close()
	configJSON, err := config.read()
	if err != nil {
		return Snapshot{}, err
	}
	cfg, err := parseConfig(configJSON)
	if err != nil {
		return Snapshot{}, err
	}
	paths := []*heldPath{config}
	defer func() {
		for _, p := range paths[1:] {
			p.close()
		}
	}()
	for _, item := range []struct {
		path  string
		limit int
	}{
		{cfg.PolicyPath, maxDocumentBytes}, {cfg.RulesPath, maxDocumentBytes}, {cfg.EVEPath, maxEVEBytes},
	} {
		opened, err := openTrusted(item.path, item.limit)
		if err != nil {
			return Snapshot{}, err
		}
		paths = append(paths, opened)
	}
	var data [3][]byte
	for i, p := range paths[1:] {
		data[i], err = p.read()
		if err != nil {
			return Snapshot{}, err
		}
	}
	// No returned bytes or identities are used until every held input and its
	// descriptor-relative namespace bindings pass this common final boundary.
	for _, p := range paths {
		if err := p.validate(); err != nil {
			return Snapshot{}, err
		}
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Snapshot{}, ErrUntrustedSource
	}
	session := "session-" + hex.EncodeToString(nonce[:])
	return Snapshot{
		Config: cfg, PolicyJSON: data[0], RulesJSON: data[1], EVEJSONL: data[2],
		Channel:    eve.Channel{CollectorID: cfg.CollectorID, InterfaceID: cfg.InterfaceID, SensorBootID: session},
		Provenance: Provenance{Kind: "local_unix_mode_snapshot", Verified: true, SessionID: session, Purpose: cfg.Purpose, SensorBootAuthenticated: false},
	}, nil
}

func openTrusted(path string, limit int) (*heldPath, error) {
	if !canonicalPath(path) {
		return nil, ErrInvalidConfig
	}
	p := &heldPath{limit: limit}
	ok := false
	defer func() {
		if !ok {
			p.close()
		}
	}()
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return nil, ErrUntrustedSource
	}
	if err = p.add(fd, "", true); err != nil {
		return nil, err
	}
	parts := strings.Split(path[1:], "/")
	for i, part := range parts {
		isDir := i < len(parts)-1
		parent := int(p.nodes[len(p.nodes)-1].file.Fd())
		var preliminary syscall.Stat_t
		if !isDir {
			// Reject device nodes and FIFOs before open, then bind the opened
			// descriptor to this checked regular-file identity below.
			if syscall.Fstatat(parent, part, &preliminary, atSymlinkNoFollow) != nil {
				return nil, ErrUntrustedSource
			}
			if err := trustedStat(preliminary, false, limit); err != nil {
				return nil, err
			}
		}
		flags := syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
		if isDir {
			flags |= syscall.O_DIRECTORY
		}
		fd, err = openat(parent, part, flags)
		if err != nil {
			return nil, ErrUntrustedSource
		}
		if err = p.add(fd, part, isDir); err != nil {
			return nil, err
		}
		if !isDir && !sameFile(preliminary, p.nodes[len(p.nodes)-1].before) {
			return nil, ErrSourceChanged
		}
	}
	ok = true
	return p, nil
}

func openat(parent int, name string, flags int) (int, error) {
	bytes, err := syscall.BytePtrFromString(name)
	if err != nil {
		return -1, err
	}
	fd, _, errno := syscall.Syscall6(syscall.SYS_OPENAT, uintptr(parent), uintptr(unsafe.Pointer(bytes)), uintptr(flags), 0, 0, 0)
	runtime.KeepAlive(bytes)
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}

func (p *heldPath) add(fd int, name string, dir bool) error {
	file := os.NewFile(uintptr(fd), "local-source")
	if file == nil {
		syscall.Close(fd)
		return ErrUntrustedSource
	}
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil {
		file.Close()
		return ErrUntrustedSource
	}
	if err := trustedStat(st, dir, p.limit); err != nil {
		file.Close()
		return err
	}
	if trustedFilesystem(fd) != nil || trustedACL(fd) != nil {
		file.Close()
		return ErrUntrustedSource
	}
	p.nodes = append(p.nodes, heldNode{file: file, before: st, name: name})
	return nil
}

func trustedStat(st syscall.Stat_t, dir bool, limit int) error {
	want := uint16(syscall.S_IFREG)
	if dir {
		want = syscall.S_IFDIR
	}
	if st.Uid != 0 || st.Mode&syscall.S_IFMT != want || st.Mode&(0022|syscall.S_ISUID|syscall.S_ISGID) != 0 {
		return ErrUntrustedSource
	}
	if !dir {
		if st.Nlink != 1 || st.Size < 0 {
			return ErrUntrustedSource
		}
		if st.Size > int64(limit) {
			return ErrSourceTooLarge
		}
	}
	return nil
}

func (p *heldPath) read() ([]byte, error) {
	node := &p.nodes[len(p.nodes)-1]
	var before syscall.Stat_t
	if syscall.Fstat(int(node.file.Fd()), &before) != nil || !sameFile(node.before, before) {
		return nil, ErrSourceChanged
	}
	data, err := io.ReadAll(io.LimitReader(node.file, int64(p.limit)+1))
	if err != nil {
		return nil, ErrUntrustedSource
	}
	if len(data) > p.limit {
		return nil, ErrSourceTooLarge
	}
	var after syscall.Stat_t
	if syscall.Fstat(int(node.file.Fd()), &after) != nil || !sameFile(before, after) || int64(len(data)) != before.Size {
		return nil, ErrSourceChanged
	}
	return data, nil
}

func sameFile(a, b syscall.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Nlink == b.Nlink && a.Mode == b.Mode && a.Uid == b.Uid && a.Gid == b.Gid &&
		a.Size == b.Size && a.Mtimespec == b.Mtimespec && a.Ctimespec == b.Ctimespec && a.Flags == b.Flags && a.Gen == b.Gen
}

func (p *heldPath) validate() error {
	for i, node := range p.nodes {
		fd := int(node.file.Fd())
		dir := i < len(p.nodes)-1
		var st syscall.Stat_t
		if syscall.Fstat(fd, &st) != nil || trustedStat(st, dir, p.limit) != nil || trustedFilesystem(fd) != nil || trustedACL(fd) != nil {
			return ErrUntrustedSource
		}
		if st.Dev != node.before.Dev || st.Ino != node.before.Ino || (!dir && !sameFile(node.before, st)) {
			return ErrSourceChanged
		}
		if i > 0 {
			var linked syscall.Stat_t
			if syscall.Fstatat(int(p.nodes[i-1].file.Fd()), node.name, &linked, atSymlinkNoFollow) != nil ||
				linked.Dev != st.Dev || linked.Ino != st.Ino || linked.Mode&syscall.S_IFMT != st.Mode&syscall.S_IFMT {
				return ErrSourceChanged
			}
		}
	}
	return nil
}

// A remote server's claimed UID 0 is not this host's local root boundary.
// Unsupported local filesystem kinds also fail closed until explicitly reviewed.
func trustedFilesystem(fd int) error {
	var fs syscall.Statfs_t
	if syscall.Fstatfs(fd, &fs) != nil || !localFilesystem(fs) {
		return ErrUntrustedSource
	}
	return nil
}

func localFilesystem(fs syscall.Statfs_t) bool {
	if fs.Flags&mountLocal == 0 {
		return false
	}
	var name []byte
	for _, b := range fs.Fstypename {
		if b == 0 {
			break
		}
		name = append(name, byte(b))
	}
	switch string(name) {
	case "ufs", "zfs", "tmpfs":
		return true
	default:
		return false
	}
}

func (p *heldPath) close() {
	for i := len(p.nodes) - 1; i >= 0; i-- {
		p.nodes[i].file.Close()
	}
}

func trustedACL(fd int) error {
	valid, unsupported := false, 0
	for _, kind := range []int{aclNFS4, aclAccess} {
		acl := aclData{MaxCount: aclMaxEntries}
		_, _, errno := syscall.Syscall(syscall.SYS___ACL_GET_FD, uintptr(fd), uintptr(kind), uintptr(unsafe.Pointer(&acl)))
		runtime.KeepAlive(&acl)
		switch errno {
		case 0:
			if !validACL(&acl, kind) {
				return ErrUntrustedSource
			}
			valid = true
		case syscall.EOPNOTSUPP:
			unsupported++
		case syscall.EINVAL: // The other ACL brand may be enabled on this filesystem.
		default:
			return ErrUntrustedSource
		}
	}
	if valid || unsupported == 2 {
		return nil
	}
	return ErrUntrustedSource
}
