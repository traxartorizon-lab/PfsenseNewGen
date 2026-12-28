//go:build freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package localinput

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"syscall"
)

// ReadRootFile reuses the descriptor-relative local filesystem/ACL boundary.
func ReadRootFile(path string, limit int) ([]byte, error) {
	if limit < 1 || limit > 8*1024*1024 {
		return nil, ErrSourceTooLarge
	}
	p, err := openTrusted(path, limit)
	if err != nil {
		return nil, err
	}
	defer p.close()
	data, err := p.read()
	if err != nil {
		return nil, err
	}
	if err = p.validate(); err != nil {
		return nil, err
	}
	return data, nil
}
func HashRootFile(path string) (string, error) {
	p, err := openTrusted(path, 256*1024*1024)
	if err != nil {
		return "", err
	}
	defer p.close()
	h := sha256.New()
	if _, err = io.CopyBuffer(h, io.LimitReader(p.nodes[len(p.nodes)-1].file, 256*1024*1024+1), make([]byte, 65536)); err != nil {
		return "", err
	}
	if err = p.validate(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

type Stream struct {
	path     string
	held     *heldPath
	offset   int64
	partial  []byte
	dropping bool
}

func OpenStream(path string) (*Stream, error) {
	p, err := openTrusted(path, 512*1024*1024)
	if err != nil {
		return nil, err
	}
	return &Stream{path: path, held: p, offset: p.nodes[len(p.nodes)-1].before.Size}, nil
}
func (s *Stream) Close() {
	if s != nil && s.held != nil {
		s.held.close()
		s.held = nil
	}
}
func (s *Stream) validate() error {
	if s == nil || s.held == nil {
		return ErrUntrustedSource
	}
	p := s.held
	node := &p.nodes[len(p.nodes)-1]
	var st syscall.Stat_t
	if syscall.Fstat(int(node.file.Fd()), &st) != nil || st.Dev != node.before.Dev || st.Ino != node.before.Ino || st.Uid != node.before.Uid || st.Gid != node.before.Gid || st.Mode != node.before.Mode || st.Gen != node.before.Gen || st.Size < s.offset {
		return ErrSourceChanged
	}
	// Only append-time size/timestamps may differ on a growing EVE log. All
	// namespace identities, owners, link counts, ACLs and filesystem checks stay.
	node.before = st
	return p.validate()
}
func (s *Stream) Poll() ([][]byte, bool, error) {
	if err := s.validate(); err != nil {
		return nil, false, err
	}
	var buffer [65536]byte
	n, err := s.held.nodes[len(s.held.nodes)-1].file.ReadAt(buffer[:], s.offset)
	if err != nil && err != io.EOF {
		return nil, false, ErrUntrustedSource
	}
	s.offset += int64(n)
	out := [][]byte{}
	lost := s.dropping
	for _, b := range buffer[:n] {
		if b == '\n' {
			if !s.dropping && len(s.partial) > 0 {
				out = append(out, append([]byte(nil), s.partial...))
			}
			s.partial = nil
			s.dropping = false
			continue
		}
		if s.dropping {
			continue
		}
		if len(s.partial) >= 32767 {
			lost = true
			s.partial = nil
			s.dropping = true
			continue
		}
		s.partial = append(s.partial, b)
	}
	if err := s.validate(); err != nil {
		return nil, false, err
	}
	return out, lost || s.held.nodes[len(s.held.nodes)-1].before.Size > s.offset, nil
}
