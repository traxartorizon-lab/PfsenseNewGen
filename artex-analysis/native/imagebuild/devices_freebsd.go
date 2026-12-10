//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"crypto/rand"
	"encoding/binary"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Install hide-all rules before mounting. Only harmless character devices are
// visible; physical disks, PF, network devices and the host console stay hidden.
func minimalDevices(directory string) (func() error, error) {
	if !regexp.MustCompile(`^/root/artex-(image-stage|devfs-fixture)-[0-9]{1,12}$`).MatchString(directory) || !trustedParents(directory, map[string]bool{}) {
		return nil, ErrSource
	}
	target := filepath.Join(directory, "dev")
	entries, err := os.ReadDir(target)
	if err != nil || len(entries) != 0 {
		return nil, ErrSource
	}
	output, err := fixedCommand(time.Minute, "/sbin/devfs", "rule", "showsets")
	if err != nil {
		return nil, err
	}
	existing := map[int]bool{}
	for _, field := range strings.Fields(string(output)) {
		id, e := strconv.Atoi(field)
		if e != nil || id < 0 || id > 65535 {
			return nil, ErrSource
		}
		existing[id] = true
	}
	chosen := 0
	for attempt := 0; attempt < 16; attempt++ {
		var nonce [2]byte
		if _, e := rand.Read(nonce[:]); e != nil {
			return nil, ErrSource
		}
		id := 49152 + int(binary.BigEndian.Uint16(nonce[:])%16384)
		if !existing[id] {
			chosen = id
			break
		}
	}
	if chosen == 0 {
		return nil, ErrSource
	}
	id := strconv.Itoa(chosen)
	if _, err = fixedCommand(time.Minute, "/sbin/devfs", "rule", "-s", id, "add", "1", "hide"); err != nil {
		return nil, err
	}
	mounted, closed := false, false
	cleanup := func() error {
		if closed {
			return nil
		}
		if mounted {
			if _, e := fixedCommand(time.Minute, "/sbin/umount", target); e != nil {
				return e
			}
			mounted = false
		}
		if _, e := fixedCommand(time.Minute, "/sbin/devfs", "rule", "-s", id, "delset"); e != nil {
			return e
		}
		closed = true
		return nil
	}
	fail := func() (func() error, error) { cleanup(); return nil, ErrSource }
	allowed := map[string]bool{"null": true, "zero": true, "random": true, "urandom": true}
	for i, name := range []string{"null", "zero", "random", "urandom"} {
		if _, err = fixedCommand(time.Minute, "/sbin/devfs", "rule", "-s", id, "add", strconv.Itoa(i+2), "path", name, "unhide"); err != nil {
			return fail()
		}
	}
	if _, err = fixedCommand(time.Minute, "/sbin/mount", "-t", "devfs", "-o", "ruleset="+id, "devfs", target); err != nil {
		return fail()
	}
	mounted = true
	visible, err := os.ReadDir(target)
	if err != nil {
		return fail()
	}
	for _, entry := range visible {
		if !allowed[entry.Name()] {
			return fail()
		}
	}
	for _, name := range []string{"null", "zero", "random"} {
		info, e := os.Lstat(filepath.Join(target, name))
		if e != nil || info.Mode()&os.ModeCharDevice == 0 {
			return fail()
		}
	}
	return cleanup, nil
}
