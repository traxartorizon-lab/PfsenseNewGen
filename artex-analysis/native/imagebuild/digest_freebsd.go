//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

type countedReader struct {
	io.Reader
	count int64
}

func (r *countedReader) Read(p []byte) (int, error) {
	n, e := r.Reader.Read(p)
	r.count += int64(n)
	return n, e
}

type digestBuffer struct {
	bytes.Buffer
	exceeded bool
}

func (b *digestBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 64 {
		b.exceeded = true
		return len(p), nil
	}
	return b.Buffer.Write(p)
}

// Uses the base's existing OpenSSL BLAKE2 implementation over the exact bytes
// written to the new file. No new cryptographic implementation or Go dependency.
func copyMatching(output io.Writer, input io.Reader, expected string) (int64, bool) {
	if !strings.HasPrefix(expected, "2$") {
		hash := sha256.New()
		n, e := io.Copy(io.MultiWriter(output, hash), input)
		return n, e == nil && hex.EncodeToString(hash.Sum(nil)) == expected
	}
	if !validLegacyDigest(strings.TrimPrefix(expected, "2$")) || !trustedParents("/usr/bin", map[string]bool{}) {
		return 0, false
	}
	info, err := os.Lstat("/usr/bin/openssl")
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return 0, false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Nlink != 1 {
		return 0, false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/openssl", "dgst", "-blake2b512", "-binary")
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin", "LC_ALL=C", "OPENSSL_CONF=/dev/null"}
	reader := &countedReader{Reader: io.TeeReader(input, output)}
	var digest digestBuffer
	cmd.Stdin = reader
	cmd.Stdout = &digest
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	if cmd.Run() != nil || digest.exceeded || digest.Len() != 64 {
		return reader.count, false
	}
	return reader.count, "2$"+legacyBase32(digest.Bytes()) == expected
}
