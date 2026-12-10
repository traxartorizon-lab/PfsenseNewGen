// SPDX-License-Identifier: AGPL-3.0-only
// Package imagebuild reconstructs a fresh tree from package-owned bytes. It
// never copies raw disk blocks, runtime configuration, password DBs or homes.
package imagebuild

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"path"
	"sort"
	"strings"
	"unicode/utf8"
)

var ErrSource = errors.New("unverified_factory_source")

type CatalogIssue struct {
	Kind           string `json:"kind"`
	Line           int    `json:"line"`
	Path           string `json:"path"`
	Algorithm      string `json:"algorithm"`
	ChecksumLength int    `json:"checksumLength"`
}

func (*CatalogIssue) Error() string { return "factory_catalog_entry_refused" }
func (*CatalogIssue) Unwrap() error { return ErrSource }

type Entry struct {
	Path     string
	Checksum string
}

func ParseCatalog(input io.Reader) ([]Entry, error) {
	scanner := bufio.NewScanner(io.LimitReader(input, 32<<20+1))
	scanner.Buffer(make([]byte, 4096), 4096)
	entries := map[string]string{}
	bytes := 0
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		line := scanner.Text()
		bytes += len(line) + 1
		if bytes > 32<<20 {
			return nil, ErrSource
		}
		if line == "|" || line == "" {
			continue
		} // Meta packages have no file list.
		parts := strings.Split(line, "|")
		if len(parts) != 2 || !validPath(parts[0]) {
			return nil, &CatalogIssue{Kind: "path_or_field_format", Line: lineNumber}
		}
		sum := strings.TrimPrefix(parts[1], "1$")
		if strings.HasPrefix(parts[1], "2$") && validLegacyDigest(parts[1][2:]) {
			sum = parts[1]
		} else {
			if len(sum) != 64 || strings.ToLower(sum) != sum {
				algorithm := "unknown"
				if parts[1] == "" {
					algorithm = "empty"
				} else if strings.HasPrefix(parts[1], "1$") {
					algorithm = "1"
				} else if p := strings.Index(parts[1], "$"); p > 0 && p < 4 {
					algorithm = parts[1][:p]
				}
				return nil, &CatalogIssue{Kind: "checksum_format", Line: lineNumber, Path: parts[0], Algorithm: algorithm, ChecksumLength: len(parts[1])}
			}
			if _, err := hex.DecodeString(sum); err != nil {
				return nil, ErrSource
			}
		}
		if previous, ok := entries[parts[0]]; ok && previous != sum {
			return nil, ErrSource
		}
		entries[parts[0]] = sum
		if len(entries) > 100000 {
			return nil, ErrSource
		}
	}
	if scanner.Err() != nil || len(entries) == 0 {
		return nil, ErrSource
	}
	result := make([]Entry, 0, len(entries))
	for name, sum := range entries {
		result = append(result, Entry{name, sum})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Path < result[j].Path })
	return result, nil
}

const pkgLegacyAlphabet = "ybndrfg8ejkmcpqxot1uwisza345h769"

func validLegacyDigest(value string) bool {
	if len(value) != 103 || !strings.ContainsRune("ybnd", rune(value[len(value)-1])) {
		return false
	}
	for _, character := range value {
		if !strings.ContainsRune(pkgLegacyAlphabet, character) {
			return false
		}
	}
	return true
}

// pkg's historical BASE32 encoding consumes digest bits least-significant-first.
// Format reference: freebsd/pkg libpkg/pkg_checksum.c (BSD-2-Clause).
func legacyBase32(data []byte) string {
	var output strings.Builder
	var bits uint
	var accumulator uint32
	for _, value := range data {
		accumulator |= uint32(value) << bits
		bits += 8
		for bits >= 5 {
			output.WriteByte(pkgLegacyAlphabet[accumulator&31])
			accumulator >>= 5
			bits -= 5
		}
	}
	if bits > 0 {
		output.WriteByte(pkgLegacyAlphabet[accumulator&31])
	}
	return output.String()
}

func validPath(value string) bool {
	if !utf8.ValidString(value) || len(value) > 1024 || !strings.HasPrefix(value, "/") || value == "/" || path.Clean(value) != value || strings.ContainsAny(value, "\\|") {
		return false
	}
	for _, r := range value {
		if r < 32 || r == 127 {
			return false
		}
	}
	return true
}

func Excluded(value string) bool {
	if !validPath(value) {
		return true
	}
	allowed := false
	for _, prefix := range []string{"/bin/", "/sbin/", "/boot/", "/etc/", "/lib/", "/libexec/", "/rescue/", "/usr/"} {
		if strings.HasPrefix(value, prefix) {
			allowed = true
		}
	}
	if !allowed {
		return true
	}
	for _, prefix := range []string{"/etc/ssh/ssh_host_", "/etc/ssl/private/", "/boot/entropy", "/usr/local/etc/ssh/ssh_host_", "/usr/local/etc/ssl/private/"} {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	switch value {
	case "/etc/master.passwd", "/etc/passwd", "/etc/pwd.db", "/etc/spwd.db", "/etc/group", "/etc/hosts", "/etc/resolv.conf", "/etc/hostid", "/etc/localtime", "/etc/krb5.keytab", "/etc/machine-id", "/etc/fstab", "/boot/loader.conf.local":
		return true
	}
	return false
}

// pkg hashes the target of an absolute symlink without its first slash but
// retains the original length, including the trailing NUL (upstream compat).
func LinkMatches(target, expected string) bool {
	if target == "" || strings.ContainsRune(target, 0) || strings.HasPrefix(target, "//") {
		return false
	}
	data := []byte(target)
	if strings.HasPrefix(target, "/") {
		data = append([]byte(target[1:]), 0)
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:]) == expected
}
