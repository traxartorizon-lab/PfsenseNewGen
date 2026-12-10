//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

type capped struct {
	bytes.Buffer
	exceeded bool
}

type Preparation struct {
	SchemaVersion int    `json:"schemaVersion"`
	CatalogSHA256 string `json:"catalogSha256"`
	TreeSHA256    string `json:"treeSha256"`
	Directory     string `json:"directory"`
	TreeReport
	Verified     bool `json:"verified"`
	ImageCreated bool `json:"imageCreated"`
}

func (b *capped) Write(p []byte) (int, error) {
	if b.Len()+len(p) > 32<<20 {
		b.exceeded = true
		return len(p), nil
	}
	return b.Buffer.Write(p)
}

func Prepare() error {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return ErrSource
	}
	if !trustedParents("/usr/local/sbin", map[string]bool{}) {
		return ErrSource
	}
	info, err := os.Lstat("/usr/local/sbin/pkg")
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return ErrSource
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Nlink != 1 {
		return ErrSource
	}
	version, err := os.ReadFile("/etc/version")
	if err != nil || strings.TrimSuffix(string(bytes.TrimSpace(version)), "-RELEASE") != "2.9.2" {
		return ErrSource
	}
	fmt.Fprintln(os.Stdout, "factory_platform_verified")
	output, err := packageCatalog()
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stdout, "factory_package_catalog_received")
	catalogDigest := sha256.Sum256(output)
	entries, err := ParseCatalog(bytes.NewReader(output))
	if err != nil {
		var issue *CatalogIssue
		if errors.As(err, &issue) {
			_ = json.NewEncoder(os.Stdout).Encode(issue)
		}
		return err
	}
	fmt.Fprintln(os.Stdout, "factory_package_catalog_verified", len(entries))
	directory, err := os.MkdirTemp("/root", "artex-factory-")
	if err != nil {
		return ErrSource
	}
	report, err := copyVerified(entries, directory, true)
	result := Preparation{SchemaVersion: 1, CatalogSHA256: hex.EncodeToString(catalogDigest[:]), Directory: directory, TreeReport: report, Verified: err == nil, ImageCreated: false}
	if err == nil {
		result.TreeSHA256, err = TreeDigest(directory)
		result.Verified = err == nil
	}
	if result.Verified {
		flags, e := json.Marshal(report.baseFlags)
		if e != nil || os.WriteFile(directory+".flags.json", flags, 0600) != nil {
			return ErrSource
		}
	}
	encoded, e := json.Marshal(result)
	if e != nil {
		return ErrSource
	}
	// Sibling report is outside the reconstructed filesystem and never bundled.
	if os.WriteFile(filepath.Clean(directory)+".json", encoded, 0600) != nil {
		return ErrSource
	}
	if len(result.FailedPaths) > 8 {
		result.FailedPaths = result.FailedPaths[:8]
	}
	if json.NewEncoder(os.Stdout).Encode(result) != nil {
		return ErrSource
	}
	return err
}
