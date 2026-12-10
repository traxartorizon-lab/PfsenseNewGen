//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/trustedexec"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

func sqliteCommand(database string, readonly bool, input string) ([]byte, error) {
	if !trustedexec.Check("/usr/local/bin/sqlite3") {
		return nil, ErrSource
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	args := []string{"-batch", "-bail", "-init", "/dev/null"}
	if readonly {
		args = append(args, "-readonly")
	}
	args = append(args, database)
	cmd := exec.CommandContext(ctx, "/usr/local/bin/sqlite3", args...)
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin", "LC_ALL=C", "HOME=/root", "SQLITE_HISTORY=/dev/null"}
	cmd.Dir = "/"
	cmd.Stdin = strings.NewReader(input)
	var output capped
	cmd.Stdout = &output
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	if cmd.Run() != nil || output.exceeded || output.Len() > 4096 {
		return nil, ErrSource
	}
	return output.Bytes(), nil
}

// SQLite's online backup API provides a consistent snapshot in both rollback
// and WAL modes. Raw file copies and ad-hoc POSIX locks are insufficient in WAL
// mode. The source connection is read-only; only the private copy is compacted.
func snapshotPackageDB(root *os.Root, expectedCatalog string) error {
	const source = "/var/db/pkg/local.sqlite"
	if !trustedParents("/var/db/pkg", map[string]bool{}) {
		return fmt.Errorf("%w: pkgdb_parent", ErrSource)
	}
	info, err := os.Lstat(source)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() < 100 || info.Size() > 64<<20 {
		return fmt.Errorf("%w: pkgdb_file_metadata", ErrSource)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Nlink != 1 {
		return fmt.Errorf("%w: pkgdb_owner_or_links", ErrSource)
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		side, e := os.Lstat(source + suffix)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil || !side.Mode().IsRegular() || side.Mode().Perm()&0022 != 0 || side.Size() > 128<<20 {
			return ErrSource
		}
		owner, ok := side.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != 0 || owner.Nlink != 1 {
			return ErrSource
		}
	}
	directory := root.Name()
	if !regexp.MustCompile(`^/root/artex-(image-stage|pkg-fixture)-[0-9]{1,12}$`).MatchString(directory) || !trustedParents(directory, map[string]bool{}) {
		return ErrSource
	}
	if root.MkdirAll("var/db/pkg", 0755) != nil {
		return ErrSource
	}
	file, err := root.OpenFile("var/db/pkg/local.sqlite", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return ErrSource
	}
	file.Close()
	target := filepath.Join(directory, "var/db/pkg/local.sqlite")
	if _, err = sqliteCommand(source, true, ".timeout 3000\n.backup '"+target+"'\n"); err != nil {
		return fmt.Errorf("%w: pkgdb_online_backup", err)
	}
	copied, err := root.Lstat("var/db/pkg/local.sqlite")
	if err != nil || !copied.Mode().IsRegular() || copied.Size() < 100 || copied.Size() > 64<<20 {
		return ErrSource
	}
	catalog, err := packageCatalogAt(filepath.Dir(target))
	if err != nil {
		return fmt.Errorf("%w: pkgdb_snapshot_catalog", err)
	}
	digest := sha256.Sum256(catalog)
	if hex.EncodeToString(digest[:]) != expectedCatalog {
		return fmt.Errorf("%w: pkgdb_catalog_changed", ErrSource)
	}
	checked, err := sqliteCommand(target, false, "PRAGMA trusted_schema=OFF;\nPRAGMA journal_mode=DELETE;\nPRAGMA quick_check;\nVACUUM;\nPRAGMA quick_check;\n")
	if err != nil || strings.TrimSpace(string(checked)) != "delete\nok\nok" {
		return fmt.Errorf("%w: pkgdb_integrity", ErrSource)
	}
	headerFile, err := root.Open("var/db/pkg/local.sqlite")
	if err != nil {
		return ErrSource
	}
	var header [100]byte
	_, err = io.ReadFull(headerFile, header[:])
	headerFile.Close()
	if err != nil || !bytes.Equal(header[:16], []byte("SQLite format 3\x00")) || header[18] != 1 || header[19] != 1 {
		return ErrSource
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, e := os.Lstat(target + suffix); !os.IsNotExist(e) {
			return ErrSource
		}
	}
	synced, err := root.OpenFile("var/db/pkg/local.sqlite", os.O_RDWR, 0)
	if err != nil {
		return ErrSource
	}
	defer synced.Close()
	if synced.Chmod(0600) != nil || synced.Sync() != nil {
		return ErrSource
	}
	return nil
}
