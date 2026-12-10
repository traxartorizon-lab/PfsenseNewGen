// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestCatalogRejectsEscapesConflictsAndUnverifiedFiles(t *testing.T) {
	sum := strings.Repeat("a", 64)
	for _, input := range []string{"", "/../root/key|1$" + sum, "/usr//bin/tool|1$" + sum, "/usr/bin/tool|", "/usr/bin/tool|2$" + sum, "/usr/bin/tool|1$" + sum + "\n/usr/bin/tool|1$" + strings.Repeat("b", 64), "/usr/bin/tool\x00|1$" + sum} {
		if _, err := ParseCatalog(strings.NewReader(input)); err == nil {
			t.Fatal("unsafe_catalog_accepted")
		}
	}
	entries, err := ParseCatalog(strings.NewReader("|\n/usr/bin/tool|1$" + sum + "\n/usr/bin/tool|1$" + sum + "\n"))
	if err != nil || len(entries) != 1 {
		t.Fatal("valid_package_catalog_rejected")
	}
}

func TestSecretsAndRuntimeNamespacesNeverEnterTree(t *testing.T) {
	for _, name := range []string{"/root/.ssh/id_ed25519", "/conf/config.xml", "/cf/conf/backup/config.xml", "/var/log/filter.log", "/var/db/pkg/local.sqlite", "/etc/master.passwd", "/etc/spwd.db", "/etc/group", "/etc/ssh/ssh_host_ed25519_key", "/etc/ssl/private/server.key", "/boot/entropy", "/tmp/report", "/usr/../conf/config.xml"} {
		if !Excluded(name) {
			t.Fatal("private_source_admitted: " + name)
		}
	}
	for _, name := range []string{"/bin/sh", "/boot/kernel/kernel", "/etc/inc/config.inc", "/usr/local/bin/php", "/usr/local/share/certs/ca-root-nss.crt"} {
		if Excluded(name) {
			t.Fatal("required_package_file_excluded")
		}
	}
}

func TestSymlinkDigestNeverDereferencesTarget(t *testing.T) {
	for _, target := range []string{"../lib/tool", "/usr/lib/tool"} {
		data := []byte(target)
		if strings.HasPrefix(target, "/") {
			data = append([]byte(target[1:]), 0)
		}
		sum := sha256.Sum256(data)
		if !LinkMatches(target, hex.EncodeToString(sum[:])) || LinkMatches(target, strings.Repeat("0", 64)) {
			t.Fatal("symlink_digest")
		}
	}
}

func TestPkgLegacyBlake2EncodingAndCatalog(t *testing.T) {
	if legacyBase32([]byte{255}) != "98" || legacyBase32([]byte{0}) != "y"+"y" {
		t.Fatal("legacy_bit_order")
	}
	value := "2$" + legacyBase32(make([]byte, 64))
	entries, err := ParseCatalog(strings.NewReader("/usr/local/share/pfSense/base.mtree|" + value + "\n"))
	if err != nil || len(entries) != 1 || entries[0].Checksum != value {
		t.Fatal("native_blake2_catalog_refused")
	}
	if validLegacyDigest(strings.Repeat("y", 102) + "9") {
		t.Fatal("noncanonical_padding_accepted")
	}
}

func TestArchiveNamesCannotEscapeRoot(t *testing.T) {
	for _, name := range []string{"../outside", "/etc/passwd", "bin/../../outside", "bin\\escape"} {
		if _, err := archiveName(name); err == nil {
			t.Fatal("escaping_archive_path_accepted")
		}
	}
	if name, err := archiveName("./bin/sh"); err != nil || name != "bin/sh" {
		t.Fatal("stock_archive_path_rejected")
	}
}
