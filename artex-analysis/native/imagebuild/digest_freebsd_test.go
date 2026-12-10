//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"context"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestNativeBlake2KnownAnswerAndPkgCompatibility(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("isolated root laboratory required")
	}
	// BLAKE2b-512("abc"), RFC 7693 / standard reference test vector.
	raw, err := hex.DecodeString("ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923")
	if err != nil {
		t.Fatal("reference_vector")
	}
	if n, ok := copyMatching(io.Discard, strings.NewReader("abc"), "2$"+legacyBase32(raw)); !ok || n != 3 {
		t.Fatal("blake2_known_answer_failed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/local/sbin/pkg", "query", "%Fp|%Fs", "pfSense-base")
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin", "LC_ALL=C"}
	cmd.Dir = "/"
	var output capped
	cmd.Stdout = &output
	cmd.Stderr = io.Discard
	if cmd.Run() != nil || output.exceeded {
		t.Fatal("native_pkg_reference_unavailable")
	}
	entries, err := ParseCatalog(&output.Buffer)
	if err != nil {
		t.Fatal("native_pkg_reference_format")
	}
	for _, entry := range entries {
		if entry.Path != "/usr/local/share/pfSense/base.mtree" {
			continue
		}
		if !strings.HasPrefix(entry.Checksum, "2$") {
			t.Fatal("native_blake2_reference_required")
		}
		file, err := os.Open(entry.Path)
		if err != nil {
			t.Fatal("reference_file_unavailable")
		}
		defer file.Close()
		if _, ok := copyMatching(io.Discard, file, entry.Checksum); !ok {
			t.Fatal("native_pkg_digest_mismatch")
		}
		return
	}
	t.Fatal("native_pkg_blake2_reference_missing")
}
