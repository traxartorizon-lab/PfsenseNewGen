// SPDX-License-Identifier: AGPL-3.0-only
package bootfixture

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sourceFixture(version int) (sourceRecord, []byte) {
	spec := []byte("#mtree\n. type=dir uid=0 gid=0 mode=0755\n./benign type=file flags=uarch\n")
	h := sha256.Sum256(spec)
	r := sourceRecord{SchemaVersion: version, ExchangeID: strings.Repeat("a", 32), SourceBuildID: strings.Repeat("b", 32), TreeSHA256: strings.Repeat("c", 64), ImageSHA256: strings.Repeat("d", 64), ImageBytes: rootBytes, CompressedSHA256: strings.Repeat("e", 64), CompressedBytes: 100, ReadbackVerified: true, LabOnly: true, HostDecompressionVerified: true, RelativeDirectory: `artifacts\offline\exported-` + strings.Repeat("a", 32)}
	if version == 2 {
		r.MtreeName = "filesystem.mtree"
		r.MtreeBytes = int64(len(spec))
		r.MtreeSHA256 = hex.EncodeToString(h[:])
	}
	return r, spec
}

func TestBootSourceV1AndV2KeepIndependentImageChecks(t *testing.T) {
	for _, version := range []int{1, 2} {
		r, _ := sourceFixture(version)
		valid, _ := json.Marshal(r)
		if _, err := decodeSourceRecord(valid); err != nil {
			t.Fatal("known lab schema refused", version, err)
		}
		for label, change := range map[string]func(map[string]any){
			"raw_size":          func(m map[string]any) { m["imageBytes"] = rootBytes - 1 },
			"gzip_hash":         func(m map[string]any) { m["compressedSha256"] = "bad" },
			"raw_hash":          func(m map[string]any) { m["imageSha256"] = "bad" },
			"readback":          func(m map[string]any) { m["readbackVerified"] = false },
			"host_verification": func(m map[string]any) { m["hostDecompressionVerified"] = false },
			"production":        func(m map[string]any) { m["productionApproved"] = true },
			"installer_claim":   func(m map[string]any) { m["bootableInstallerCreated"] = true },
			"missing_false":     func(m map[string]any) { delete(m, "productionApproved") },
			"extra":             func(m map[string]any) { m["extra"] = true },
			"foreign_export": func(m map[string]any) {
				m["relativeDirectory"] = `artifacts\offline\exported-` + strings.Repeat("f", 32)
			},
		} {
			t.Run(label+string(rune('0'+version)), func(t *testing.T) {
				var m map[string]any
				json.Unmarshal(valid, &m)
				change(m)
				bad, _ := json.Marshal(m)
				if _, err := decodeSourceRecord(bad); err == nil {
					t.Fatal("unsafe boot source accepted")
				}
			})
		}
	}
}

func TestBootSourceSpecTransportIsStrictAndIndependentlyHashed(t *testing.T) {
	r, spec := sourceFixture(2)
	valid, _ := json.Marshal(r)
	for label, change := range map[string]func(map[string]any){
		"missing":   func(m map[string]any) { delete(m, "mtreeSha256") },
		"bad_hash":  func(m map[string]any) { m["mtreeSha256"] = "bad" },
		"empty":     func(m map[string]any) { m["mtreeBytes"] = 0 },
		"oversized": func(m map[string]any) { m["mtreeBytes"] = maxMtreeBytes + 1 },
		"path":      func(m map[string]any) { m["mtreeName"] = "../filesystem.mtree" },
		"absolute":  func(m map[string]any) { m["mtreeName"] = "/etc/master.passwd" },
	} {
		t.Run(label, func(t *testing.T) {
			var m map[string]any
			json.Unmarshal(valid, &m)
			change(m)
			bad, _ := json.Marshal(m)
			if _, err := decodeSourceRecord(bad); err == nil {
				t.Fatal("unsafe specification metadata accepted")
			}
		})
	}
	dir := t.TempDir()
	relative := filepath.Join("artifacts", "offline", "exported-"+r.ExchangeID)
	if os.MkdirAll(filepath.Join(dir, relative), 0700) != nil {
		t.Fatal("fixture")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if verifySourceMtree(root, r) == nil {
		t.Fatal("missing spec accepted")
	}
	name := filepath.Join(dir, relative, "filesystem.mtree")
	if os.WriteFile(name, spec, 0400) != nil {
		t.Fatal("fixture")
	}
	if verifySourceMtree(root, r) != nil {
		t.Fatal("correct transported spec refused")
	}
	if os.Chmod(name, 0600) != nil || os.WriteFile(name, append([]byte("!"), spec[1:]...), 0600) != nil {
		t.Fatal("fixture")
	}
	if verifySourceMtree(root, r) == nil {
		t.Fatal("altered transported spec accepted")
	}
	if os.WriteFile(name, append(spec, ' '), 0600) != nil {
		t.Fatal("fixture")
	}
	if verifySourceMtree(root, r) == nil {
		t.Fatal("size mismatch accepted")
	}
	legacy, _ := sourceFixture(1)
	if verifySourceMtree(root, legacy) != nil {
		t.Fatal("legacy isolated boot requires no flags attestation")
	}
}

func TestLegacyBootMetadataCannotSmuggleNewSpecFields(t *testing.T) {
	r, _ := sourceFixture(1)
	data, _ := json.Marshal(r)
	var m map[string]any
	json.Unmarshal(data, &m)
	m["mtreeName"] = "filesystem.mtree"
	delete(m, "productionApproved")
	bad, _ := json.Marshal(m)
	if _, err := decodeSourceRecord(bad); err == nil {
		t.Fatal("legacy schema fields substituted")
	}
}
