// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

func completedFilesystemFixture(version int) (filesystemRecord, []byte) {
	spec := []byte("#mtree\n. type=dir uid=0 gid=0 mode=0755\n./bin type=dir\n./bin/benign type=file flags=uarch\n")
	h := sha256.Sum256(spec)
	r := filesystemRecord{SchemaVersion: version, BuildID: strings.Repeat("a", 32), Directory: "/root/artex-image-stage-123", ImagePath: "/root/artex-ufs-build-456/rootfs.ufs", CompressedPath: "/root/artex-ufs-build-456/rootfs.ufs.gz", TreeSHA256: strings.Repeat("b", 64), ImageSHA256: strings.Repeat("c", 64), ImageBytes: 4 << 30, CompressedSHA256: strings.Repeat("d", 64), CompressedBytes: 100, ImageCreated: true, ReadbackVerified: true, LabOnly: true}
	if version == 2 {
		r.MtreePath = "/root/artex-ufs-build-456/filesystem.mtree"
		r.MtreeBytes = int64(len(spec))
		r.MtreeSHA256 = hex.EncodeToString(h[:])
	}
	return r, spec
}

func TestCompletedFilesystemV2BindsExactOwnedSpecification(t *testing.T) {
	r, spec := completedFilesystemFixture(2)
	data, _ := json.Marshal(r)
	got, err := decodeFilesystemRecord(data, r.Directory)
	if err != nil || verifyRecordedMtree(got, spec) != nil {
		t.Fatal("completed record refused", err)
	}
	changed := append([]byte(nil), spec...)
	changed[len(changed)-2] ^= 1
	for _, bad := range [][]byte{nil, changed, append(spec, ' ')} {
		if verifyRecordedMtree(got, bad) == nil {
			t.Fatal("changed specification accepted")
		}
	}
	if _, err = decodeFilesystemRecord(data, "/root/artex-image-stage-999"); err == nil {
		t.Fatal("foreign staging provenance accepted")
	}
}

func TestCompletedFilesystemV1CannotGainFlagsAttestation(t *testing.T) {
	r, spec := completedFilesystemFixture(1)
	data, _ := json.Marshal(r)
	got, err := decodeFilesystemRecord(data, r.Directory)
	if err != nil {
		t.Fatal("legacy laboratory boot record refused", err)
	}
	if verifyRecordedMtree(got, spec) == nil {
		t.Fatal("legacy record acquired flags attestation")
	}
	var fields map[string]any
	json.Unmarshal(data, &fields)
	fields["mtreePath"] = "/root/artex-ufs-build-456/filesystem.mtree"
	altered, _ := json.Marshal(fields)
	if _, err = decodeFilesystemRecord(altered, r.Directory); err == nil {
		t.Fatal("hybrid legacy schema accepted")
	}
}

func TestCompletedFilesystemRejectsMissingExtraAndForeignSpecMetadata(t *testing.T) {
	r, _ := completedFilesystemFixture(2)
	valid, _ := json.Marshal(r)
	for label, change := range map[string]func(map[string]any){
		"missing_spec_hash":   func(m map[string]any) { delete(m, "mtreeSha256") },
		"missing_false_field": func(m map[string]any) { delete(m, "productionApproved") },
		"extra":               func(m map[string]any) { m["foreign"] = true },
		"wrong_directory":     func(m map[string]any) { m["mtreePath"] = "/root/artex-ufs-build-999/filesystem.mtree" },
		"traversal":           func(m map[string]any) { m["mtreePath"] = "/root/artex-ufs-build-456/../filesystem.mtree" },
		"arbitrary_path":      func(m map[string]any) { m["mtreePath"] = "/etc/master.passwd" },
		"bad_hash":            func(m map[string]any) { m["mtreeSha256"] = strings.Repeat("G", 64) },
		"empty":               func(m map[string]any) { m["mtreeBytes"] = 0 },
		"oversize":            func(m map[string]any) { m["mtreeBytes"] = maxMtreeBytes + 1 },
		"not_verified":        func(m map[string]any) { m["readbackVerified"] = false },
		"wrong_image":         func(m map[string]any) { m["imagePath"] = "/dev/da0" },
	} {
		t.Run(label, func(t *testing.T) {
			var m map[string]any
			json.Unmarshal(valid, &m)
			change(m)
			bad, _ := json.Marshal(m)
			if _, err := decodeFilesystemRecord(bad, r.Directory); err == nil {
				t.Fatal("unsafe completion metadata accepted")
			}
		})
	}
	duplicate := strings.Replace(string(valid), `"schemaVersion":2`, `"schemaVersion":1,"schemaVersion":2`, 1)
	if _, err := decodeFilesystemRecord([]byte(duplicate), r.Directory); err == nil {
		t.Fatal("duplicate fields accepted")
	}
}
