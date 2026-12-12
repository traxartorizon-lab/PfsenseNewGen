// SPDX-License-Identifier: AGPL-3.0-only
package bootfixture

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"regexp"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
)

const maxMtreeBytes = 4 << 20

func decodeSourceRecord(data []byte) (sourceRecord, error) {
	var r sourceRecord
	var fields map[string]json.RawMessage
	if safejson.Decode(data, &r, 16384, false) != nil || json.Unmarshal(data, &fields) != nil || !r.LabOnly || r.ProductionApproved || !r.ReadbackVerified || !r.HostDecompressionVerified || r.BootableInstallerCreated || r.ImageBytes != rootBytes || r.CompressedBytes < 1 || r.CompressedBytes >= rootBytes || !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(r.ExchangeID) || !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(r.SourceBuildID) || r.RelativeDirectory != `artifacts\offline\exported-`+r.ExchangeID {
		return sourceRecord{}, ErrInput
	}
	required := []string{"schemaVersion", "exchangeId", "sourceBuildId", "treeSha256", "imageSha256", "imageBytes", "compressedSha256", "compressedBytes", "readbackVerified", "labOnly", "productionApproved", "hostDecompressionVerified", "bootableInstallerCreated", "relativeDirectory"}
	if r.SchemaVersion == 2 {
		required = append(required, "mtreeName", "mtreeBytes", "mtreeSha256")
		if r.MtreeName != "filesystem.mtree" || r.MtreeBytes < 1 || r.MtreeBytes > maxMtreeBytes || !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(r.MtreeSHA256) {
			return sourceRecord{}, ErrInput
		}
	} else if r.SchemaVersion != 1 {
		return sourceRecord{}, ErrInput
	}
	if len(fields) != len(required) {
		return sourceRecord{}, ErrInput
	}
	for _, name := range required {
		if _, ok := fields[name]; !ok {
			return sourceRecord{}, ErrInput
		}
	}
	for _, digest := range []string{r.ImageSHA256, r.CompressedSHA256, r.TreeSHA256} {
		if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(digest) {
			return sourceRecord{}, ErrInput
		}
	}
	return r, nil
}

// Legacy metadata remains valid only for an isolated boot fixture, with no
// assertion about flags transport. V2 independently rechecks the exact copied
// mtree before any VHD is created; source metadata never selects its path.
func verifySourceMtree(root *os.Root, record sourceRecord) error {
	if record.SchemaVersion == 1 {
		return nil
	}
	if record.SchemaVersion != 2 || record.MtreeName != "filesystem.mtree" || record.MtreeBytes < 1 || record.MtreeBytes > maxMtreeBytes {
		return ErrInput
	}
	name := "artifacts/offline/exported-" + record.ExchangeID + "/filesystem.mtree"
	before, err := root.Lstat(name)
	if err != nil || !before.Mode().IsRegular() || before.Size() != record.MtreeBytes {
		return ErrInput
	}
	file, err := root.Open(name)
	if err != nil {
		return ErrInput
	}
	defer file.Close()
	actual, err := file.Stat()
	if err != nil || !os.SameFile(before, actual) {
		return ErrInput
	}
	hash := sha256.New()
	count, err := io.Copy(hash, io.LimitReader(file, maxMtreeBytes+1))
	if err != nil || count != record.MtreeBytes || hex.EncodeToString(hash.Sum(nil)) != record.MtreeSHA256 {
		return ErrInput
	}
	return nil
}
