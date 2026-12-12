// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path"
	"regexp"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
)

const maxMtreeBytes = 4 << 20

type filesystemRecord struct {
	SchemaVersion      int    `json:"schemaVersion"`
	BuildID            string `json:"buildId"`
	Directory          string `json:"directory"`
	ImagePath          string `json:"imagePath"`
	CompressedPath     string `json:"compressedPath"`
	TreeSHA256         string `json:"treeSha256"`
	ImageSHA256        string `json:"imageSha256"`
	ImageBytes         int64  `json:"imageBytes"`
	CompressedSHA256   string `json:"compressedSha256"`
	CompressedBytes    int64  `json:"compressedBytes"`
	ImageCreated       bool   `json:"imageCreated"`
	ReadbackVerified   bool   `json:"readbackVerified"`
	LabOnly            bool   `json:"labOnly"`
	ProductionApproved bool   `json:"productionApproved"`
	MtreePath          string `json:"mtreePath,omitempty"`
	MtreeBytes         int64  `json:"mtreeBytes,omitempty"`
	MtreeSHA256        string `json:"mtreeSha256,omitempty"`
}

var imageStageRecordPattern = regexp.MustCompile(`^/root/artex-image-stage-[0-9]{1,12}$`)
var filesystemImagePattern = regexp.MustCompile(`^/root/artex-ufs-build-[0-9]{1,12}/rootfs[.]ufs$`)
var filesystemDigestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)

func decodeFilesystemRecord(data []byte, directory string) (filesystemRecord, error) {
	var r filesystemRecord
	var fields map[string]json.RawMessage
	if safejson.Decode(data, &r, 16384, false) != nil || json.Unmarshal(data, &fields) != nil || !imageStageRecordPattern.MatchString(directory) || r.Directory != directory || !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(r.BuildID) || !r.ImageCreated || !r.ReadbackVerified || !r.LabOnly || r.ProductionApproved || r.ImageBytes != 4<<30 || r.CompressedBytes < 1 || r.CompressedBytes >= 4<<30 || !filesystemImagePattern.MatchString(r.ImagePath) || r.CompressedPath != r.ImagePath+".gz" {
		return filesystemRecord{}, ErrSource
	}
	required := []string{"schemaVersion", "buildId", "directory", "imagePath", "compressedPath", "treeSha256", "imageSha256", "imageBytes", "compressedSha256", "compressedBytes", "imageCreated", "readbackVerified", "labOnly", "productionApproved"}
	if r.SchemaVersion == 2 {
		required = append(required, "mtreePath", "mtreeBytes", "mtreeSha256")
		if r.MtreePath != path.Dir(r.ImagePath)+"/filesystem.mtree" || r.MtreeBytes < 1 || r.MtreeBytes > maxMtreeBytes || !filesystemDigestPattern.MatchString(r.MtreeSHA256) {
			return filesystemRecord{}, ErrSource
		}
	} else if r.SchemaVersion != 1 {
		return filesystemRecord{}, ErrSource
	}
	if len(fields) != len(required) {
		return filesystemRecord{}, ErrSource
	}
	for _, name := range required {
		if _, ok := fields[name]; !ok {
			return filesystemRecord{}, ErrSource
		}
	}
	for _, digest := range []string{r.TreeSHA256, r.ImageSHA256, r.CompressedSHA256} {
		if !filesystemDigestPattern.MatchString(digest) {
			return filesystemRecord{}, ErrSource
		}
	}
	return r, nil
}

// A schema1 completion record contains no attestation of the specification.
// It remains usable for laboratory boot, but can never authorize v2 export.
func verifyRecordedMtree(record filesystemRecord, data []byte) error {
	if record.SchemaVersion != 2 || record.MtreePath != path.Dir(record.ImagePath)+"/filesystem.mtree" || len(data) == 0 || len(data) > maxMtreeBytes || int64(len(data)) != record.MtreeBytes {
		return ErrSource
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != record.MtreeSHA256 {
		return ErrSource
	}
	return nil
}
