// SPDX-License-Identifier: AGPL-3.0-only
package update

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// ReleaseFiles returns a copy, so a builder cannot widen the installer namespace.
func ReleaseFiles() map[string]uint32 {
	files := make(map[string]uint32, len(permitted))
	for name, mode := range permitted {
		files[name] = mode
	}
	return files
}

// AssembleRelease creates a reproducible USTAR and manifest. It performs no
// signing, key access, network access, extraction or activation. The signer must
// authenticate these exact manifest bytes and verify the resulting pair.
func AssembleRelease(metadata Manifest, files map[string][]byte) ([]byte, []byte, error) {
	if len(metadata.Files) != 0 || len(files) != len(permitted) || metadata.CreatedAt.Nanosecond() != 0 || !validScopeMetadata(metadata) {
		return nil, nil, ErrRelease
	}
	metadata.Files = make([]File, 0, len(permitted))
	var output bytes.Buffer
	archive := tar.NewWriter(&output)
	total := int64(0)
	for _, name := range releaseNames() {
		data, ok := files[name]
		if !ok || len(data) == 0 || len(data) > MaxPayloadBytes {
			return nil, nil, ErrRelease
		}
		total += int64(len(data))
		if total > MaxPayloadBytes {
			return nil, nil, ErrRelease
		}
		hash := sha256.Sum256(data)
		file := File{Name: name, Bytes: int64(len(data)), SHA256: hex.EncodeToString(hash[:]), Mode: permitted[name]}
		metadata.Files = append(metadata.Files, file)
		header := &tar.Header{Name: name, Mode: int64(file.Mode), Size: file.Bytes, Typeflag: tar.TypeReg, Format: tar.FormatUSTAR, ModTime: metadata.CreatedAt.UTC()}
		if archive.WriteHeader(header) != nil {
			return nil, nil, ErrRelease
		}
		if n, err := archive.Write(data); err != nil || n != len(data) {
			return nil, nil, ErrRelease
		}
	}
	if archive.Close() != nil {
		return nil, nil, ErrRelease
	}
	manifest, err := json.Marshal(metadata)
	if err != nil {
		return nil, nil, ErrRelease
	}
	return manifest, output.Bytes(), nil
}
