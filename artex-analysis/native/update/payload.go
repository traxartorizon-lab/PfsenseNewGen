// SPDX-License-Identifier: AGPL-3.0-only
package update

import (
	"archive/tar"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"time"
)

// Verified cannot be constructed with trusted metadata outside this package.
// Neither caller mutations of Metadata nor archive headers widen its file set.
type Verified struct {
	metadata Manifest
	valid    bool
}
type Bundle struct {
	release *Verified
	files   map[string][]byte
}

func Verify(data, signature []byte, key ed25519.PublicKey, target Target, floor uint64, now time.Time) (*Verified, error) {
	m, err := verifyManifest(data, signature, key, target, floor, now)
	if err != nil {
		return nil, err
	}
	return &Verified{metadata: m, valid: true}, nil
}
func (v *Verified) Metadata() Manifest {
	if v == nil || !v.valid {
		return Manifest{}
	}
	m := v.metadata
	m.Files = append([]File(nil), m.Files...)
	m.Targets = append([]Target(nil), m.Targets...)
	return m
}

// VerifyPayload checks a bounded, uncompressed USTAR archive against the signed
// manifest. No extraction, filesystem writes, hooks or executable code run here.
// The caller supplies an already bounded local upload, not an unrestricted URL.
func (v *Verified) VerifyPayload(reader io.Reader) (*Bundle, error) {
	if v == nil || !v.valid || reader == nil {
		return nil, ErrRelease
	}
	expected := make(map[string]File, len(v.metadata.Files))
	total := int64(0)
	for _, f := range v.metadata.Files {
		expected[f.Name] = f
		total += f.Bytes
	}
	limited := &io.LimitedReader{R: reader, N: total + 32768}
	archive := tar.NewReader(limited)
	files := make(map[string][]byte, len(expected))
	for {
		h, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, ErrRelease
		}
		f, ok := expected[h.Name]
		if !ok || files[h.Name] != nil || h.Format != tar.FormatUSTAR || h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA || h.Size != f.Bytes || h.Mode != int64(f.Mode) || h.Uid != 0 || h.Gid != 0 || h.Linkname != "" || len(h.PAXRecords) != 0 || len(h.Xattrs) != 0 {
			return nil, ErrRelease
		}
		data := make([]byte, int(f.Bytes))
		if _, err := io.ReadFull(archive, data); err != nil {
			return nil, ErrRelease
		}
		hash := sha256.Sum256(data)
		if hex.EncodeToString(hash[:]) != f.SHA256 {
			return nil, ErrRelease
		}
		files[h.Name] = data
	}
	if len(files) != len(expected) {
		return nil, ErrRelease
	}
	// Reject appended archives or hidden trailing data. Only bounded zero padding
	// is permitted after the normal tar terminator.
	var padding [1024]byte
	for {
		n, err := limited.Read(padding[:])
		for _, b := range padding[:n] {
			if b != 0 {
				return nil, ErrRelease
			}
		}
		if limited.N <= 0 {
			return nil, ErrRelease
		}
		if err == io.EOF {
			break
		}
		if err != nil || n == 0 {
			return nil, ErrRelease
		}
	}
	return &Bundle{release: v, files: files}, nil
}
