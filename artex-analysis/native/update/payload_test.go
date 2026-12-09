// SPDX-License-Identifier: AGPL-3.0-only
package update

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

func TestSignedArchiveCannotExtractLinksPathsOrTamperedFiles(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC()
	target := Target{Edition: "CE", Version: "2.9.2", Arch: "amd64", KernelABI: 1600018, PHPMajorMinor: "8.5"}
	content := []byte("test-only")
	hash := sha256.Sum256(content)
	m := Manifest{SchemaVersion: 1, Product: "artex-pfsense", Version: "0.1.0", Sequence: 1, CreatedAt: now, ExpiresAt: now.Add(time.Hour), Targets: []Target{target}}
	for name, mode := range permitted {
		m.Files = append(m.Files, File{Name: name, Bytes: int64(len(content)), Mode: mode, SHA256: hex.EncodeToString(hash[:])})
	}
	data, _ := json.Marshal(m)
	v, err := Verify(data, ed25519.Sign(key, data), pub, target, 0, now)
	if err != nil {
		t.Fatal(err)
	}
	archive := func(kind string) []byte {
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		for i, f := range m.Files {
			h := &tar.Header{Name: f.Name, Size: f.Bytes, Mode: int64(f.Mode), Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}
			payload := append([]byte(nil), content...)
			if i == 0 {
				switch kind {
				case "path":
					h.Name = "../../etc/rc"
				case "link":
					h.Typeflag = tar.TypeSymlink
					h.Linkname = "/etc/rc"
					h.Size = 0
					payload = nil
				case "tamper":
					payload[0] ^= 1
				case "mode":
					h.Mode = 04755
				case "missing":
					continue
				}
			}
			if err := w.WriteHeader(h); err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write(payload); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	if _, err := v.VerifyPayload(bytes.NewReader(archive("valid"))); err != nil {
		t.Fatal(err)
	}
	copy := v.Metadata()
	copy.Files[0].Name = "../../etc/rc"
	if _, err := v.VerifyPayload(bytes.NewReader(archive("valid"))); err != nil {
		t.Fatal("metadata getter changed authority")
	}
	for _, kind := range []string{"path", "link", "tamper", "mode", "missing"} {
		if _, err := v.VerifyPayload(bytes.NewReader(archive(kind))); err == nil {
			t.Fatal("unsafe archive accepted", kind)
		}
	}
	if _, err := v.VerifyPayload(bytes.NewReader(append(archive("valid"), []byte("hidden archive")...))); err == nil {
		t.Fatal("trailing content accepted")
	}
	if _, err := (&Verified{}).VerifyPayload(bytes.NewReader(archive("valid"))); err == nil {
		t.Fatal("forged verification accepted")
	}
}
