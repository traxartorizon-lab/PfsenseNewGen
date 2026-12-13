// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/update"
)

func boundedLocal(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() <= 0 || info.Size() > limit {
		return nil, update.ErrRelease
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return nil, update.ErrRelease
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, update.ErrRelease
	}
	return data, nil
}

func signRelease(source, output, keyPath string, metadata update.Manifest) error {
	trusted, err := update.ReleasePublicKey()
	if err != nil {
		return err
	}
	info, err := os.Lstat(keyPath)
	if err != nil || runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return update.ErrRelease
	}
	encoded, err := boundedLocal(keyPath, 4096)
	if err != nil {
		return err
	}
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return update.ErrRelease
	}
	value, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return update.ErrRelease
	}
	key, ok := value.(ed25519.PrivateKey)
	if !ok || !bytes.Equal(key.Public().(ed25519.PublicKey), trusted) {
		return update.ErrRelease
	}
	files := map[string][]byte{}
	for name := range update.ReleaseFiles() {
		path := filepath.Join(source, filepath.FromSlash(name))
		files[name], err = boundedLocal(path, update.MaxPayloadBytes)
		if err != nil {
			return err
		}
	}
	manifest, payload, err := update.AssembleRelease(metadata, files)
	if err != nil {
		return err
	}
	signature := ed25519.Sign(key, manifest)
	if len(metadata.Targets) == 0 {
		return update.ErrRelease
	}
	verified, err := update.Verify(manifest, signature, trusted, metadata.Targets[0], 0, metadata.CreatedAt)
	if err != nil {
		return err
	}
	if _, err = verified.VerifyPayload(bytes.NewReader(payload)); err != nil {
		return err
	}
	if !filepath.IsAbs(output) || filepath.Clean(output) != output {
		return update.ErrRelease
	}
	// A fresh directory prevents replacement of a published release. The private
	// key is read only above; it is never copied into this public artifact set.
	if err = os.Mkdir(output, 0700); err != nil {
		return err
	}
	artifacts := map[string][]byte{"manifest.json": manifest, "manifest.sig": signature, "payload.tar": payload, "artexd-freebsd-amd64": files["artexd"]}
	for _, name := range []string{"manifest.json", "manifest.sig", "payload.tar", "artexd-freebsd-amd64"} {
		if err = exclusive(filepath.Join(output, name), artifacts[name], 0600); err != nil {
			return err
		}
	}
	result := map[string]any{"status": "signed_locally", "version": metadata.Version, "sequence": metadata.Sequence, "sourceCommit": metadata.SourceCommit, "productionReady": metadata.ProductionReady, "artifacts": 4, "privateKeyPrinted": false}
	if metadata.LabMachineUUID != "" {
		result["labMachineUuid"] = metadata.LabMachineUUID
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}

func defaultMetadata(version string, sequence uint64, commit string, approved bool, labMachineUUID string, created time.Time) update.Manifest {
	return update.Manifest{SchemaVersion: 1, Product: "artex-pfsense", Version: version, Sequence: sequence, SourceCommit: commit, ProductionReady: approved, LabMachineUUID: labMachineUUID, CreatedAt: created.UTC().Truncate(time.Second), ExpiresAt: created.UTC().Truncate(time.Second).Add(30 * 24 * time.Hour), Targets: []update.Target{{Edition: "CE", Version: "2.9.2", Arch: "amd64", KernelABI: 1600018, PHPMajorMinor: "8.5"}}}
}
