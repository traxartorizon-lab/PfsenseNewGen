//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
)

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
}

// ExportBuild selects exactly one completed report for a pinned tools build.
// It avoids accepting a directory or digest copied manually from a console.
func ExportBuild(buildID, exchangeID, partitionUUID string) error {
	if !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(buildID) {
		return ErrSource
	}
	names, err := filepath.Glob("/root/artex-image-stage-*.filesystem.json")
	if err != nil || len(names) > 64 {
		return ErrSource
	}
	selected := ""
	for _, name := range names {
		if !regexp.MustCompile(`^/root/artex-image-stage-[0-9]{1,12}[.]filesystem[.]json$`).MatchString(name) {
			continue
		}
		data, e := readProtected(name, 16384)
		var record filesystemRecord
		if e != nil || safejson.Decode(data, &record, 16384, false) != nil || record.BuildID != buildID {
			continue
		}
		if selected != "" || name != record.Directory+".filesystem.json" {
			return ErrSource
		}
		selected = record.Directory
	}
	if selected == "" {
		return ErrSource
	}
	return ExportFilesystem(selected, exchangeID, partitionUUID)
}

func exchangeDevice(partitionUUID string) (string, error) {
	data, err := fixedCommand(time.Minute, "/sbin/sysctl", "-n", "kern.geom.confxml")
	if err != nil {
		return "", err
	}
	return ExchangePartition(data, partitionUUID)
}

// ExportFilesystem writes only an independently verified compressed factory
// image and its public report. It never formats, partitions or opens a raw disk.
func ExportFilesystem(directory, exchangeID, partitionUUID string) error {
	if os.Getuid() != 0 || os.Geteuid() != 0 || !regexp.MustCompile(`^/root/artex-image-stage-[0-9]{1,12}$`).MatchString(directory) || !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(exchangeID) || !uuidPattern.MatchString(partitionUUID) {
		return ErrSource
	}
	data, err := readProtected(directory+".filesystem.json", 16384)
	var record filesystemRecord
	if err != nil || safejson.Decode(data, &record, 16384, false) != nil || record.SchemaVersion != 1 || record.Directory != directory || !record.ImageCreated || !record.ReadbackVerified || !record.LabOnly || record.ProductionApproved || record.ImageBytes != 4<<30 || record.CompressedBytes < 1 || record.CompressedBytes >= 4<<30 || !regexp.MustCompile(`^/root/artex-ufs-build-[0-9]{1,12}/rootfs[.]ufs$`).MatchString(record.ImagePath) || record.CompressedPath != record.ImagePath+".gz" {
		return fmt.Errorf("%w: export_verified_record", ErrSource)
	}
	for _, digest := range []string{record.TreeSHA256, record.ImageSHA256, record.CompressedSHA256} {
		if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(digest) {
			return ErrSource
		}
	}
	if !trustedParents(filepath.Dir(record.CompressedPath), map[string]bool{}) {
		return ErrSource
	}
	fd, err := syscall.Open(record.CompressedPath, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ErrSource
	}
	source := os.NewFile(uintptr(fd), record.CompressedPath)
	defer source.Close()
	info, err := source.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() != record.CompressedBytes {
		return ErrSource
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Nlink != 1 {
		return ErrSource
	}
	before := sha256.New()
	count, err := io.Copy(before, io.LimitReader(source, record.CompressedBytes+1))
	if err != nil || count != record.CompressedBytes || hex.EncodeToString(before.Sum(nil)) != record.CompressedSHA256 {
		return ErrSource
	}
	if _, err = source.Seek(0, io.SeekStart); err != nil {
		return ErrSource
	}
	device, err := exchangeDevice(partitionUUID)
	if err != nil {
		return fmt.Errorf("%w: exchange_identity", err)
	}
	mountPoint, err := os.MkdirTemp("/root", "artex-exchange-")
	if err != nil {
		return ErrSource
	}
	mounted := false
	defer func() {
		if mounted {
			fixedCommand(time.Minute, "/sbin/umount", mountPoint)
		}
		os.Remove(mountPoint)
	}()
	// Bind the UUID again immediately before mounting. Only this new exchange
	// partition is writable; no formatting or raw-device write is performed.
	again, err := exchangeDevice(partitionUUID)
	if err != nil || again != device {
		return ErrSource
	}
	if _, err = fixedCommand(time.Minute, "/sbin/mount_msdosfs", "-o", "noexec", "-o", "nosuid", "-u", "0", "-g", "0", "-m", "0600", "-M", "0700", device, mountPoint); err != nil {
		return fmt.Errorf("%w: exchange_mount", err)
	}
	mounted = true
	metadata, err := readProtected(filepath.Join(mountPoint, "exchange.json"), 16384)
	if err != nil || validateExchangeMetadata(metadata, exchangeID, partitionUUID) != nil {
		return fmt.Errorf("%w: exchange_metadata", ErrSource)
	}
	for name, expected := range exchangeInputs {
		actual, _, e := hashImage(filepath.Join(mountPoint, name), 2<<30)
		if e != nil || actual != expected {
			return fmt.Errorf("%w: exchange_inputs", ErrSource)
		}
	}
	root, err := os.OpenRoot(mountPoint)
	if err != nil {
		return ErrSource
	}
	defer root.Close()
	outputName := "export-" + exchangeID
	if root.Mkdir(outputName, 0700) != nil {
		return fmt.Errorf("%w: exchange_output_exists", ErrSource)
	}
	output, err := root.OpenFile(outputName+"/rootfs.ufs.gz", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return ErrSource
	}
	copied := sha256.New()
	count, copyErr := io.Copy(io.MultiWriter(output, copied), io.LimitReader(source, record.CompressedBytes+1))
	syncErr := output.Sync()
	closeErr := output.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil || count != record.CompressedBytes || hex.EncodeToString(copied.Sum(nil)) != record.CompressedSHA256 {
		return ErrSource
	}
	readback, bytes, err := hashImage(filepath.Join(mountPoint, outputName, "rootfs.ufs.gz"), record.CompressedBytes)
	if err != nil || readback != record.CompressedSHA256 || bytes != record.CompressedBytes {
		return ErrSource
	}
	public := map[string]any{"schemaVersion": 1, "exchangeId": exchangeID, "sourceBuildId": record.BuildID, "treeSha256": record.TreeSHA256, "imageSha256": record.ImageSHA256, "imageBytes": record.ImageBytes, "compressedSha256": record.CompressedSHA256, "compressedBytes": record.CompressedBytes, "readbackVerified": true, "labOnly": true, "productionApproved": false}
	encoded, err := json.Marshal(public)
	if err != nil {
		return ErrSource
	}
	if stageWrite(root, outputName+"/filesystem.json", encoded, 0600) != nil {
		return ErrSource
	}
	root.Close()
	if _, err = fixedCommand(time.Minute, "/sbin/umount", mountPoint); err != nil {
		return ErrSource
	}
	mounted = false
	fmt.Fprintln(os.Stdout, "factory_export_verified_and_unmounted", outputName)
	metadataDigest := sha256.Sum256(encoded)
	fmt.Fprintln(os.Stdout, "FACTORY_EXPORT_METADATA_SHA256", strings.ToUpper(hex.EncodeToString(metadataDigest[:])))
	return nil
}
