// SPDX-License-Identifier: AGPL-3.0-only
// Package bootfixture writes a new regular VHD file for an isolated boot test.
// It never opens a host disk or modifies the verified filesystem source.
package bootfixture

import (
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"
	"unicode/utf16"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
)

const diskBytes int64 = 8 << 30
const rootBytes int64 = 4 << 30
const rootOffset int64 = 4 << 20
const efiOffset int64 = 1 << 20
const efiBytes int64 = 2 << 20
const efiSHA = "6cd8ce114bde1f453dbb20a018cd3baad04ef9ee39c923c7918ded858dc654bd"

var ErrInput = errors.New("unsafe_or_unverified_boot_fixture_input")

type sourceRecord struct {
	SchemaVersion             int    `json:"schemaVersion"`
	ExchangeID                string `json:"exchangeId"`
	SourceBuildID             string `json:"sourceBuildId"`
	TreeSHA256                string `json:"treeSha256"`
	ImageSHA256               string `json:"imageSha256"`
	ImageBytes                int64  `json:"imageBytes"`
	CompressedSHA256          string `json:"compressedSha256"`
	CompressedBytes           int64  `json:"compressedBytes"`
	ReadbackVerified          bool   `json:"readbackVerified"`
	LabOnly                   bool   `json:"labOnly"`
	ProductionApproved        bool   `json:"productionApproved"`
	HostDecompressionVerified bool   `json:"hostDecompressionVerified"`
	BootableInstallerCreated  bool   `json:"bootableInstallerCreated"`
	RelativeDirectory         string `json:"relativeDirectory"`
}

func randomUUID() ([16]byte, error) {
	var id [16]byte
	_, err := rand.Read(id[:])
	id[6] = id[6]&15 | 64
	id[8] = id[8]&63 | 128
	return id, err
}

func uuidText(id [16]byte) string {
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}

func diskGUID(id [16]byte) []byte {
	value := append([]byte(nil), id[:]...)
	value[0], value[1], value[2], value[3] = id[3], id[2], id[1], id[0]
	value[4], value[5], value[6], value[7] = id[5], id[4], id[7], id[6]
	return value
}

func footer(id [16]byte) []byte {
	b := make([]byte, 512)
	copy(b, "conectix")
	binary.BigEndian.PutUint32(b[8:], 2)
	binary.BigEndian.PutUint32(b[12:], 0x10000)
	binary.BigEndian.PutUint64(b[16:], ^uint64(0))
	binary.BigEndian.PutUint32(b[24:], uint32(time.Now().UTC().Unix()-946684800))
	copy(b[28:], "artx")
	binary.BigEndian.PutUint32(b[32:], 0x10000)
	copy(b[36:], "Wi2k")
	binary.BigEndian.PutUint64(b[40:], uint64(diskBytes))
	binary.BigEndian.PutUint64(b[48:], uint64(diskBytes))
	binary.BigEndian.PutUint16(b[56:], uint16(diskBytes/(512*16*63)))
	b[58], b[59] = 16, 63
	binary.BigEndian.PutUint32(b[60:], 2) // fixed VHD; no parent or backing chain
	// VHD uses network byte order for numeric fields, but this GUID is stored
	// in the mixed byte order consumed by Microsoft's virtual-disk APIs.
	copy(b[68:], diskGUID(id))
	var sum uint32
	for _, value := range b {
		sum += uint32(value)
	}
	binary.BigEndian.PutUint32(b[64:], ^sum)
	return b
}

func partition(kind, id [16]byte, first, last uint64, name string) []byte {
	b := make([]byte, 128)
	copy(b, diskGUID(kind))
	copy(b[16:], diskGUID(id))
	binary.LittleEndian.PutUint64(b[32:], first)
	binary.LittleEndian.PutUint64(b[40:], last)
	for i, r := range utf16.Encode([]rune(name)) {
		binary.LittleEndian.PutUint16(b[56+i*2:], r)
	}
	return b
}

func gptHeader(id [16]byte, current, other, table uint64, tableCRC uint32) []byte {
	b := make([]byte, 512)
	copy(b, "EFI PART")
	binary.LittleEndian.PutUint32(b[8:], 0x10000)
	binary.LittleEndian.PutUint32(b[12:], 92)
	binary.LittleEndian.PutUint64(b[24:], current)
	binary.LittleEndian.PutUint64(b[32:], other)
	binary.LittleEndian.PutUint64(b[40:], 34)
	binary.LittleEndian.PutUint64(b[48:], uint64(diskBytes/512-34))
	copy(b[56:], diskGUID(id))
	binary.LittleEndian.PutUint64(b[72:], table)
	binary.LittleEndian.PutUint32(b[80:], 128)
	binary.LittleEndian.PutUint32(b[84:], 128)
	binary.LittleEndian.PutUint32(b[88:], tableCRC)
	binary.LittleEndian.PutUint32(b[16:], crc32.ChecksumIEEE(b[:92]))
	return b
}

func hashFile(file *os.File, maximum int64) (string, int64, error) {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return "", 0, err
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(file, maximum+1))
	if err != nil || n > maximum {
		return "", 0, ErrInput
	}
	return hex.EncodeToString(hash.Sum(nil)), n, nil
}

// Build accepts a project directory, not an output disk or device. Every write
// is beneath a newly created private directory, using a fixed regular filename.
func Build(project string) (result map[string]any, err error) {
	project, err = filepath.Abs(project)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(project)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	metadata, err := root.Open("artifacts/offline/verified-filesystem.json")
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(metadata, 16385))
	metadata.Close()
	var record sourceRecord
	if err != nil || safejson.Decode(data, &record, 16384, false) != nil || record.SchemaVersion != 1 || !record.LabOnly || record.ProductionApproved || !record.ReadbackVerified || !record.HostDecompressionVerified || record.BootableInstallerCreated || record.ImageBytes != rootBytes || record.CompressedBytes < 1 || record.CompressedBytes >= rootBytes || !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(record.ExchangeID) || record.RelativeDirectory != `artifacts\offline\exported-`+record.ExchangeID {
		return nil, ErrInput
	}
	for _, value := range []string{record.ImageSHA256, record.CompressedSHA256, record.TreeSHA256} {
		if !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(value) {
			return nil, ErrInput
		}
	}
	compressed, err := root.Open("artifacts/offline/exported-" + record.ExchangeID + "/rootfs.ufs.gz")
	if err != nil {
		return nil, err
	}
	defer compressed.Close()
	info, err := compressed.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != record.CompressedBytes {
		return nil, ErrInput
	}
	actual, _, err := hashFile(compressed, record.CompressedBytes)
	if err != nil || actual != record.CompressedSHA256 {
		return nil, ErrInput
	}
	efi, err := root.Open("artifacts/offline/boot-8bb1f1d7020c4f1288dc3ebc35dc4bb0/efi.img")
	if err != nil {
		return nil, err
	}
	defer efi.Close()
	actual, count, err := hashFile(efi, efiBytes)
	if err != nil || actual != efiSHA || count != efiBytes {
		return nil, ErrInput
	}
	ids := make([][16]byte, 4)
	for i := range ids {
		ids[i], err = randomUUID()
		if err != nil {
			return nil, err
		}
	}
	directory, err := os.MkdirTemp(filepath.Join(project, "artifacts", "offline"), "bootfixture-")
	if err != nil {
		return nil, err
	}
	outputRoot, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	defer outputRoot.Close()
	file, err := outputRoot.OpenFile("boot-disk.vhd", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	complete := false
	defer func() {
		file.Close()
		if !complete {
			outputRoot.Remove("boot-disk.vhd")
			outputRoot.Remove("fixture.json")
		}
	}()
	if file.Truncate(diskBytes+512) != nil {
		return nil, ErrInput
	}
	write := func(offset int64, bytes []byte) error {
		n, e := file.WriteAt(bytes, offset)
		if e != nil || n != len(bytes) {
			return ErrInput
		}
		return nil
	}
	// Standard GPT type identifiers, serialized in GPT's mixed byte order.
	efiType := [16]byte{0xc1, 0x2a, 0x73, 0x28, 0xf8, 0x1f, 0x11, 0xd2, 0xba, 0x4b, 0, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b}
	ufsType := [16]byte{0x51, 0x6e, 0x7c, 0xb6, 0x6e, 0xcf, 0x11, 0xd6, 0x8f, 0xf8, 0, 2, 0x2d, 9, 0x71, 0x2b}
	table := make([]byte, 16384)
	copy(table, partition(efiType, ids[1], uint64(efiOffset/512), uint64((efiOffset+efiBytes)/512-1), "ARTEX EFI"))
	copy(table[128:], partition(ufsType, ids[2], uint64(rootOffset/512), uint64((rootOffset+rootBytes)/512-1), "artexroot"))
	crc := crc32.ChecksumIEEE(table)
	last := uint64(diskBytes/512 - 1)
	mbr := make([]byte, 512)
	mbr[447], mbr[448], mbr[450] = 0, 2, 0xee
	mbr[451], mbr[452], mbr[453] = 255, 255, 255
	binary.LittleEndian.PutUint32(mbr[454:], 1)
	binary.LittleEndian.PutUint32(mbr[458:], uint32(last))
	mbr[510], mbr[511] = 0x55, 0xaa
	for _, item := range []struct {
		offset int64
		data   []byte
	}{{0, mbr}, {512, gptHeader(ids[0], 1, last, 2, crc)}, {1024, table}, {int64(last-32) * 512, table}, {int64(last) * 512, gptHeader(ids[0], last, 1, last-32, crc)}, {diskBytes, footer(ids[3])}} {
		if write(item.offset, item.data) != nil {
			return nil, ErrInput
		}
	}
	if _, err = efi.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	if count, err = io.Copy(io.NewOffsetWriter(file, efiOffset), io.LimitReader(efi, efiBytes+1)); err != nil || count != efiBytes {
		return nil, ErrInput
	}
	efiReadback := sha256.New()
	count, err = io.Copy(efiReadback, io.NewSectionReader(file, efiOffset, efiBytes))
	if err != nil || count != efiBytes || hex.EncodeToString(efiReadback.Sum(nil)) != efiSHA {
		return nil, ErrInput
	}
	if _, err = compressed.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	reader, err := gzip.NewReader(compressed)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	rawHash := sha256.New()
	count, err = io.Copy(io.MultiWriter(io.NewOffsetWriter(file, rootOffset), rawHash), io.LimitReader(reader, rootBytes+1))
	if err != nil || count != rootBytes || hex.EncodeToString(rawHash.Sum(nil)) != record.ImageSHA256 || file.Sync() != nil {
		return nil, ErrInput
	}
	// Verify the written partition, not only the decompression input stream.
	readback := sha256.New()
	count, err = io.Copy(readback, io.NewSectionReader(file, rootOffset, rootBytes))
	if err != nil || count != rootBytes || hex.EncodeToString(readback.Sum(nil)) != record.ImageSHA256 {
		return nil, ErrInput
	}
	actual, count, err = hashFile(file, diskBytes+512)
	if err != nil || count != diskBytes+512 {
		return nil, ErrInput
	}
	relative, err := filepath.Rel(project, directory)
	if err != nil {
		return nil, err
	}
	result = map[string]any{"schemaVersion": 1, "purpose": "isolated_factory_boot_fixture", "relativeDirectory": relative, "vhdSha256": actual, "vhdBytes": count, "virtualSizeBytes": diskBytes, "diskGuid": uuidText(ids[0]), "efiPartitionGuid": uuidText(ids[1]), "rootPartitionGuid": uuidText(ids[2]), "vhdId": uuidText(ids[3]), "sourceImageSha256": record.ImageSHA256, "sourceTreeSha256": record.TreeSHA256, "rootReadbackVerified": true, "labOnly": true, "bootVerified": false, "isInstallerISO": false, "filesystemIDRotationApplied": false, "productionApproved": false}
	encoded, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return nil, err
	}
	manifest, err := outputRoot.OpenFile("fixture.json", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	n, writeErr := manifest.Write(encoded)
	syncErr := manifest.Sync()
	manifest.Close()
	if writeErr != nil || syncErr != nil || n != len(encoded) {
		return nil, ErrInput
	}
	complete = true
	return result, nil
}
