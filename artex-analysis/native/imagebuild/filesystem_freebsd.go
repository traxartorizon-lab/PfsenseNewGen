//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/trustedexec"
)

func fixedCommand(timeout time.Duration, program string, args ...string) ([]byte, error) {
	if !trustedexec.Check(program) {
		return nil, ErrSource
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin", "LC_ALL=C", "HOME=/root"}
	var output capped
	cmd.Stdout = &output
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	if cmd.Run() != nil || output.exceeded {
		return nil, ErrSource
	}
	return output.Bytes(), nil
}

func hashImage(name string, maximum int64) (string, int64, error) {
	file, err := os.Open(name)
	if err != nil {
		return "", 0, ErrSource
	}
	defer file.Close()
	hash := sha256.New()
	count, err := io.Copy(hash, io.LimitReader(file, maximum+1))
	if err != nil || count > maximum {
		return "", 0, ErrSource
	}
	return hex.EncodeToString(hash.Sum(nil)), count, nil
}

func mtreePath(name string) string {
	var escaped strings.Builder
	for _, b := range []byte(name) {
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.ContainsRune("/._-+", rune(b)) {
			escaped.WriteByte(b)
		} else {
			fmt.Fprintf(&escaped, "\\%03o", b)
		}
	}
	return escaped.String()
}

func filesystemSpec(directory string, flags map[string]string) ([]byte, error) {
	var spec strings.Builder
	spec.WriteString("#mtree\n. type=dir uid=0 gid=0 mode=0755\n")
	names := make([]string, 0, len(flags))
	for name := range flags {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) > 100000 {
		return nil, ErrSource
	}
	for _, name := range names {
		clean, err := archiveName(name)
		if err != nil || clean == "." || clean != name || len(flags[name]) > 128 || !archiveFlagsPattern.MatchString(flags[name]) {
			return nil, ErrSource
		}
		if Excluded("/" + name) {
			continue
		}
		info, err := os.Lstat(filepath.Join(directory, name))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, ErrSource
		}
		kind := "file"
		if info.IsDir() {
			kind = "dir"
		} else if info.Mode()&os.ModeSymlink != 0 {
			kind = "link"
		} else if !info.Mode().IsRegular() {
			return nil, ErrSource
		}
		fmt.Fprintf(&spec, "./%s type=%s flags=%s\n", mtreePath(name), kind, flags[name])
	}
	return []byte(spec.String()), nil
}

// MakeFilesystem creates a new regular image file, never reads raw source-disk
// blocks, and attaches only that exact file as a new read-only memory disk.
// No physical disk path is accepted by this command.
func MakeFilesystem(directory string) error {
	if os.Getuid() != 0 || os.Geteuid() != 0 || !regexp.MustCompile(`^/root/artex-image-stage-[0-9]{1,12}$`).MatchString(directory) || !trustedParents(directory, map[string]bool{}) {
		return ErrSource
	}
	recordBytes, err := readProtected(directory+".assembled.json", 32768)
	if err != nil {
		return err
	}
	var record struct {
		SchemaVersion      int    `json:"schemaVersion"`
		Directory          string `json:"directory"`
		BuildID            string `json:"buildId"`
		TreeSHA256         string `json:"treeSha256"`
		LabOnly            bool   `json:"labOnly"`
		ImageCreated       bool   `json:"imageCreated"`
		ProductionApproved bool   `json:"productionApproved"`
	}
	decoder := json.NewDecoder(bytes.NewReader(recordBytes))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&record) != nil || record.SchemaVersion != 1 || record.Directory != directory || !record.LabOnly || record.ImageCreated || record.ProductionApproved {
		return ErrSource
	}
	tree, err := TreeDigest(directory)
	if err != nil || tree != record.TreeSHA256 {
		return ErrSource
	}
	// Flags came from the authenticated base archive. Assembly retained its seed
	// directory explicitly; never guess a report belonging to another build.
	sourceBytes, err := readProtected(directory+".source.json", 32768)
	if err != nil {
		return err
	}
	var source struct {
		Directory  string `json:"directory"`
		TreeSHA256 string `json:"treeSha256"`
	}
	if json.Unmarshal(sourceBytes, &source) != nil || !factoryDirectoryPattern.MatchString(source.Directory) {
		return ErrSource
	}
	flagsBytes, err := readProtected(source.Directory+".flags.json", 1<<20)
	if err != nil {
		return err
	}
	var flags map[string]string
	if json.Unmarshal(flagsBytes, &flags) != nil {
		return ErrSource
	}
	spec, err := filesystemSpec(directory, flags)
	if err != nil {
		return err
	}
	specPath := directory + ".mtree"
	file, err := os.OpenFile(specPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return ErrSource
	}
	if n, e := file.Write(spec); e != nil || n != len(spec) || file.Sync() != nil {
		file.Close()
		return ErrSource
	}
	file.Close()
	image := directory + ".ufs"
	if _, e := os.Lstat(image); !os.IsNotExist(e) {
		return ErrSource
	}
	fmt.Fprintln(os.Stdout, "factory_new_ufs2_creation")
	if _, err = fixedCommand(5*time.Minute, "/usr/sbin/makefs", "-t", "ffs", "-B", "little", "-Z", "-s", "4g", "-o", "version=2,label=artexroot", "-F", specPath, image, directory); err != nil {
		return fmt.Errorf("%w: makefs", err)
	}
	if os.Chmod(image, 0400) != nil {
		return ErrSource
	}
	imageDigest, imageSize, err := hashImage(image, 4<<30)
	if err != nil || imageSize != 4<<30 {
		return ErrSource
	}
	mountPoint, err := os.MkdirTemp("/root", "artex-image-check-")
	if err != nil {
		return ErrSource
	}
	device, err := fixedCommand(time.Minute, "/sbin/mdconfig", "-a", "-t", "vnode", "-f", image, "-o", "readonly")
	unit := strings.TrimSpace(string(device))
	if err != nil || !regexp.MustCompile(`^md[0-9]{1,5}$`).MatchString(unit) {
		return ErrSource
	}
	mounted := false
	defer func() {
		if mounted {
			return
		}
		fixedCommand(time.Minute, "/sbin/mdconfig", "-d", "-u", strings.TrimPrefix(unit, "md"))
		os.Remove(mountPoint)
	}()
	description, err := fixedCommand(time.Minute, "/sbin/mdconfig", "-l", "-v", "-u", strings.TrimPrefix(unit, "md"))
	fields := strings.Fields(string(description))
	if err != nil || len(fields) < 4 || fields[0] != unit || fields[1] != "vnode" || fields[len(fields)-1] != image {
		return ErrSource
	}
	if _, err = fixedCommand(time.Minute, "/sbin/mount_ufs", "-o", "ro", "/dev/"+unit, mountPoint); err != nil {
		return ErrSource
	}
	mounted = true
	readback, verifyErr := TreeDigest(mountPoint)
	if verifyErr == nil && readback == tree {
		_, verifyErr = fixedCommand(time.Minute, "/usr/sbin/mtree", "-e", "-p", mountPoint, "-f", specPath)
	} else {
		verifyErr = ErrSource
	}
	if _, err = fixedCommand(time.Minute, "/sbin/umount", mountPoint); err != nil {
		return ErrSource
	}
	mounted = false
	if verifyErr != nil {
		return fmt.Errorf("%w: filesystem_readback", verifyErr)
	}
	fmt.Fprintln(os.Stdout, "factory_new_ufs2_readback_verified")
	compressed := image + ".gz"
	output, err := os.OpenFile(compressed, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return ErrSource
	}
	input, err := os.Open(image)
	if err != nil {
		output.Close()
		return ErrSource
	}
	writer, err := gzip.NewWriterLevel(output, gzip.BestSpeed)
	if err != nil {
		input.Close()
		output.Close()
		return ErrSource
	}
	count, copyErr := io.Copy(writer, io.LimitReader(input, 4<<30+1))
	input.Close()
	closeErr := writer.Close()
	syncErr := output.Sync()
	output.Close()
	if copyErr != nil || closeErr != nil || syncErr != nil || count != imageSize {
		return ErrSource
	}
	zipped, zippedSize, err := hashImage(compressed, 4<<30)
	if err != nil {
		return err
	}
	compressedInput, err := os.Open(compressed)
	if err != nil {
		return ErrSource
	}
	defer compressedInput.Close()
	uncompressed, err := gzip.NewReader(compressedInput)
	if err != nil {
		return ErrSource
	}
	defer uncompressed.Close()
	verifier := sha256.New()
	expanded, err := io.Copy(verifier, io.LimitReader(uncompressed, 4<<30+1))
	if err != nil || expanded != imageSize || hex.EncodeToString(verifier.Sum(nil)) != imageDigest {
		return ErrSource
	}
	result := map[string]any{"schemaVersion": 1, "buildId": record.BuildID, "directory": directory, "treeSha256": tree, "imageSha256": imageDigest, "imageBytes": imageSize, "compressedSha256": zipped, "compressedBytes": zippedSize, "imageCreated": true, "readbackVerified": true, "labOnly": true, "productionApproved": false}
	encoded, err := json.Marshal(result)
	if err != nil {
		return err
	}
	if os.WriteFile(directory+".filesystem.json", encoded, 0600) != nil {
		return ErrSource
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
