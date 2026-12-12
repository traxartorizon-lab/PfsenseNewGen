//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"bytes"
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
	"strings"
	"syscall"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/trustedexec"
)

var factoryDirectoryPattern = regexp.MustCompile(`^/root/artex-factory-[0-9]{1,12}$`)

func readProtected(name string, maximum int64) ([]byte, error) {
	if !trustedParents(filepath.Dir(name), map[string]bool{}) {
		return nil, ErrSource
	}
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Size() < 0 || info.Size() > maximum {
		return nil, ErrSource
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || stat.Nlink != 1 {
		return nil, ErrSource
	}
	fd, err := syscall.Open(name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrSource
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return nil, ErrSource
	}
	data, err := io.ReadAll(io.LimitReader(f, maximum+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, ErrSource
	}
	return data, nil
}

func stageWrite(root *os.Root, name string, data []byte, mode os.FileMode) error {
	if root.MkdirAll(filepath.Dir(name), 0755) != nil {
		return ErrSource
	}
	file, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return ErrSource
	}
	defer file.Close()
	n, err := file.Write(data)
	if err != nil || n != len(data) || file.Sync() != nil {
		return ErrSource
	}
	return file.Close()
}

func chrootStage(directory, program string, input []byte, args ...string) ([]byte, error) {
	if !trustedexec.Check("/usr/sbin/chroot") {
		return nil, ErrSource
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	arguments := append([]string{directory, program}, args...)
	cmd := exec.CommandContext(ctx, "/usr/sbin/chroot", arguments...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin", "LC_ALL=C", "HOME=/root", "OPENSSL_CONF=/dev/null"}
	cmd.Stdin = bytes.NewReader(input)
	var output capped
	var diagnostic capped
	cmd.Stdout = &output
	cmd.Stderr = &diagnostic
	cmd.WaitDelay = time.Second
	if cmd.Run() != nil || output.exceeded || output.Len() > 4096 {
		message := strings.TrimSpace(diagnostic.String())
		if program == "/usr/local/bin/php" && !diagnostic.exceeded && regexp.MustCompile(`^fresh_factory_configuration_refused:[a-z_]+:[A-Za-z_]+:[A-Za-z0-9_.-]+:[0-9]+$`).MatchString(message) {
			return nil, fmt.Errorf("%w: %s", ErrSource, message)
		}
		return nil, ErrSource
	}
	return output.Bytes(), nil
}

// Assemble mutates only a private, previously verified staging tree. Its input
// digest is rechecked before the first write; source configuration is never read.
// The staging marker prevents the installed first-boot initializer from running.
func Assemble(directory string) error      { return assemble(directory, false) }
func BuildLabImage(directory string) error { return assemble(directory, true) }
func assemble(directory string, makeImage bool) error {
	if os.Geteuid() != 0 || os.Getuid() != 0 || !factoryDirectoryPattern.MatchString(directory) {
		return ErrSource
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !trustedParents(directory, map[string]bool{}) {
		return ErrSource
	}
	data, err := readProtected(directory+".json", 32768)
	if err != nil {
		return err
	}
	var prepared Preparation
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&prepared) != nil || prepared.SchemaVersion != 1 || !prepared.Verified || prepared.ImageCreated || prepared.Directory != directory || prepared.Failed != 0 || !prepared.RequiredPresent {
		return ErrSource
	}
	digest, err := TreeDigest(directory)
	if err != nil || digest != prepared.TreeSHA256 {
		return ErrSource
	}
	fmt.Fprintln(os.Stdout, "factory_staging_digest_reverified")
	seedDirectory := directory
	directory, err = os.MkdirTemp("/root", "artex-image-stage-")
	if err != nil {
		return ErrSource
	}
	if err = cloneSeed(seedDirectory, directory); err != nil {
		return fmt.Errorf("%w: seed_clone", err)
	}
	if copied, e := TreeDigest(directory); e != nil || copied != prepared.TreeSHA256 {
		return fmt.Errorf("%w: seed_clone_digest", ErrSource)
	}
	fmt.Fprintln(os.Stdout, "factory_seed_clone_verified")
	self, err := os.Executable()
	if err != nil {
		return ErrSource
	}
	media := filepath.Dir(self)
	manifestBytes, err := readProtected(filepath.Join(media, "manifest.json"), 256<<10)
	if err != nil {
		return fmt.Errorf("%w: tools_manifest", err)
	}
	var manifest struct {
		SchemaVersion int    `json:"schemaVersion"`
		Purpose       string `json:"purpose"`
		BuildID       string `json:"buildId"`
		Bootable      bool   `json:"bootable"`
		Files         []struct {
			Path   string `json:"path"`
			SHA256 string `json:"sha256"`
			Bytes  int64  `json:"bytes"`
		} `json:"files"`
	}
	if json.Unmarshal(manifestBytes, &manifest) != nil || manifest.SchemaVersion != 1 || manifest.Purpose != "factory_tree_tools_lab" || manifest.Bootable || !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(manifest.BuildID) {
		return ErrSource
	}
	inputs := map[string][]byte{}
	inputNames := []string{"firstboot", "stock-accounts.json", "source/offline/firstboot-config.inc", "source/offline/firstboot-native.php", "source/offline/firstboot-recover.php", "source/offline/firstboot-gate.sh", "source/offline/factory-config.inc", "source/offline/prepare-config.php"}
	for name := range factoryReleaseDigests {
		inputNames = append(inputNames, "lab-release/"+name)
	}
	for _, name := range inputNames {
		payload, e := readProtected(filepath.Join(media, name), 8<<20)
		if e != nil {
			return fmt.Errorf("%w: tools_payload_%s", e, name)
		}
		hash := sha256.Sum256(payload)
		matches := 0
		for _, entry := range manifest.Files {
			if entry.Path == name && entry.Bytes == int64(len(payload)) && entry.SHA256 == hex.EncodeToString(hash[:]) {
				matches++
			}
		}
		if matches != 1 {
			return fmt.Errorf("%w: tools_payload_digest_%s", ErrSource, name)
		}
		inputs[name] = payload
	}
	fmt.Fprintln(os.Stdout, "factory_firstboot_payloads_verified")
	root, err := os.OpenRoot(directory)
	if err != nil {
		return ErrSource
	}
	defer root.Close()
	releaseInputs := map[string][]byte{}
	for name := range factoryReleaseDigests {
		releaseInputs[name] = inputs["lab-release/"+name]
	}
	if err = stageFactoryRelease(root, releaseInputs, time.Now().UTC()); err != nil {
		return fmt.Errorf("%w: private_lab_release_staging", err)
	}
	fmt.Fprintln(os.Stdout, "factory_signed_lab_release_staged_private; not_installed; not_activated")
	for name, mode := range map[string]os.FileMode{"root": 0700, "cf": 0755, "cf/conf": 0700, "dev": 0755, "proc": 0755, "var": 0755, "var/db": 0755, "var/run": 0755, "var/log": 0755, "var/tmp": os.ModeSticky | 0777, "tmp": os.ModeSticky | 0777} {
		if root.MkdirAll(name, mode.Perm()) != nil || root.Chmod(name, mode) != nil {
			return ErrSource
		}
	}
	var accounts InstallerAccounts
	if json.Unmarshal(inputs["stock-accounts.json"], &accounts) != nil || accounts.SchemaVersion != 1 || accounts.SourceSHA256 != InstallerSHA256 {
		return ErrSource
	}
	locked, group, err := SystemAccounts(accounts.Master, accounts.Group)
	if err != nil || locked != accounts.Master || group != accounts.Group {
		return fmt.Errorf("%w: account_sanitization", ErrSource)
	}
	if stageWrite(root, "etc/master.passwd", []byte(locked), 0600) != nil || stageWrite(root, "etc/group", []byte(group), 0644) != nil {
		return fmt.Errorf("%w: account_staging_files", ErrSource)
	}
	if _, err = chrootStage(directory, "/usr/sbin/pwd_mkdb", nil, "-p", "/etc/master.passwd"); err != nil {
		return fmt.Errorf("%w: account_database", err)
	}
	if err = snapshotPackageDB(root, prepared.CatalogSHA256); err != nil {
		return fmt.Errorf("%w: package_database_snapshot", err)
	}
	fmt.Fprintln(os.Stdout, "factory_locked_accounts_and_package_database_prepared")
	// The stock template is the sole /conf.default entry in the verified catalog.
	catalog, err := packageCatalog()
	if err != nil {
		return err
	}
	hash := sha256.Sum256(catalog)
	if hex.EncodeToString(hash[:]) != prepared.CatalogSHA256 {
		return ErrSource
	}
	entries, err := ParseCatalog(bytes.NewReader(catalog))
	if err != nil {
		return err
	}
	factory, err := readProtected("/conf.default/config.xml", 1<<20)
	if err != nil {
		return err
	}
	matched := false
	for _, entry := range entries {
		if entry.Path == "/conf.default/config.xml" {
			_, matched = copyMatching(io.Discard, bytes.NewReader(factory), entry.Checksum)
		}
	}
	if !matched || stageWrite(root, "conf.default/config.xml", factory, 0600) != nil || stageWrite(root, "cf/conf/config.xml", factory, 0600) != nil || root.Symlink("cf/conf", "conf") != nil {
		return ErrSource
	}
	source := sha256.Sum256(append(append(manifestBytes, []byte(prepared.TreeSHA256)...), []byte(prepared.CatalogSHA256)...))
	metadata := struct {
		SchemaVersion int    `json:"schemaVersion"`
		BuildID       string `json:"buildId"`
		Profile       string `json:"profile"`
		Edition       string `json:"edition"`
		Version       string `json:"version"`
		SourceSHA256  string `json:"sourceSha256"`
		LabOnly       bool   `json:"labOnly"`
	}{1, manifest.BuildID, "light", "CE", "2.9.2", hex.EncodeToString(source[:]), true}
	encoded, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	files := map[string]struct {
		data []byte
		mode os.FileMode
	}{
		"etc/artex-image.json": {encoded, 0444}, "etc/artex-build-stage.json": {encoded, 0444},
		"usr/local/libexec/artex-firstboot":             {inputs["firstboot"], 0555},
		"usr/local/libexec/artex-firstboot.php":         {inputs["source/offline/firstboot-native.php"], 0444},
		"usr/local/libexec/artex-firstboot-recover.php": {inputs["source/offline/firstboot-recover.php"], 0444},
		"usr/local/libexec/artex-firstboot-gate":        {inputs["source/offline/firstboot-gate.sh"], 0555},
		"usr/local/pkg/artex_image_config.inc":          {inputs["source/offline/firstboot-config.inc"], 0444},
		"usr/local/libexec/artex-prepare.php":           {inputs["source/offline/prepare-config.php"], 0444},
		"usr/local/pkg/artex_factory_config.inc":        {inputs["source/offline/factory-config.inc"], 0444},
	}
	for name, file := range files {
		if stageWrite(root, name, file.data, file.mode) != nil {
			return ErrSource
		}
	}
	closeDevices, err := minimalDevices(directory)
	if err != nil {
		return fmt.Errorf("%w: private_devices", err)
	}
	defer closeDevices()
	if err = preparePHP(directory, root); err != nil {
		return fmt.Errorf("%w: native_php_setup", err)
	}
	fmt.Fprintln(os.Stdout, "factory_native_php_modules_prepared")
	output, err := chrootStage(directory, "/usr/local/bin/php", nil, "-f", "/usr/local/libexec/artex-prepare.php")
	if err != nil || strings.TrimSpace(string(output)) != "{\"factoryConfigurationPrepared\":true,\"interfacesDisabled\":true,\"privateKeysPresent\":false}" {
		return fmt.Errorf("%w: factory_configuration: %v", ErrSource, err)
	}
	// A factory reset must repeat identity generation with both interfaces down.
	// Replace by rename, since the seed's regular files are shared read-only.
	factoryReset, err := readPrivateFactoryConfiguration(root)
	if err != nil {
		return fmt.Errorf("%w: factory_configuration_permissions", ErrSource)
	}
	if stageWrite(root, "conf.default/.artex-factory-reset", factoryReset, 0600) != nil || root.Rename("conf.default/.artex-factory-reset", "conf.default/config.xml") != nil {
		return ErrSource
	}
	if stageWrite(root, "etc/fstab", []byte("/dev/ufs/artexroot / ufs rw 1 1\n"), 0644) != nil {
		return ErrSource
	}
	if stageWrite(root, "boot/loader.conf.local", []byte("# Offline UFS image; installed by the independent ARTEX laboratory builder.\nzfs_load=\"NO\"\nkern.geom.label.ufs.enable=\"1\"\nvfs.root.mountfrom=\"ufs:/dev/ufs/artexroot\"\ninit_script=\"/usr/local/libexec/artex-firstboot-gate\"\n"), 0644) != nil {
		return ErrSource
	}
	for _, name := range []string{"etc/artex-build-stage.json", "usr/local/libexec/artex-prepare.php", "usr/local/pkg/artex_factory_config.inc"} {
		if root.Remove(name) != nil {
			return ErrSource
		}
	}
	if err = closeDevices(); err != nil {
		return fmt.Errorf("%w: private_device_cleanup", err)
	}
	for name, mode := range map[string]os.FileMode{"tmp": os.ModeSticky | 0777, "var/tmp": os.ModeSticky | 0777, "var/log": 0755} {
		if root.RemoveAll(name) != nil || root.MkdirAll(name, mode.Perm()) != nil || root.Chmod(name, mode) != nil {
			return ErrSource
		}
	}
	fmt.Fprintln(os.Stdout, "factory_configuration_prepared; interfaces_disabled; no_image_created")
	finalDigest, err := TreeDigest(directory)
	if err != nil {
		return err
	}
	if seed, e := TreeDigest(seedDirectory); e != nil || seed != prepared.TreeSHA256 {
		return fmt.Errorf("%w: seed_modified", ErrSource)
	}
	record := map[string]any{"schemaVersion": 1, "directory": directory, "buildId": manifest.BuildID, "treeSha256": finalDigest, "labOnly": true, "imageCreated": false, "productionApproved": false}
	result, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if err = os.WriteFile(directory+".assembled.json", result, 0600); err != nil {
		return err
	}
	seedRecord, _ := json.Marshal(map[string]string{"directory": seedDirectory, "treeSha256": prepared.TreeSHA256})
	if os.WriteFile(directory+".source.json", seedRecord, 0600) != nil {
		return ErrSource
	}
	if json.NewEncoder(os.Stdout).Encode(record) != nil {
		return ErrSource
	}
	if makeImage {
		return MakeFilesystem(directory)
	}
	return nil
}
