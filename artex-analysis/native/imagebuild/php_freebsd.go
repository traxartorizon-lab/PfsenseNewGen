//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// Vendor boot setup may truncate its generated configuration. Detach these
// files from the seed before running it; other seed changes still fail sealing.
func detachGenerated(root *os.Root, name string) error {
	info, err := root.Lstat(name)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4<<20 {
		return ErrSource
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 {
		return ErrSource
	}
	data, err := root.ReadFile(name)
	if err != nil {
		return ErrSource
	}
	temporary := filepath.Join(filepath.Dir(name), ".artex-generated-configuration")
	if stageWrite(root, temporary, data, info.Mode().Perm()) != nil || root.Chown(temporary, int(owner.Uid), int(owner.Gid)) != nil || root.Rename(temporary, name) != nil {
		return ErrSource
	}
	return nil
}

func preparePHP(directory string, root *os.Root) error {
	if _, err := chrootStage(directory, "/sbin/ldconfig", nil, "-elf", "/lib", "/usr/lib", "/usr/local/lib"); err != nil {
		return fmt.Errorf("%w: runtime_library_index", err)
	}
	for _, name := range []string{"usr/local/etc/php.ini", "usr/local/lib/php-fpm.conf"} {
		if detachGenerated(root, name) != nil {
			return ErrSource
		}
	}
	if _, err := chrootStage(directory, "/bin/sh", nil, "/etc/rc.php_ini_setup"); err != nil {
		return fmt.Errorf("%w: php_configuration_generator", err)
	}
	_, err := chrootStage(directory, "/usr/local/bin/php", nil, "-r", `exit(function_exists("posix_geteuid") && extension_loaded("pfSense") && extension_loaded("xml") && extension_loaded("session") && extension_loaded("openssl") && function_exists("openssl_x509_read") && function_exists("password_hash") ? 0 : 1);`)
	if err != nil {
		return fmt.Errorf("%w: php_required_extensions", err)
	}
	for _, script := range []string{"/usr/local/libexec/artex-firstboot.php", "/usr/local/libexec/artex-firstboot-recover.php"} {
		if _, err = chrootStage(directory, "/usr/local/bin/php", nil, "-l", script); err != nil {
			return fmt.Errorf("%w: php_identity_adapter_syntax", ErrSource)
		}
	}
	return nil
}

// Only unsealed private builds can be probed. No image is created here.
func ProbePHP(directory string) error {
	if !regexp.MustCompile(`^/root/artex-image-stage-[0-9]{1,12}$`).MatchString(directory) {
		return ErrSource
	}
	data, err := readProtected(filepath.Join(directory, "etc/artex-build-stage.json"), 4096)
	if err != nil {
		return err
	}
	var marker struct {
		SchemaVersion int    `json:"schemaVersion"`
		Version       string `json:"version"`
		Edition       string `json:"edition"`
		LabOnly       bool   `json:"labOnly"`
	}
	if json.Unmarshal(data, &marker) != nil || marker.SchemaVersion != 1 || marker.Version != "2.9.2" || marker.Edition != "CE" || !marker.LabOnly {
		return ErrSource
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return ErrSource
	}
	defer root.Close()
	cleanup, err := minimalDevices(directory)
	if err != nil {
		return err
	}
	defer cleanup()
	if err = preparePHP(directory, root); err != nil {
		return err
	}
	output, err := chrootStage(directory, "/usr/local/bin/php", nil, "-f", "/usr/local/libexec/artex-prepare.php")
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(output)) != "{\"factoryConfigurationPrepared\":true,\"interfacesDisabled\":true,\"privateKeysPresent\":false}" {
		return ErrSource
	}
	if cleanup() != nil {
		return ErrSource
	}
	fmt.Fprintln(os.Stdout, "factory_php_probe_passed; no_image_created")
	return nil
}
