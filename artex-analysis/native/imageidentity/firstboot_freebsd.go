//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imageidentity

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/trustedexec"
)

type imageMetadata struct {
	SchemaVersion int    `json:"schemaVersion"`
	BuildID       string `json:"buildId"`
	Profile       string `json:"profile"`
	Edition       string `json:"edition"`
	Version       string `json:"version"`
	SourceSHA256  string `json:"sourceSha256"`
	LabOnly       bool   `json:"labOnly"`
}

func protected(path string, directory bool) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	current := "/"
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for i, part := range parts {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if err != nil {
			return false
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 {
			return false
		}
		if i < len(parts)-1 || directory {
			if !info.IsDir() {
				return false
			}
		} else if !info.Mode().IsRegular() || stat.Nlink != 1 {
			return false
		}
	}
	return true
}

func privateWrite(root *os.Root, name string, data []byte) error {
	if info, err := root.Lstat(name); err == nil {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || st.Nlink != 1 || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return ErrIdentity
		}
	} else if !os.IsNotExist(err) {
		return ErrIdentity
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return ErrIdentity
	}
	temporary := ".artex-identity-" + hex.EncodeToString(nonce[:])
	f, err := root.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return ErrIdentity
	}
	defer func() { f.Close(); root.Remove(temporary) }()
	if n, e := f.Write(data); e != nil || n != len(data) {
		return ErrIdentity
	}
	if f.Sync() != nil || f.Close() != nil || root.Rename(temporary, name) != nil {
		return ErrIdentity
	}
	return nil
}

type privateOutput struct {
	bytes.Buffer
	exceeded bool
}

func (o *privateOutput) Write(p []byte) (int, error) {
	if o.Len()+len(p) > 4096 {
		o.exceeded = true
		return len(p), nil
	}
	return o.Buffer.Write(p)
}

func Initialize() error {
	if _, err := os.Lstat("/etc/artex-build-stage.json"); err == nil || !os.IsNotExist(err) {
		return stageFailure{"builder_not_sealed"}
	}
	self, err := os.Executable()
	if err != nil || self != "/usr/local/libexec/artex-firstboot" || os.Getuid() != 0 || os.Geteuid() != 0 {
		return stageFailure{"runtime_identity"}
	}
	for _, name := range []string{self, "/etc/artex-image.json", "/usr/local/bin/php", "/usr/local/libexec/artex-firstboot.php", "/usr/local/pkg/artex_image_config.inc"} {
		if !protected(name, false) {
			return stageFailure{"runtime_files"}
		}
	}
	if !trustedexec.Check("/sbin/shutdown") {
		return stageFailure{"shutdown_program"}
	}
	file, err := os.Open("/etc/artex-image.json")
	if err != nil {
		return ErrIdentity
	}
	metadata, err := io.ReadAll(io.LimitReader(file, 4097))
	file.Close()
	var image imageMetadata
	if err != nil || safejson.Decode(metadata, &image, 4096, false) != nil || image.SchemaVersion != 1 || image.Edition != "CE" || image.Version != "2.9.2" || !image.LabOnly ||
		image.Profile != "light" && image.Profile != "high" || !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(image.BuildID) || !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(image.SourceSHA256) {
		return stageFailure{"image_metadata"}
	}
	version, err := os.ReadFile("/etc/version")
	if err != nil || strings.TrimSuffix(string(bytes.TrimSpace(version)), "-RELEASE") != "2.9.2" {
		return stageFailure{"base_version"}
	}
	conf, err := filepath.EvalSymlinks("/conf")
	if err != nil || conf != "/cf/conf" && conf != "/conf" || !protected(conf, true) {
		return stageFailure{"configuration_directory"}
	}
	root, err := os.OpenRoot(conf)
	if err != nil {
		return ErrIdentity
	}
	defer root.Close()
	fd, err := syscall.Open(filepath.Join(conf, ".artex-firstboot.lock"), syscall.O_RDWR|syscall.O_CREAT|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return ErrIdentity
	}
	lock := os.NewFile(uintptr(fd), "image-initialization-lock")
	defer lock.Close()
	stat, err := lock.Stat()
	if err != nil {
		return ErrIdentity
	}
	owner, ok := stat.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 0 || owner.Nlink != 1 || !stat.Mode().IsRegular() || stat.Mode().Perm() != 0600 || syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return stageFailure{"configuration_lock"}
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return stageFailure{"interface_inventory"}
	}
	sort.Slice(interfaces, func(i, j int) bool { return interfaces[i].Index < interfaces[j].Index })
	physical := []string{}
	ethernet := regexp.MustCompile(`^(em|igb|igc|ix|ixl|ice|hn|vtnet|re|rge|bge|bce|bnx|bnxt|cxgbe|axge|aq|ue|ure|mlxen|mce)[0-9]+$`)
	for _, iface := range interfaces {
		if ethernet.MatchString(iface.Name) && len(iface.HardwareAddr) == 6 && iface.HardwareAddr[0]&1 == 0 {
			physical = append(physical, iface.Name)
		}
	}
	if len(physical) < 2 || len(physical) > 16 {
		return stageFailure{"physical_interface_count"}
	}
	password, err := Password()
	if err != nil {
		return err
	}
	identity, err := Generate(password, time.Now().UTC())
	if err != nil {
		return err
	}
	credential, _ := json.Marshal(struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}{"admin", password})
	// Invalidate any earlier factory-reset proof before PHP can remove its XML
	// marker. The directory sync below commits this before invoking PHP.
	if privateWrite(root, "artex-image-proof.json", []byte("{\"identityReady\":false}\n")) != nil {
		return stageFailure{"private_proof_invalidate"}
	}
	if privateWrite(root, "artex-initial-access.txt", append(credential, '\n')) != nil {
		return stageFailure{"private_credential_write"}
	}
	directory, err := os.Open(conf)
	if err != nil {
		return ErrIdentity
	}
	if directory.Sync() != nil {
		directory.Close()
		return stageFailure{"credential_directory_sync"}
	}
	directory.Close()
	request := struct {
		BuildID     string `json:"buildId"`
		Profile     string `json:"profile"`
		WAN         string `json:"wan"`
		LAN         string `json:"lan"`
		Password    string `json:"password"`
		Certificate string `json:"certificate"`
		PrivateKey  string `json:"privateKey"`
		Fingerprint string `json:"certificateSha256"`
	}{image.BuildID, image.Profile, physical[0], physical[1], password, identity.CertificatePEM, identity.PrivateKeyPEM, identity.CertificateSHA256}
	input, err := json.Marshal(request)
	if err != nil {
		return ErrIdentity
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/local/bin/php", "-d", "display_errors=0", "-d", "log_errors=0", "/usr/local/libexec/artex-firstboot.php")
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(input)
	var response, diagnostic privateOutput
	cmd.Stdout, cmd.Stderr = &response, &diagnostic
	cmd.WaitDelay = time.Second
	if cmd.Run() != nil || response.exceeded || diagnostic.exceeded {
		return nativeConfigurationFailure(diagnostic.String())
	}
	var result struct {
		OK          bool   `json:"ok"`
		Fingerprint string `json:"certificateSha256"`
	}
	if safejson.Decode(response.Bytes(), &result, 4096, false) != nil || !result.OK || result.Fingerprint != identity.CertificateSHA256 {
		return stageFailure{"native_configuration_readback"}
	}
	proof, _ := json.Marshal(struct {
		BuildID          string `json:"buildId"`
		IdentityReady    bool   `json:"identityReady"`
		PasswordVerified bool   `json:"passwordVerified"`
		Fingerprint      string `json:"certificateSha256"`
		LabOnly          bool   `json:"labOnly"`
	}{image.BuildID, true, true, identity.CertificateSHA256, true})
	if privateWrite(root, "artex-image-proof.json", append(proof, '\n')) != nil {
		return stageFailure{"private_proof_write"}
	}
	directory, err = os.Open(conf)
	if err != nil {
		return ErrIdentity
	}
	if directory.Sync() != nil {
		directory.Close()
		return stageFailure{"proof_directory_sync"}
	}
	directory.Close()
	if console, e := os.OpenFile("/dev/console", os.O_WRONLY, 0); e == nil {
		fmt.Fprintln(console, "ARTEX_IMAGE_IDENTITY_READY", identity.CertificateSHA256)
		fmt.Fprintln(console, "Initial credential: /conf/artex-initial-access.txt (local root console)")
		console.Close()
	}
	reboot := exec.Command("/sbin/shutdown", "-r", "now")
	reboot.Dir = "/"
	reboot.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin", "LC_ALL=C"}
	reboot.Stdout, reboot.Stderr = io.Discard, io.Discard
	if reboot.Run() != nil {
		return stageFailure{"reboot_request"}
	}
	return nil
}

// Pending is read-only and runs before the vendor rc script has loaded XML or
// assigned interfaces. A malformed or unsafe configuration never means "ready".
func Pending() (bool, error) {
	self, err := os.Executable()
	if err != nil || self != "/usr/local/libexec/artex-firstboot" || os.Getuid() != 0 || os.Geteuid() != 0 || !protected(self, false) || !protected("/etc/artex-image.json", false) {
		return false, stageFailure{"gate_runtime"}
	}
	file, err := os.Open("/etc/artex-image.json")
	if err != nil {
		return false, stageFailure{"gate_metadata"}
	}
	data, err := io.ReadAll(io.LimitReader(file, 4097))
	file.Close()
	var image imageMetadata
	if err != nil || safejson.Decode(data, &image, 4096, false) != nil || image.SchemaVersion != 1 || !image.LabOnly || image.Edition != "CE" || image.Version != "2.9.2" {
		return false, stageFailure{"gate_metadata"}
	}
	conf, err := filepath.EvalSymlinks("/conf")
	if err != nil || conf != "/cf/conf" && conf != "/conf" || !protected(conf, true) || !protected(filepath.Join(conf, "config.xml"), false) {
		return false, stageFailure{"gate_configuration"}
	}
	file, err = os.Open(filepath.Join(conf, "config.xml"))
	if err != nil {
		return false, stageFailure{"gate_configuration"}
	}
	data, err = io.ReadAll(io.LimitReader(file, maxConfigurationBytes+1))
	file.Close()
	if err != nil {
		return false, stageFailure{"gate_configuration"}
	}
	pending, err := PendingConfiguration(data, image.BuildID)
	if err != nil || pending {
		return pending, err
	}
	proofPath := filepath.Join(conf, "artex-image-proof.json")
	if !protected(proofPath, false) {
		return false, stageFailure{"gate_completion_proof"}
	}
	info, err := os.Lstat(proofPath)
	if err != nil || info.Mode() != 0600 {
		return false, stageFailure{"gate_completion_proof"}
	}
	file, err = os.Open(proofPath)
	if err != nil {
		return false, stageFailure{"gate_completion_proof"}
	}
	proof, err := io.ReadAll(io.LimitReader(file, 4097))
	file.Close()
	if err != nil || !initializationComplete(proof, image.BuildID) {
		return false, stageFailure{"gate_completion_proof"}
	}
	return false, nil
}
