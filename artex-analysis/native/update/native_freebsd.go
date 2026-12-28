//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package update

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
)

const installationDirectory = "/usr/local/share/artex-update"
const installationJournal = installationDirectory + "/installation.json"
const runtimeDirectory = "/usr/local/share/pfsense-ligth-lab"
const maxJournalBytes = maxInstallationJSONBytes

var destinations = map[string]string{
	"artexd":                     "/usr/local/sbin/artexd",
	"pfsense/artex_pf.php":       "/usr/local/pkg/artex_pf.php",
	"pfsense/artex_config.php":   "/usr/local/pkg/artex_config.php",
	"pfsense/artex_ai.inc":       "/usr/local/pkg/artex_ai.inc",
	"pfsense/artex_nginx.inc":    "/usr/local/pkg/artex_nginx.inc",
	"pfsense/services_artex.php": "/usr/local/www/services_artex.php",
	"pfsense/artex.sh":           "/usr/local/etc/rc.d/artex.sh",
	"pfsense/artex_noc.inc":      "/usr/local/pkg/artex_noc.inc",
	"pfsense/artex_noc.priv.inc": "/usr/local/pkg/priv/artex_noc.priv.inc",
	"pfsense/artex_noc.php":      "/usr/local/www/artex_noc.php",
	"pfsense/artex_noc_api.php":  "/usr/local/www/artex_noc_api.php",
	"dashboard/connected.html":   "/usr/local/www/artex-noc/connected.html",
	"dashboard/connected.js":     "/usr/local/www/artex-noc/connected.js",
	"dashboard/connected.css":    "/usr/local/www/artex-noc/connected.css",
	"dashboard/dashboard.css":    "/usr/local/www/artex-noc/dashboard.css",
	"LICENSE":                    "/usr/local/share/artex/LICENSE",
	"NOTICE.md":                  "/usr/local/share/artex/NOTICE.md",
}

// Check every ancestor before opening anything. All writable names are fixed
// below /usr/local and every ancestor is root-owned and not group/world writable.
func securePath(path string, directory, create bool) (os.FileInfo, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return nil, ErrActivation
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	current := "/"
	for i, part := range parts {
		current = filepath.Join(current, part)
		isDirectory := i < len(parts)-1 || directory
		info, err := os.Lstat(current)
		if os.IsNotExist(err) && create && isDirectory {
			permissions := os.FileMode(0755)
			if current == installationDirectory {
				permissions = 0700
			}
			if err = os.Mkdir(current, permissions); err != nil {
				return nil, ErrActivation
			}
			info, err = os.Lstat(current)
		}
		if err != nil {
			return nil, err
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 || info.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 ||
			isDirectory && !info.IsDir() || !isDirectory && (!info.Mode().IsRegular() || stat.Nlink != 1) {
			return nil, ErrActivation
		}
		if i == len(parts)-1 {
			return info, nil
		}
	}
	return nil, ErrActivation
}

func readProtected(path string, limit int) ([]byte, uint32, error) {
	info, err := securePath(path, false, false)
	if err != nil {
		return nil, 0, err
	}
	if info.Size() < 0 || info.Size() > int64(limit) {
		return nil, 0, ErrActivation
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, 0, err
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		syscall.Close(fd)
		return nil, 0, ErrActivation
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return nil, 0, ErrActivation
	}
	data, err := io.ReadAll(io.LimitReader(f, int64(limit)+1))
	if err != nil || len(data) > limit || int64(len(data)) != actual.Size() {
		return nil, 0, ErrActivation
	}
	return data, uint32(actual.Mode().Perm()), nil
}

func syncDirectory(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
func atomicFile(path string, data []byte, mode uint32) error {
	parent := filepath.Dir(path)
	if _, err := securePath(parent, true, true); err != nil {
		return err
	}
	if _, err := securePath(path, false, false); err != nil && !os.IsNotExist(err) {
		return err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	temporary := filepath.Join(parent, ".artex-update-"+hex.EncodeToString(nonce[:]))
	f, err := os.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	renamed := false
	defer func() {
		f.Close()
		if !renamed {
			os.Remove(temporary)
		}
	}()
	if n, err := f.Write(data); err != nil || n != len(data) {
		return ErrActivation
	}
	if f.Chmod(os.FileMode(mode)) != nil || f.Sync() != nil || f.Close() != nil {
		return ErrActivation
	}
	if err = os.Rename(temporary, path); err != nil {
		return err
	}
	renamed = true
	return syncDirectory(parent)
}

type nativeStorage struct{}

func (nativeStorage) MachineUUID() (string, error) {
	uuid, err := nativeOutput("/sbin/sysctl", "-n", "kern.hostuuid")
	if err != nil || !validMachineUUID(uuid) {
		return "", ErrActivation
	}
	return uuid, nil
}

func (nativeStorage) Load() (Installation, error) {
	data, mode, err := readProtected(installationJournal, maxJournalBytes)
	if os.IsNotExist(err) {
		return Installation{SchemaVersion: 1}, nil
	}
	if err != nil || mode != 0600 {
		return Installation{}, ErrActivation
	}
	var state Installation
	if safejson.DecodePrivateState(data, &state, maxJournalBytes) != nil || !validInstallation(state) || !installationAuthorized(nativeStorage{}, state) {
		return Installation{}, ErrActivation
	}
	return state, nil
}
func (nativeStorage) Save(state Installation) error {
	if !validInstallation(state) || !installationAuthorized(nativeStorage{}, state) {
		return ErrActivation
	}
	data, err := json.Marshal(state)
	if err != nil || len(data) > maxJournalBytes {
		return ErrActivation
	}
	return atomicFile(installationJournal, data, 0600)
}
func (nativeStorage) Read(name string) ([]byte, uint32, error) {
	path, ok := destinations[name]
	if !ok {
		return nil, 0, ErrActivation
	}
	return readProtected(path, MaxPayloadBytes)
}
func (nativeStorage) Write(name string, data []byte, mode uint32) error {
	path, ok := destinations[name]
	if !ok || permitted[name] != mode || len(data) == 0 || len(data) > MaxPayloadBytes {
		return ErrActivation
	}
	return atomicFile(path, data, mode)
}
func (nativeStorage) Remove(name string) error {
	path, ok := destinations[name]
	if !ok {
		return ErrActivation
	}
	if _, err := securePath(path, false, false); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

func lockNative(path string) (*os.File, error) {
	if _, err := securePath(filepath.Dir(path), true, true); err != nil {
		return nil, err
	}
	if _, err := securePath(path, false, false); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	fd, err := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	if f == nil {
		syscall.Close(fd)
		return nil, ErrActivation
	}
	bound, err := securePath(path, false, false)
	actual, aerr := f.Stat()
	if err != nil || aerr != nil || !os.SameFile(bound, actual) || actual.Mode().Perm() != 0600 || syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		f.Close()
		return nil, ErrActivation
	}
	return f, nil
}

func nativeOutput(path string, args ...string) (string, error) {
	if _, err := securePath(path, false, false); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin", "LC_ALL=C"}
	cmd.WaitDelay = time.Second
	var out bytes.Buffer
	cmd.Stdout = &smallOutput{buffer: &out}
	cmd.Stderr = io.Discard
	if cmd.Run() != nil || ctx.Err() != nil {
		return "", ErrActivation
	}
	return strings.TrimSpace(out.String()), nil
}

type smallOutput struct{ buffer *bytes.Buffer }

func (o *smallOutput) Write(p []byte) (int, error) {
	if o.buffer.Len()+len(p) > 256 {
		return 0, ErrActivation
	}
	return o.buffer.Write(p)
}

func nativeTarget() (Target, error) {
	version, _, err := readProtected("/etc/version", 128)
	if err != nil {
		return Target{}, ErrActivation
	}
	v := strings.TrimSuffix(strings.TrimSpace(string(version)), "-RELEASE")
	// CE only, until a different actual base has passed the compatibility suite.
	if v != "2.9.2" {
		return Target{}, ErrActivation
	}
	abi, err := nativeOutput("/usr/bin/uname", "-K")
	if err != nil {
		return Target{}, err
	}
	n, err := strconv.ParseUint(abi, 10, 64)
	if err != nil {
		return Target{}, ErrActivation
	}
	php, err := nativeOutput("/usr/local/bin/php", "-r", `echo PHP_MAJOR_VERSION,".",PHP_MINOR_VERSION;`)
	if err != nil {
		return Target{}, err
	}
	return Target{Edition: "CE", Version: v, Arch: "amd64", KernelABI: n, PHPMajorMinor: php}, nil
}
func imageSupports(image *InstalledImage, target Target) bool {
	if image == nil {
		return false
	}
	for _, supported := range image.Metadata.Targets {
		if supported == target {
			return true
		}
	}
	return false
}

func platformReady() error {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return ErrActivation
	}
	state, err := (nativeStorage{}).Load()
	if err != nil || state.Active == nil || state.Pending != nil {
		return ErrActivation
	}
	target, err := nativeTarget()
	if err != nil || !imageSupports(state.Active, target) {
		return ErrActivation
	}
	return readyInstallation(nativeStorage{}, state)
}

func platformInstall(action string, paths InputPaths) error {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return ErrActivation
	}
	if action == "verify" {
		target, err := nativeTarget()
		if err != nil {
			return err
		}
		_, err = verifyNativeInputs(paths, target, 0, false)
		return err
	}
	if action != "install" && action != "update" && action != "recover" && action != "rollback" {
		return ErrActivation
	}
	if (action == "recover" || action == "rollback") && paths != (InputPaths{}) {
		return ErrActivation
	}
	// Authenticate both the journal scope and the incoming scope before even
	// creating lock files or directories on a different machine. Recheck the
	// journal under the locks below to close the concurrent-installer window.
	storage := nativeStorage{}
	state, err := storage.Load()
	if err != nil {
		return err
	}
	var target Target
	var bundle *Bundle
	if action != "recover" {
		target, err = nativeTarget()
		if err != nil {
			return err
		}
		if action == "rollback" {
			if !imageSupports(state.Previous, target) || !operationalRollbackTarget(state.Previous) {
				return ErrActivation
			}
		} else {
			bundle, err = verifyNativeInputs(paths, target, state.Floor, true)
			if err != nil {
				return err
			}
		}
	}
	installer, err := lockNative(installationDirectory + "/.update.lock")
	if err != nil {
		return err
	}
	defer installer.Close()
	supervisor, err := lockNative(runtimeDirectory + "/.supervisor.lock")
	if err != nil {
		return err
	}
	defer supervisor.Close()
	runtime, err := lockNative(runtimeDirectory + "/.noc.lock")
	if err != nil {
		return err
	}
	defer runtime.Close()
	if action == "recover" {
		return RecoverInstallation(storage)
	}
	state, err = storage.Load()
	if err != nil {
		return err
	}
	if action == "rollback" {
		if !imageSupports(state.Previous, target) || !operationalRollbackTarget(state.Previous) {
			return ErrActivation
		}
		return RollbackInstallation(storage)
	}
	return ApplyInstallation(storage, bundle, action)
}

func verifyNativeInputs(paths InputPaths, target Target, floor uint64, requireApproval bool) (*Bundle, error) {
	manifest, _, err := readProtected(paths.Manifest, MaxManifestBytes)
	if err != nil {
		return nil, ErrRelease
	}
	signature, _, err := readProtected(paths.Signature, 64)
	if err != nil {
		return nil, ErrRelease
	}
	key, err := ReleasePublicKey()
	if err != nil {
		return nil, err
	}
	release, err := Verify(manifest, signature, key, target, floor, time.Now().UTC())
	if err != nil || requireApproval && !activationAuthorized(nativeStorage{}, release.Metadata()) {
		return nil, ErrRelease
	}
	payload, _, err := readProtected(paths.Payload, MaxPayloadBytes+65536)
	if err != nil {
		return nil, ErrRelease
	}
	bundle, err := release.VerifyPayload(bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	return bundle, nil
}
