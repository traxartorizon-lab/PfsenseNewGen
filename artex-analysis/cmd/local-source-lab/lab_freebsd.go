//go:build freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/localinput"
)

const (
	installDir    = "/usr/local/share/pfsense-ligth-lab"
	agentPath     = installDir + "/agent"
	helperPath    = installDir + "/localcheck"
	policyFixture = installDir + "/policy.json"
	rulesFixture  = installDir + "/eveconf.json"
	eveFixture    = installDir + "/eve.jsonl"
	etcDir        = "/usr/local/etc"
)

type ownedFile struct {
	path string
	info os.FileInfo
}

type labFiles struct {
	files      []*ownedFile
	workDir    string
	workInfo   os.FileInfo
	configDir  string
	configInfo os.FileInfo
}

func trusted(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0 && info.Mode().Perm()&0022 == 0 && info.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0
}

// Check every component: a trusted final inode beneath a writable directory
// would still permit replacement. Lstat never accepts a path component symlink.
func trustedPath(path string, regular bool) (os.FileInfo, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("unsafe_lab_path")
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	current := "/"
	for i := -1; i < len(parts); i++ {
		if i >= 0 {
			current = filepath.Join(current, parts[i])
		}
		info, err := os.Lstat(current)
		if err != nil || !trusted(info) {
			return nil, errors.New("untrusted_lab_installation")
		}
		if i == len(parts)-1 {
			if regular && !info.Mode().IsRegular() || !regular && !info.IsDir() {
				return nil, errors.New("untrusted_lab_installation")
			}
			return info, nil
		}
		if !info.IsDir() {
			return nil, errors.New("untrusted_lab_installation")
		}
	}
	return nil, errors.New("unsafe_lab_path")
}

func readTrusted(path string, limit int64) ([]byte, error) {
	info, err := trustedPath(path, true)
	if err != nil || info.Size() > limit {
		return nil, errors.New("invalid_lab_resource")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("invalid_lab_resource")
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(info, opened) || !trusted(opened) || !opened.Mode().IsRegular() {
		return nil, errors.New("invalid_lab_resource")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("invalid_lab_resource")
	}
	return data, nil
}

func (s *labFiles) create(path string, data []byte) (*ownedFile, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, errors.New("lab_file_create_failed")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !trusted(info) || !info.Mode().IsRegular() {
		return nil, errors.New("lab_file_create_failed")
	}
	entry := &ownedFile{path, info}
	s.files = append(s.files, entry)
	if _, err := f.Write(data); err != nil {
		return nil, errors.New("lab_file_write_failed")
	}
	if f.Chmod(0444) != nil || f.Close() != nil {
		return nil, errors.New("lab_file_write_failed")
	}
	return entry, nil
}

func removeOwned(entry *ownedFile) error {
	if entry.info == nil {
		return nil
	}
	info, err := os.Lstat(entry.path)
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(info, entry.info) {
		return errors.New("lab_cleanup_failed")
	}
	if os.Remove(entry.path) != nil {
		return errors.New("lab_cleanup_failed")
	}
	entry.info = nil
	return nil
}

func removeDirectory(path string, original os.FileInfo) error {
	if original == nil {
		return nil
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || !os.SameFile(original, info) || !trusted(info) || os.Remove(path) != nil {
		return errors.New("lab_cleanup_failed")
	}
	return nil
}

// Deliberately no RemoveAll: unexpected entries or replacements stop cleanup.
func (s *labFiles) cleanup() error {
	var failed bool
	for i := len(s.files) - 1; i >= 0; i-- {
		failed = removeOwned(s.files[i]) != nil || failed
	}
	failed = removeDirectory(s.workDir, s.workInfo) != nil || failed
	failed = removeDirectory(s.configDir, s.configInfo) != nil || failed
	if failed {
		return errors.New("lab_cleanup_failed")
	}
	return nil
}

func agentRun(extra ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	args := append([]string{"-local-source", "-compact"}, extra...)
	cmd := exec.CommandContext(ctx, agentPath, args...)
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin", "GOMEMLIMIT=64MiB"}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{65534}, NoSetGroups: false}}
	var stdout, stderr boundedBuffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ctx.Err() != nil || stdout.overflow || stderr.overflow {
		return nil, errors.New("agent_run_limit")
	}
	return stdout.Bytes(), err
}

func expectRejected(extra ...string) error {
	output, err := agentRun(extra...)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() <= 0 || len(bytes.TrimSpace(output)) != 0 {
		return errors.New("unsafe_input_not_rejected")
	}
	return nil
}

func testSymlink(s *labFiles, entry *ownedFile, original []byte) error {
	if err := removeOwned(entry); err != nil {
		return err
	}
	if os.Symlink(eveFixture, entry.path) != nil {
		return errors.New("lab_symlink_create_failed")
	}
	testErr := expectRejected()
	// This is the explicit reversal of the link created above. General cleanup
	// removes only remembered regular files and the unique, empty directories.
	info, err := os.Lstat(entry.path)
	target, linkErr := os.Readlink(entry.path)
	if err != nil || linkErr != nil || info.Mode()&os.ModeSymlink == 0 || target != eveFixture || os.Remove(entry.path) != nil {
		return errors.New("lab_symlink_restore_failed")
	}
	if _, err := s.create(entry.path, original); err != nil {
		return err
	}
	return testErr
}

func runLab() (result proof, err error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return proof{}, errors.New("root_required")
	}
	self, selfErr := os.Executable()
	if selfErr != nil || self != helperPath {
		return proof{}, errors.New("fixed_installation_required")
	}
	for _, path := range []string{helperPath, agentPath, policyFixture, rulesFixture, eveFixture} {
		info, checkErr := trustedPath(path, true)
		if checkErr != nil || (path == agentPath || path == helperPath) && info.Mode().Perm()&0001 == 0 {
			return proof{}, errors.New("untrusted_lab_installation")
		}
	}
	if _, checkErr := trustedPath(etcDir, false); checkErr != nil {
		return proof{}, checkErr
	}
	// An existing config, including a dangling symlink, is never overwritten.
	if _, statErr := os.Lstat(localinput.DefaultConfigPath); !os.IsNotExist(statErr) {
		return proof{}, errors.New("existing_local_config")
	}
	s := &labFiles{}
	defer func() {
		if cleanupErr := s.cleanup(); cleanupErr != nil {
			err = cleanupErr
		}
	}()
	configDir := filepath.Dir(localinput.DefaultConfigPath)
	if os.Mkdir(configDir, 0755) == nil {
		s.configDir = configDir
		s.configInfo, err = os.Lstat(configDir)
		if err != nil || os.Chmod(configDir, 0755) != nil {
			return proof{}, errors.New("lab_directory_create_failed")
		}
	}
	dirInfo, checkErr := trustedPath(configDir, false)
	if checkErr != nil || dirInfo.Mode().Perm() != 0755 {
		return proof{}, errors.New("unsafe_config_directory")
	}
	s.workDir, err = os.MkdirTemp(etcDir, "pfsense-ligth-local-lab-")
	if err != nil {
		return proof{}, errors.New("lab_directory_create_failed")
	}
	s.workInfo, err = os.Lstat(s.workDir)
	if err != nil || os.Chmod(s.workDir, 0700) != nil {
		return proof{}, errors.New("lab_directory_create_failed")
	}
	policyData, err := readTrusted(policyFixture, 65536)
	if err != nil {
		return proof{}, err
	}
	rulesData, err := readTrusted(rulesFixture, 128*1024)
	if err != nil {
		return proof{}, err
	}
	fixture, err := readTrusted(eveFixture, 8*1024*1024)
	if err != nil {
		return proof{}, err
	}
	line, readErr := bufio.NewReaderSize(bytes.NewReader(fixture), 32769).ReadSlice('\n')
	if readErr != nil && readErr != io.EOF {
		return proof{}, errors.New("invalid_lab_fixture")
	}
	eveData, err := freshRecord(line, time.Now().UTC())
	if err != nil {
		return proof{}, err
	}
	policyPath, rulesPath, evePath := filepath.Join(s.workDir, "policy.json"), filepath.Join(s.workDir, "rules.json"), filepath.Join(s.workDir, "eve.jsonl")
	if _, err := s.create(policyPath, policyData); err != nil {
		return proof{}, err
	}
	if _, err := s.create(rulesPath, rulesData); err != nil {
		return proof{}, err
	}
	eveFile, err := s.create(evePath, eveData)
	if err != nil {
		return proof{}, err
	}
	if os.Chmod(s.workDir, 0755) != nil {
		return proof{}, errors.New("lab_directory_create_failed")
	}
	cfgData, err := json.Marshal(localinput.Config{SchemaVersion: 1, Purpose: "synthetic_lab", PolicyPath: policyPath, RulesPath: rulesPath, EVEPath: evePath, CollectorID: "suricata-lab", InterfaceID: "wan"})
	if err != nil {
		return proof{}, errors.New("lab_config_encode_failed")
	}
	if _, err := s.create(localinput.DefaultConfigPath, cfgData); err != nil {
		return proof{}, err
	}
	output, runErr := agentRun()
	if runErr != nil {
		return proof{}, errors.New("trusted_local_read_failed")
	}
	if err := validateSummary(output); err != nil {
		return proof{}, err
	}
	if os.Chmod(evePath, 0666) != nil {
		return proof{}, errors.New("lab_permission_change_failed")
	}
	writableErr := expectRejected()
	if os.Chmod(evePath, 0444) != nil {
		return proof{}, errors.New("lab_permission_restore_failed")
	}
	if writableErr != nil {
		return proof{}, writableErr
	}
	if err := testSymlink(s, eveFile, eveData); err != nil {
		return proof{}, err
	}
	for _, flag := range []string{"-collector", "-sensor-boot", "-interface"} {
		if err := expectRejected(flag, "lab-override"); err != nil {
			return proof{}, err
		}
	}
	return proof{Status: "passed", Purpose: "synthetic_lab", Checks: 6, Records: 1, Rejected: 0, ActiveBlocks: 2, EffectiveUID: 65534, TrustedLocalReadAccepted: true, WritableLogRejected: true, SymlinkLogRejected: true, CLIIdentityFlagsRejected: 3, ProvenanceVerified: true, ProvenanceKind: "local_unix_mode_snapshot", SensorBootAuthenticated: false, AnalysisStatus: "disabled"}, nil
}
