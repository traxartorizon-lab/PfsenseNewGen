//go:build freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/labpf"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
)

const (
	installDir = "/usr/local/share/pfsense-ligth-lab"
	helperPath = installDir + "/pfenforce"
	ifconfig   = "/sbin/ifconfig"
)

var tapName = regexp.MustCompile(`^tap[0-9]{1,4}$`)

func trustedPath(path string, regular bool) (os.FileInfo, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("unsafe_installation")
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	current := "/"
	for i := -1; i < len(parts); i++ {
		if i >= 0 {
			current = filepath.Join(current, parts[i])
		}
		info, err := os.Lstat(current)
		if err != nil {
			return nil, errors.New("unsafe_installation")
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("unsafe_installation")
		}
		if i == len(parts)-1 {
			if regular && !info.Mode().IsRegular() || !regular && !info.IsDir() {
				return nil, errors.New("unsafe_installation")
			}
			return info, nil
		}
		if !info.IsDir() {
			return nil, errors.New("unsafe_installation")
		}
	}
	return nil, errors.New("unsafe_installation")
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
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		return nil, errors.New("invalid_lab_resource")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("invalid_lab_resource")
	}
	return data, nil
}

func command(parent context.Context, path string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin", "LANG=C", "GOMEMLIMIT=64MiB"}
	cmd.Dir = "/"
	var out, stderr boundedBuffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	err := cmd.Run()
	if ctx.Err() != nil || out.overflow || stderr.overflow {
		return out.data.Bytes(), errors.New("lab_command_limit")
	}
	return out.data.Bytes(), err
}

type labNetwork struct {
	ctx                context.Context
	iface              string
	index              int
	mac                net.HardwareAddr
	fd                 int
	device             syscall.Stat_t
	creationUnresolved bool
	tapUserOpen        *uint32
	adapter            *labpf.Adapter
}

func (s *labNetwork) ownsInterface() bool {
	if !tapName.MatchString(s.iface) || s.index <= 0 || len(s.mac) != 6 {
		return false
	}
	i, err := net.InterfaceByName(s.iface)
	return err == nil && i.Index == s.index && i.HardwareAddr.String() == s.mac.String()
}
func (s *labNetwork) ownsDevice() bool {
	if s.fd < 0 {
		return false
	}
	var stat syscall.Stat_t
	return syscall.Fstat(s.fd, &stat) == nil && stat.Dev == s.device.Dev && stat.Ino == s.device.Ino && stat.Rdev == s.device.Rdev && stat.Mode&syscall.S_IFMT == syscall.S_IFCHR && stat.Uid == 0 && stat.Gid == 0 && stat.Mode&07777 == 0600
}

func (s *labNetwork) cleanup() error {
	var failures []error
	if s.creationUnresolved {
		failures = append(failures, errors.New("creation_unresolved"))
	}
	if s.adapter != nil {
		if err := s.adapter.Cleanup(); err != nil {
			failures = append(failures, fmt.Errorf("adapter_cleanup: %w", err))
		}
	}
	if s.fd >= 0 {
		if syscall.Close(s.fd) != nil {
			failures = append(failures, errors.New("device_close"))
		}
		s.fd = -1
	}
	if s.iface != "" {
		if !s.ownsInterface() {
			failures = append(failures, errors.New("interface_identity"))
		} else if _, err := command(context.Background(), ifconfig, s.iface, "destroy"); err != nil {
			failures = append(failures, errors.New("interface_destroy"))
		}
	}
	if s.adapter != nil {
		if err := s.adapter.VerifyUnchangedMain(); err != nil {
			failures = append(failures, fmt.Errorf("main_verify: %w", err))
		}
	}
	if len(failures) != 0 {
		return fmt.Errorf("lab_cleanup_failed: %w", errors.Join(failures...))
	}
	return nil
}

func checkAddressConflicts() error {
	interfaces, err := net.Interfaces()
	if err != nil {
		return errors.New("interface_preflight_failed")
	}
	var addresses []string
	for _, iface := range interfaces {
		addrs, err := iface.Addrs()
		if err != nil {
			return errors.New("interface_preflight_failed")
		}
		for _, a := range addrs {
			addresses = append(addresses, a.String())
		}
	}
	if prefixConflict(addresses) {
		return errors.New("lab_prefix_already_present")
	}
	return nil
}

func (s *labNetwork) setup() error {
	if err := checkAddressConflicts(); err != nil {
		return err
	}
	forwarding, err := syscall.SysctlUint32("net.inet.ip.forwarding")
	if err != nil || forwarding != 1 {
		return errors.New("ip_forwarding_required")
	}
	userOpen, openErr := syscall.SysctlUint32("net.link.tap.user_open")
	if openErr == nil && userOpen > 1 || openErr != nil && !errors.Is(openErr, syscall.ENOENT) {
		return errors.New("unexpected_tap_user_open_setting")
	}
	if openErr == nil {
		s.tapUserOpen = &userOpen
	}
	s.creationUnresolved = true
	data, err := command(s.ctx, ifconfig, "tap", "create")
	name := strings.TrimSpace(string(data))
	if err != nil || !tapName.MatchString(name) {
		return errors.New("tap_create_failed")
	}
	s.iface = name
	iface, err := net.InterfaceByName(name)
	if err != nil || iface.Index <= 0 || len(iface.HardwareAddr) != 6 {
		return errors.New("tap_identity_failed")
	}
	s.index, s.mac = iface.Index, append(net.HardwareAddr(nil), iface.HardwareAddr...)
	s.creationUnresolved = false
	if _, err := trustedPath("/dev", false); err != nil {
		return err
	}
	path := "/dev/" + name
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&(os.ModeDevice|os.ModeCharDevice) != (os.ModeDevice|os.ModeCharDevice) || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("unsafe_tap_device")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !initialTapDeviceAllowed(stat.Uid, info.Mode()) {
		return errors.New("unsafe_tap_device")
	}
	s.fd, err = syscall.Open(path, syscall.O_RDWR|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_EXCL, 0)
	if err != nil {
		s.fd = -1
		return errors.New("tap_open_failed")
	}
	var initial syscall.Stat_t
	if syscall.Fstat(s.fd, &initial) != nil || initial.Dev != stat.Dev || initial.Ino != stat.Ino || initial.Rdev != stat.Rdev || initial.Uid != stat.Uid || initial.Gid != stat.Gid || initial.Mode != stat.Mode {
		return errors.New("tap_identity_failed")
	}
	if syscall.Fchown(s.fd, 0, 0) != nil || syscall.Fchmod(s.fd, 0600) != nil || syscall.Fstat(s.fd, &s.device) != nil || s.device.Dev != initial.Dev || s.device.Ino != initial.Ino || s.device.Rdev != initial.Rdev || !s.ownsDevice() {
		return errors.New("tap_root_claim_failed")
	}
	if _, err := command(s.ctx, ifconfig, name, "inet", labpf.HostIP+"/24", "up"); err != nil {
		return errors.New("host_address_setup_failed")
	}
	return nil
}

func waitFD(ctx context.Context, fd int, write bool, deadline time.Time) error {
	var check syscall.FdSet
	if fd < 0 || fd >= len(check.X__fds_bits)*strconv.IntSize {
		return errors.New("tap_fd_limit")
	}
	for {
		if ctx.Err() != nil {
			return errors.New("lab_interrupted")
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return context.DeadlineExceeded
		}
		if remaining > 50*time.Millisecond {
			remaining = 50 * time.Millisecond
		}
		var set syscall.FdSet
		set.X__fds_bits[fd/strconv.IntSize] |= 1 << uint(fd%strconv.IntSize)
		tv := syscall.NsecToTimeval(remaining.Nanoseconds())
		var err error
		if write {
			err = syscall.Select(fd+1, nil, &set, nil, &tv)
		} else {
			err = syscall.Select(fd+1, &set, nil, nil, &tv)
		}
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return errors.New("tap_poll_failed")
		}
		if set.X__fds_bits[fd/strconv.IntSize]&(1<<uint(fd%strconv.IntSize)) != 0 {
			return nil
		}
	}
}

func (s *labNetwork) writeFrame(frame []byte, deadline time.Time) error {
	if len(frame) < 14 || len(frame) > 2048 || !s.ownsDevice() {
		return errors.New("tap_write_scope_failed")
	}
	for {
		if err := waitFD(s.ctx, s.fd, true, deadline); err != nil {
			return err
		}
		n, err := syscall.Write(s.fd, frame)
		if err == syscall.EAGAIN || err == syscall.EINTR {
			continue
		}
		if err != nil || n != len(frame) {
			return errors.New("tap_write_failed")
		}
		return nil
	}
}

func (s *labNetwork) probe(source byte, upload bool, wantPass bool) error {
	if !s.ownsInterface() || !s.ownsDevice() || upload && source != 10 {
		return errors.New("network_identity_changed")
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return errors.New("random_unavailable")
	}
	var request []byte
	var err error
	if upload {
		request, err = uploadRequest(s.mac, nonce)
	} else {
		request, err = echoRequest(s.mac, source, nonce)
	}
	if err != nil {
		return err
	}
	deadline := time.Now().Add(time.Second)
	if err := s.writeFrame(request, deadline); err != nil {
		return errors.New("tap_request_failed")
	}
	var frame [2048]byte
	for frames := 0; frames < 128; frames++ {
		if err := waitFD(s.ctx, s.fd, false, deadline); err != nil {
			if errors.Is(err, context.DeadlineExceeded) && !wantPass {
				return nil
			}
			return errors.New("unexpected_packet_result")
		}
		n, err := syscall.Read(s.fd, frame[:])
		if err == syscall.EAGAIN || err == syscall.EINTR {
			frames--
			continue
		}
		if err != nil || n < 14 {
			return errors.New("tap_read_failed")
		}
		packet := frame[:n]
		if response := arpResponse(packet, s.mac); response != nil {
			if err := s.writeFrame(response, deadline); err != nil {
				return errors.New("tap_arp_response_failed")
			}
			continue
		}
		matched := isEchoReply(packet, s.mac, source, nonce)
		if upload {
			matched = isUploadForwarded(packet, s.mac, nonce)
		}
		if matched {
			if wantPass {
				return nil
			}
			return errors.New("unexpected_packet_result")
		}
	}
	return errors.New("tap_frame_limit")
}

func actionBlock(blocks []policy.Block, action string) (policy.Block, error) {
	for _, b := range blocks {
		if b.Action == action {
			return b, nil
		}
	}
	return policy.Block{}, errors.New("lab_intent_missing")
}
func (s *labNetwork) apply(blocks []policy.Block, now time.Time) error {
	for _, b := range blocks {
		if err := s.adapter.Apply(b, now); err != nil {
			return fmt.Errorf("lab_pf_apply_failed: %w", err)
		}
	}
	return nil
}
func (s *labNetwork) release(pipeline *nativePipeline, b policy.Block) error {
	released, err := pipeline.engine.Release(b.Action, b.IP, b.Revision, time.Now().UTC())
	if err != nil || !released {
		return errors.New("native_manual_release_failed")
	}
	if err := s.adapter.Release(b.Action, b.Revision); err != nil {
		return errors.New("lab_pf_manual_release_failed")
	}
	return nil
}

func runLab() (result proof, err error) {
	result = proof{Status: "failed", LabOnly: true, SyntheticObservations: true, SyntheticAnalyzer: true, AnalysisBackend: "fixture", Transport: "tap", LeaseSeconds: 10}
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return result, errors.New("root_required")
	}
	self, selfErr := os.Executable()
	if selfErr != nil || self != helperPath {
		return result, errors.New("fixed_installation_required")
	}
	for _, path := range []string{helperPath, installDir + "/agent", installDir + "/policy.json", installDir + "/eveconf.json", installDir + "/eve.jsonl", ifconfig} {
		info, checkErr := trustedPath(path, true)
		if checkErr != nil || strings.HasPrefix(path, installDir+"/") && info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
			return result, errors.New("unsafe_installation")
		}
	}
	policyData, err := readTrusted(installDir+"/policy.json", 65536)
	if err != nil {
		return result, err
	}
	rulesData, err := readTrusted(installDir+"/eveconf.json", 65536)
	if err != nil {
		return result, err
	}
	fixture, err := readTrusted(installDir+"/eve.jsonl", 8*1024*1024)
	if err != nil {
		return result, err
	}
	pipeline, err := newPipeline(policyData, rulesData, fixture)
	if err != nil {
		return result, err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	s := &labNetwork{ctx: ctx, fd: -1}
	defer func() {
		if cleanupErr := s.cleanup(); cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
			result.CleanupCompleted = false
		} else {
			result.CleanupCompleted = true
		}
	}()
	if setupErr := s.setup(); setupErr != nil {
		result.TAPUserOpen = s.tapUserOpen
		return result, setupErr
	}
	result.TAPUserOpen = s.tapUserOpen
	result.IsolatedVirtualInterface = true
	s.adapter, err = labpf.New(s.iface)
	if err != nil {
		return result, fmt.Errorf("lab_pf_preflight_failed: %w", err)
	}
	if err := s.adapter.Install(); err != nil {
		return result, fmt.Errorf("lab_pf_install_failed: %w", err)
	}
	if err := s.probe(9, false, true); err != nil {
		return result, err
	}
	if err := s.probe(10, false, true); err != nil {
		return result, err
	}
	if err := s.probe(10, true, true); err != nil {
		return result, err
	}
	result.ActualPackets, result.BaselinePassed, result.UploadForwardingVerified = true, true, true
	blocks, err := pipeline.observe(0, time.Now().UTC())
	if err != nil {
		return result, err
	}
	result.NativeIntents = len(blocks)
	source, err := actionBlock(blocks, "block_source")
	if err != nil {
		return result, err
	}
	destination, err := actionBlock(blocks, "block_destination")
	if err != nil {
		return result, err
	}
	if err := s.apply([]policy.Block{source}, time.Now().UTC()); err != nil {
		return result, err
	}
	if err := s.probe(9, false, false); err != nil {
		return result, err
	}
	if err := s.probe(10, false, true); err != nil {
		return result, err
	}
	if err := s.probe(10, true, true); err != nil {
		return result, err
	}
	result.IngressBlocked = true
	if err := s.apply([]policy.Block{destination}, time.Now().UTC()); err != nil {
		return result, err
	}
	if err := s.release(pipeline, source); err != nil {
		return result, err
	}
	if err := s.probe(10, true, false); err != nil {
		return result, err
	}
	if err := s.probe(10, false, true); err != nil {
		return result, err
	}
	result.EgressBlocked, result.PartialReleaseVerified = true, true
	result.LocalPreventionBlocked, result.ControlUnaffected = true, true
	if err := s.release(pipeline, destination); err != nil {
		return result, err
	}
	if err := s.probe(9, false, true); err != nil {
		return result, err
	}
	if err := s.probe(10, false, true); err != nil {
		return result, err
	}
	if err := s.probe(10, true, true); err != nil {
		return result, err
	}
	result.ManualReleaseRestored = true
	fresh, err := pipeline.analyzeFixture(ctx, time.Now().UTC())
	if err != nil {
		return result, err
	}
	result.RestrictedAnalysisValidated = true
	for _, b := range fresh {
		if b.Revision <= blocks[0].Revision {
			return result, errors.New("native_revision_not_fresh")
		}
	}
	started := time.Now().UTC()
	if err := s.apply(fresh, started); err != nil {
		return result, err
	}
	if err := s.probe(9, false, false); err != nil {
		return result, err
	}
	if err := s.probe(10, true, false); err != nil {
		return result, err
	}
	if err := s.probe(10, false, true); err != nil {
		return result, err
	}
	result.FreshRevisionBlocked = true
	delay := time.Until(started.Add(10*time.Second + 100*time.Millisecond))
	if delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return result, errors.New("lab_interrupted")
		}
	}
	if err := s.adapter.Expire(time.Now().UTC()); err != nil {
		return result, errors.New("lab_pf_expiry_failed")
	}
	if err := s.probe(9, false, true); err != nil {
		return result, err
	}
	if err := s.probe(10, false, true); err != nil {
		return result, err
	}
	if err := s.probe(10, true, true); err != nil {
		return result, err
	}
	result.TTLRestored = true
	if err := s.adapter.VerifyUnchangedMain(); err != nil {
		return result, errors.New("main_rules_changed")
	}
	result.MainRulesUnchanged = true
	result.Status = "passed"
	return result, nil
}
