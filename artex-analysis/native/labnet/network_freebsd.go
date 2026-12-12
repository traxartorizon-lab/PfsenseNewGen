//go:build freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package labnet

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const ifconfig = "/sbin/ifconfig"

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

type Network struct {
	initialized        bool
	started            bool
	closed             bool
	ctx                context.Context
	iface              string
	index              int
	mac                net.HardwareAddr
	fd                 int
	device             syscall.Stat_t
	creationUnresolved bool
	tapUserOpen        *uint32
}

func (s *Network) ownsInterface() bool {
	if !tapName.MatchString(s.iface) || s.index <= 0 || len(s.mac) != 6 {
		return false
	}
	i, err := net.InterfaceByName(s.iface)
	return err == nil && i.Index == s.index && i.HardwareAddr.String() == s.mac.String()
}
func (s *Network) ownsDevice() bool {
	if s.fd < 0 {
		return false
	}
	var stat syscall.Stat_t
	return syscall.Fstat(s.fd, &stat) == nil && stat.Dev == s.device.Dev && stat.Ino == s.device.Ino && stat.Rdev == s.device.Rdev && stat.Mode&syscall.S_IFMT == syscall.S_IFCHR && stat.Uid == 0 && stat.Gid == 0 && stat.Mode&07777 == 0600
}

// New performs no I/O. Defer Cleanup before calling Setup. Lifecycle and probe
// calls must be serialized; this fixed LAB owns one TAP descriptor.
func New(ctx context.Context) *Network {
	if ctx == nil {
		ctx = context.Background()
	}
	return &Network{ctx: ctx, fd: -1, initialized: true}
}
func (s *Network) Interface() string {
	if s == nil {
		return ""
	}
	return s.iface
}
func (s *Network) UserOpen() *uint32 {
	if s == nil || s.tapUserOpen == nil {
		return nil
	}
	value := *s.tapUserOpen
	return &value
}

// Cleanup removes only the captured descriptor and TAP interface, never PF.
func (s *Network) Cleanup() error {
	if s == nil || !s.initialized {
		return errors.New("invalid_lab_network_lifecycle")
	}
	if s.closed {
		return nil
	}
	var failures []error
	if s.creationUnresolved {
		failures = append(failures, errors.New("creation_unresolved"))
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
		} else {
			s.iface = ""
		}
	}
	if len(failures) != 0 {
		return fmt.Errorf("lab_network_cleanup_failed: %w", errors.Join(failures...))
	}
	s.closed = true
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

func (s *Network) Setup() error {
	return s.setup(hostAddress + "/24")
}

// setup also serves the fixed, two-TAP extended LAB topology. No caller can
// select an arbitrary address or a default route.
func (s *Network) setup(address string) error {
	if address != hostAddress+"/24" && address != "192.0.2.1/24" && address != "198.51.100.1/24" {
		return errors.New("invalid_lab_address")
	}
	if s == nil || !s.initialized || s.started || s.closed {
		return errors.New("invalid_lab_network_lifecycle")
	}
	s.started = true
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return errors.New("root_required")
	}
	if _, err := trustedPath(ifconfig, true); err != nil {
		return err
	}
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
	if _, err := command(s.ctx, ifconfig, name, "inet", address, "up"); err != nil {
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

func (s *Network) writeFrame(frame []byte, deadline time.Time) error {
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

func (s *Network) MetadataProbes() error {
	if s == nil || !s.initialized || s.closed || !s.ownsInterface() || !s.ownsDevice() {
		return errors.New("invalid_lab_network_identity")
	}
	deadline := time.Now().Add(time.Second)
	for i := 0; i < 12; i++ {
		frame, err := metadataProbe(s.mac, i)
		if err != nil {
			return err
		}
		if err = s.writeFrame(frame, deadline); err != nil {
			return err
		}
	}
	return nil
}

func (s *Network) Probe(source byte, upload bool, wantPass bool) error {
	if s == nil || !s.initialized || s.closed {
		return errors.New("invalid_lab_network_lifecycle")
	}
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
