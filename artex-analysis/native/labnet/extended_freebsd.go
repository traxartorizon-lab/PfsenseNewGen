//go:build freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package labnet

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"syscall"
	"time"
)

// Extended owns two fresh TAPs. It adds only connected documentation networks;
// it never changes forwarding sysctls, bridges or a default route.
type Extended struct {
	lan, wan *Network
	ready    bool
}

func NewExtended(ctx context.Context) *Extended { return &Extended{lan: New(ctx), wan: New(ctx)} }
func (s *Extended) LAN() string                 { return s.lan.Interface() }
func (s *Extended) WAN() string                 { return s.wan.Interface() }
func (s *Extended) Cleanup() error {
	if s == nil {
		return errors.New("invalid_extended_lab")
	}
	s.ready = false
	return errors.Join(s.wan.Cleanup(), s.lan.Cleanup())
}
func (s *Extended) Setup() error {
	if s == nil || s.ready {
		return errors.New("invalid_extended_lab")
	}
	interfaces, err := net.Interfaces()
	if err != nil {
		return err
	}
	var addresses []string
	for _, i := range interfaces {
		a, err := i.Addrs()
		if err != nil {
			return err
		}
		for _, address := range a {
			addresses = append(addresses, address.String())
		}
	}
	if extendedPrefixConflict(addresses) {
		return errors.New("extended_lab_prefix_occupied")
	}
	if err = s.lan.setup("192.0.2.1/24"); err != nil {
		return err
	}
	if err = s.wan.setup("198.51.100.1/24"); err != nil {
		return err
	}
	for _, side := range []struct {
		n  *Network
		ip string
	}{{s.lan, "2001:db8:100::1/64"}, {s.wan, "2001:db8:200::1/64"}} {
		if _, err = command(side.n.ctx, ifconfig, side.n.iface, "inet6", side.ip, "-ifdisabled"); err != nil {
			return errors.New("extended_ipv6_setup_failed")
		}
	}
	// Let normal duplicate-address detection complete without changing any
	// global IPv6/DAD setting. The following echo baseline still must pass.
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-s.lan.ctx.Done():
		return errors.New("extended_lab_interrupted")
	case <-timer.C:
	}
	if _, err = trustedPath("/sbin/route", true); err != nil {
		return err
	}
	s.ready = true
	return s.verifyRoutes()
}
func (s *Extended) verifyRoutes() error {
	if s == nil || !s.ready || !s.lan.ownsInterface() || !s.wan.ownsInterface() || !s.lan.ownsDevice() || !s.wan.ownsDevice() {
		return errors.New("extended_identity_changed")
	}
	return extendedVerifyRoutes(s.LAN(), s.WAN(), func(family, ip string) ([]byte, error) {
		return command(s.lan.ctx, "/sbin/route", "-n", "get", family, ip)
	})
}
func (s *Extended) writeFrame(n *Network, frame []byte, deadline time.Time) error {
	if err := s.verifyRoutes(); err != nil {
		return err
	}
	return n.writeFrame(frame, deadline)
}

// readUntil services only owned ARP/NDP and accepts a nonce-bound reply. A
// timeout proves denial only after the caller has established a passing control.
func (s *Extended) readUntil(n *Network, wan bool, deadline time.Time, match func([]byte) bool, want bool) error {
	var frame [2048]byte
	for count := 0; count < 128; count++ {
		if err := waitFD(n.ctx, n.fd, false, deadline); err != nil {
			if errors.Is(err, context.DeadlineExceeded) && !want {
				return nil
			}
			return errors.New("extended_probe_timeout")
		}
		length, err := syscall.Read(n.fd, frame[:])
		if err == syscall.EAGAIN || err == syscall.EINTR {
			count--
			continue
		}
		if err != nil || length < 14 {
			return errors.New("extended_tap_read_failed")
		}
		packet := frame[:length]
		reply := extendedARPResponse(packet, n.mac, wan)
		if !wan && reply == nil {
			reply = extendedNeighborAdvertisement(packet, n.mac)
		}
		if reply != nil {
			if err = s.writeFrame(n, reply, deadline); err != nil {
				return err
			}
			continue
		}
		if match(packet) {
			if want {
				return nil
			}
			return errors.New("extended_unexpected_pass")
		}
	}
	return errors.New("extended_frame_limit")
}

// TCPNAT proves only SYN translation and SYNACK reverse translation, not a
// completed TCP handshake, application upload or detection of malicious data.
func (s *Extended) TCPNAT(source byte, want bool) error {
	if source != 10 && source != 11 {
		return errors.New("invalid_extended_source")
	}
	if err := s.verifyRoutes(); err != nil {
		return err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	port := uint16(49152) + (binary.BigEndian.Uint16(nonce[14:]) % 16384)
	request, err := extendedTCPSYN(s.lan.mac, source, port, nonce)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(1500 * time.Millisecond)
	if err = s.writeFrame(s.lan, request, deadline); err != nil {
		return err
	}
	var translated uint16
	err = s.readUntil(s.wan, true, deadline, func(frame []byte) bool {
		var ok bool
		translated, ok = extendedTCPNAT(frame, s.wan.mac, port, nonce)
		return ok
	}, want)
	if err != nil || !want {
		return err
	}
	reply, err := extendedTCPSYNACK(s.wan.mac, translated, nonce)
	if err != nil {
		return err
	}
	deadline = time.Now().Add(1500 * time.Millisecond)
	if err = s.writeFrame(s.wan, reply, deadline); err != nil {
		return err
	}
	return s.readUntil(s.lan, false, deadline, func(frame []byte) bool { return extendedTCPDeNAT(frame, s.lan.mac, source, port, nonce) }, true)
}

func (s *Extended) Echo6(source byte, want bool) error {
	if err := s.verifyRoutes(); err != nil {
		return err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	request, err := extendedEcho6Request(s.lan.mac, source, nonce)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(1500 * time.Millisecond)
	if err = s.writeFrame(s.lan, request, deadline); err != nil {
		return err
	}
	return s.readUntil(s.lan, false, deadline, func(frame []byte) bool { return extendedIsEcho6Reply(frame, s.lan.mac, source, nonce) }, want)
}
