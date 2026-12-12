// SPDX-License-Identifier: AGPL-3.0-only
package labnet

import (
	"bytes"
	"encoding/binary"
	"errors"
)

const extendedTCPPort = 45090

var extendedLAN4 = [4]byte{192, 0, 2, 1}
var extendedWAN4 = [4]byte{198, 51, 100, 1}
var extendedRemote4 = [4]byte{198, 51, 100, 9}
var extendedGateway6 = [16]byte{0x20, 0x01, 0x0d, 0xb8, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}

func extendedSource4(source byte) ([4]byte, bool) {
	return [4]byte{192, 0, 2, source}, source == 10 || source == 11
}

func extendedSource6(source byte) ([16]byte, bool) {
	ip := extendedGateway6
	switch source {
	case 10:
		ip[15] = 0x10
	case 11:
		ip[15] = 0x11
	default:
		return [16]byte{}, false
	}
	return ip, true
}

func extendedTransportChecksum(src, dst, payload []byte, protocol byte) uint16 {
	pseudo := make([]byte, 0, 40+len(payload))
	pseudo = append(pseudo, src...)
	pseudo = append(pseudo, dst...)
	if len(src) == 4 {
		pseudo = append(pseudo, 0, protocol, byte(len(payload)>>8), byte(len(payload)))
	} else {
		pseudo = append(pseudo, byte(len(payload)>>24), byte(len(payload)>>16), byte(len(payload)>>8), byte(len(payload)), 0, 0, 0, protocol)
	}
	pseudo = append(pseudo, payload...)
	return checksum(pseudo)
}

func extendedTCPFrame(hostMAC []byte, src, dst [4]byte, sport, dport uint16, flags byte, seq, ack uint32, nonce [16]byte) ([]byte, error) {
	if len(hostMAC) != 6 || sport == 0 || dport == 0 {
		return nil, errors.New("invalid_extended_probe_scope")
	}
	frame := make([]byte, 60)
	copy(frame[:6], hostMAC)
	copy(frame[6:12], emulatorMAC[:])
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	ip := frame[14:34]
	ip[0], ip[6], ip[8], ip[9] = 0x45, 0x40, 64, 6
	binary.BigEndian.PutUint16(ip[2:4], 40)
	copy(ip[4:6], nonce[8:10])
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip))
	tcp := frame[34:54]
	binary.BigEndian.PutUint16(tcp[0:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12], tcp[13] = 0x50, flags
	binary.BigEndian.PutUint16(tcp[14:16], 4096)
	binary.BigEndian.PutUint16(tcp[16:18], extendedTransportChecksum(src[:], dst[:], tcp, 6))
	return frame, nil
}

// The nonce's sequence and IP ID bind this fixed SYN to the current attempt.
// This proves a TCP/NAT path, not an established application connection.
func extendedTCPSYN(hostMAC []byte, source byte, sourcePort uint16, nonce [16]byte) ([]byte, error) {
	src, ok := extendedSource4(source)
	if !ok || sourcePort < 49152 {
		return nil, errors.New("invalid_extended_probe_scope")
	}
	return extendedTCPFrame(hostMAC, src, extendedRemote4, sourcePort, extendedTCPPort, 0x02, binary.BigEndian.Uint32(nonce[:4]), 0, nonce)
}

func extendedTCPSYNACK(hostMAC []byte, natPort uint16, nonce [16]byte) ([]byte, error) {
	return extendedTCPFrame(hostMAC, extendedRemote4, extendedWAN4, extendedTCPPort, natPort, 0x12,
		binary.BigEndian.Uint32(nonce[4:8]), binary.BigEndian.Uint32(nonce[:4])+1, nonce)
}

func extendedForwardedTCP(frame, hostMAC []byte, src, dst [4]byte, flags byte, seq, ack uint32, nonce [16]byte) []byte {
	if len(frame) < 54 || len(frame) > 2048 || len(hostMAC) != 6 || !bytes.Equal(frame[:6], emulatorMAC[:]) || !bytes.Equal(frame[6:12], hostMAC) || binary.BigEndian.Uint16(frame[12:14]) != 0x0800 {
		return nil
	}
	ip := frame[14:34]
	if ip[0] != 0x45 || binary.BigEndian.Uint16(ip[2:4]) != 40 || binary.BigEndian.Uint16(ip[6:8])&0xbfff != 0 || ip[8] != 63 || ip[9] != 6 || checksum(ip) != 0 || !bytes.Equal(ip[4:6], nonce[8:10]) || !bytes.Equal(ip[12:16], src[:]) || !bytes.Equal(ip[16:20], dst[:]) {
		return nil
	}
	tcp := frame[34:54]
	if tcp[12] != 0x50 || tcp[13] != flags || binary.BigEndian.Uint32(tcp[4:8]) != seq || binary.BigEndian.Uint32(tcp[8:12]) != ack || binary.BigEndian.Uint16(tcp[18:20]) != 0 || extendedTransportChecksum(src[:], dst[:], tcp, 6) != 0 {
		return nil
	}
	return tcp
}

// Accept only the fixed remote and translated WAN address. Return the actual
// NAT port so a reverse probe cannot accidentally target another connection.
func extendedTCPNAT(frame, hostMAC []byte, sourcePort uint16, nonce [16]byte) (uint16, bool) {
	if sourcePort < 49152 {
		return 0, false
	}
	tcp := extendedForwardedTCP(frame, hostMAC, extendedWAN4, extendedRemote4, 0x02, binary.BigEndian.Uint32(nonce[:4]), 0, nonce)
	if tcp == nil || binary.BigEndian.Uint16(tcp[2:4]) != extendedTCPPort || binary.BigEndian.Uint16(tcp[:2]) == 0 {
		return 0, false
	}
	return binary.BigEndian.Uint16(tcp[:2]), true
}

func extendedTCPDeNAT(frame, hostMAC []byte, source byte, sourcePort uint16, nonce [16]byte) bool {
	dst, ok := extendedSource4(source)
	if !ok || sourcePort < 49152 {
		return false
	}
	tcp := extendedForwardedTCP(frame, hostMAC, extendedRemote4, dst, 0x12, binary.BigEndian.Uint32(nonce[4:8]), binary.BigEndian.Uint32(nonce[:4])+1, nonce)
	return tcp != nil && binary.BigEndian.Uint16(tcp[:2]) == extendedTCPPort && binary.BigEndian.Uint16(tcp[2:4]) == sourcePort
}

func extendedEcho6Request(hostMAC []byte, source byte, nonce [16]byte) ([]byte, error) {
	src, ok := extendedSource6(source)
	if len(hostMAC) != 6 || !ok {
		return nil, errors.New("invalid_extended_probe_scope")
	}
	frame := make([]byte, 14+40+24)
	copy(frame[:6], hostMAC)
	copy(frame[6:12], emulatorMAC[:])
	binary.BigEndian.PutUint16(frame[12:14], 0x86dd)
	ip := frame[14:54]
	ip[0], ip[6], ip[7] = 0x60, 58, 64
	binary.BigEndian.PutUint16(ip[4:6], 24)
	copy(ip[8:24], src[:])
	copy(ip[24:40], extendedGateway6[:])
	icmp := frame[54:]
	icmp[0] = 128
	copy(icmp[4:8], nonce[:4])
	copy(icmp[8:], nonce[:])
	binary.BigEndian.PutUint16(icmp[2:4], extendedTransportChecksum(src[:], extendedGateway6[:], icmp, 58))
	return frame, nil
}

func extendedIsEcho6Reply(frame, hostMAC []byte, source byte, nonce [16]byte) bool {
	dst, ok := extendedSource6(source)
	if !ok || len(frame) != 78 || len(hostMAC) != 6 || !bytes.Equal(frame[:6], emulatorMAC[:]) || !bytes.Equal(frame[6:12], hostMAC) || binary.BigEndian.Uint16(frame[12:14]) != 0x86dd {
		return false
	}
	ip, icmp := frame[14:54], frame[54:]
	return ip[0]>>4 == 6 && binary.BigEndian.Uint16(ip[4:6]) == 24 && ip[6] == 58 && ip[7] == 64 && bytes.Equal(ip[8:24], extendedGateway6[:]) && bytes.Equal(ip[24:40], dst[:]) && icmp[0] == 129 && icmp[1] == 0 && bytes.Equal(icmp[4:8], nonce[:4]) && bytes.Equal(icmp[8:], nonce[:]) && extendedTransportChecksum(ip[8:24], ip[24:40], icmp, 58) == 0
}

// Answer only checksum-valid NS from this TAP's gateway for the two fixed LAN
// peers. DAD, foreign senders, extension headers and noncanonical options fail.
func extendedNeighborAdvertisement(frame, hostMAC []byte) []byte {
	if len(frame) != 86 || len(hostMAC) != 6 || !bytes.Equal(frame[6:12], hostMAC) || binary.BigEndian.Uint16(frame[12:14]) != 0x86dd {
		return nil
	}
	ip, ns := frame[14:54], frame[54:]
	if ip[0]>>4 != 6 || binary.BigEndian.Uint16(ip[4:6]) != 32 || ip[6] != 58 || ip[7] != 255 || !bytes.Equal(ip[8:24], extendedGateway6[:]) || ns[0] != 135 || ns[1] != 0 || binary.BigEndian.Uint32(ns[4:8]) != 0 || ns[24] != 1 || ns[25] != 1 || !bytes.Equal(ns[26:32], hostMAC) || extendedTransportChecksum(ip[8:24], ip[24:40], ns, 58) != 0 {
		return nil
	}
	target, _ := extendedSource6(10)
	other, _ := extendedSource6(11)
	if !bytes.Equal(ns[8:24], target[:]) && !bytes.Equal(ns[8:24], other[:]) {
		return nil
	}
	copy(target[:], ns[8:24])
	multicast := [16]byte{0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0, 0, target[15]}
	multicastMAC := []byte{0x33, 0x33, 0xff, 0, 0, target[15]}
	if !(bytes.Equal(ip[24:40], multicast[:]) && bytes.Equal(frame[:6], multicastMAC)) && !(bytes.Equal(ip[24:40], target[:]) && bytes.Equal(frame[:6], emulatorMAC[:])) {
		return nil
	}
	reply := make([]byte, 86)
	copy(reply[:6], hostMAC)
	copy(reply[6:12], emulatorMAC[:])
	binary.BigEndian.PutUint16(reply[12:14], 0x86dd)
	r := reply[14:54]
	r[0], r[6], r[7] = 0x60, 58, 255
	binary.BigEndian.PutUint16(r[4:6], 32)
	copy(r[8:24], target[:])
	copy(r[24:40], extendedGateway6[:])
	na := reply[54:]
	na[0], na[4], na[24], na[25] = 136, 0x60, 2, 1
	copy(na[8:24], target[:])
	copy(na[26:32], emulatorMAC[:])
	binary.BigEndian.PutUint16(na[2:4], extendedTransportChecksum(r[8:24], r[24:40], na, 58))
	return reply
}

// Fixed per-TAP ARP scope; no caller-supplied addresses enter a reply.
func extendedARPResponse(frame, hostMAC []byte, wan bool) []byte {
	if len(frame) < 42 || len(frame) > 2048 || len(hostMAC) != 6 || binary.BigEndian.Uint16(frame[12:14]) != 0x0806 || !bytes.Equal(frame[6:12], hostMAC) {
		return nil
	}
	gateway := extendedLAN4
	peers := [2][4]byte{{192, 0, 2, 10}, {192, 0, 2, 11}}
	if wan {
		gateway = extendedWAN4
		peers = [2][4]byte{{198, 51, 100, 9}, {198, 51, 100, 10}}
	}
	a := frame[14:42]
	if binary.BigEndian.Uint16(a[:2]) != 1 || binary.BigEndian.Uint16(a[2:4]) != 0x0800 || a[4] != 6 || a[5] != 4 || binary.BigEndian.Uint16(a[6:8]) != 1 || !bytes.Equal(a[8:14], hostMAC) || !bytes.Equal(a[14:18], gateway[:]) || (!bytes.Equal(a[24:28], peers[0][:]) && !bytes.Equal(a[24:28], peers[1][:])) || (!bytes.Equal(frame[:6], []byte{255, 255, 255, 255, 255, 255}) && !bytes.Equal(frame[:6], emulatorMAC[:])) {
		return nil
	}
	reply := make([]byte, 60)
	copy(reply[:6], hostMAC)
	copy(reply[6:12], emulatorMAC[:])
	binary.BigEndian.PutUint16(reply[12:14], 0x0806)
	r := reply[14:42]
	copy(r[:8], a[:8])
	binary.BigEndian.PutUint16(r[6:8], 2)
	copy(r[8:14], emulatorMAC[:])
	copy(r[14:18], a[24:28])
	copy(r[18:24], hostMAC)
	copy(r[24:28], gateway[:])
	return reply
}
