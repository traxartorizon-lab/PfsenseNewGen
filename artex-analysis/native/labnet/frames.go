// SPDX-License-Identifier: AGPL-3.0-only
package labnet

import (
	"bytes"
	"encoding/binary"
	"errors"
)

var hostIPv4 = [4]byte{203, 0, 113, 1}
var emulatorMAC = [6]byte{0x02, 0x41, 0x52, 0x54, 0x45, 0x58}

func checksum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func echoRequest(hostMAC []byte, source byte, nonce [16]byte) ([]byte, error) {
	if len(hostMAC) != 6 || (source != 9 && source != 10) {
		return nil, errors.New("invalid_probe_scope")
	}
	frame := make([]byte, 60)
	copy(frame[:6], hostMAC)
	copy(frame[6:12], emulatorMAC[:])
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	ip := frame[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 44)
	copy(ip[4:6], nonce[4:6])
	ip[6] = 0x40
	ip[8] = 64
	ip[9] = 1
	copy(ip[12:16], []byte{203, 0, 113, source})
	copy(ip[16:20], hostIPv4[:])
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip))
	icmp := frame[34:58]
	icmp[0] = 8
	copy(icmp[4:8], nonce[:4])
	copy(icmp[8:], nonce[:])
	binary.BigEndian.PutUint16(icmp[2:4], checksum(icmp))
	return frame, nil
}

func uploadRequest(hostMAC []byte, nonce [16]byte) ([]byte, error) {
	frame, err := echoRequest(hostMAC, 10, nonce)
	if err != nil {
		return nil, err
	}
	ip := frame[14:34]
	ip[19] = 9
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip))
	return frame, nil
}

// The emitted request must have traversed the real IP forwarding path: the
// nonce is unchanged, while the host rewrites Ethernet addresses and TTL.
func isUploadForwarded(frame, hostMAC []byte, nonce [16]byte) bool {
	if len(frame) < 58 || len(frame) > 2048 || len(hostMAC) != 6 || !bytes.Equal(frame[:6], emulatorMAC[:]) || !bytes.Equal(frame[6:12], hostMAC) || binary.BigEndian.Uint16(frame[12:14]) != 0x0800 {
		return false
	}
	ip := frame[14:]
	ihl := int(ip[0]&15) * 4
	if ip[0]>>4 != 4 || ihl != 20 || len(ip) < ihl+24 || int(binary.BigEndian.Uint16(ip[2:4])) != ihl+24 || ip[8] != 63 || ip[9] != 1 || binary.BigEndian.Uint16(ip[6:8])&0xbfff != 0 || checksum(ip[:ihl]) != 0 || !bytes.Equal(ip[12:16], []byte{203, 0, 113, 10}) || !bytes.Equal(ip[16:20], []byte{203, 0, 113, 9}) {
		return false
	}
	icmp := ip[ihl : ihl+24]
	return icmp[0] == 8 && icmp[1] == 0 && checksum(icmp) == 0 && bytes.Equal(icmp[4:8], nonce[:4]) && bytes.Equal(icmp[8:], nonce[:])
}

// Only a checksum-valid, unfragmented reply to this exact nonce is proof.
func isEchoReply(frame, hostMAC []byte, source byte, nonce [16]byte) bool {
	if len(frame) < 58 || len(frame) > 2048 || len(hostMAC) != 6 || (source != 9 && source != 10) || !bytes.Equal(frame[:6], emulatorMAC[:]) || !bytes.Equal(frame[6:12], hostMAC) || binary.BigEndian.Uint16(frame[12:14]) != 0x0800 {
		return false
	}
	ip := frame[14:]
	ihl := int(ip[0]&15) * 4
	if ip[0]>>4 != 4 || ihl != 20 || len(ip) < ihl+24 || int(binary.BigEndian.Uint16(ip[2:4])) != ihl+24 || ip[9] != 1 || binary.BigEndian.Uint16(ip[6:8])&0xbfff != 0 || checksum(ip[:ihl]) != 0 || !bytes.Equal(ip[12:16], hostIPv4[:]) || !bytes.Equal(ip[16:20], []byte{203, 0, 113, source}) {
		return false
	}
	icmp := ip[ihl : ihl+24]
	return icmp[0] == 0 && icmp[1] == 0 && checksum(icmp) == 0 && bytes.Equal(icmp[4:8], nonce[:4]) && bytes.Equal(icmp[8:], nonce[:])
}

// Answer only this host's ARP requests for the two fixed emulated peers.
func arpResponse(frame, hostMAC []byte) []byte {
	if len(frame) < 42 || len(frame) > 2048 || len(hostMAC) != 6 || binary.BigEndian.Uint16(frame[12:14]) != 0x0806 || !bytes.Equal(frame[6:12], hostMAC) {
		return nil
	}
	a := frame[14:42]
	if binary.BigEndian.Uint16(a[0:2]) != 1 || binary.BigEndian.Uint16(a[2:4]) != 0x0800 || a[4] != 6 || a[5] != 4 || binary.BigEndian.Uint16(a[6:8]) != 1 || !bytes.Equal(a[8:14], hostMAC) || !bytes.Equal(a[14:18], hostIPv4[:]) || a[24] != 203 || a[25] != 0 || a[26] != 113 || (a[27] != 9 && a[27] != 10) {
		return nil
	}
	if !bytes.Equal(frame[:6], []byte{255, 255, 255, 255, 255, 255}) && !bytes.Equal(frame[:6], emulatorMAC[:]) {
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
	copy(r[24:28], hostIPv4[:])
	return reply
}
