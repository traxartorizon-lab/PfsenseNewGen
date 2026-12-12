// SPDX-License-Identifier: AGPL-3.0-only
package labnet

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func extendedForwardForTest(frame []byte, src, dst [4]byte, sport, dport uint16) []byte {
	out := append([]byte(nil), frame...)
	copy(out[:6], emulatorMAC[:])
	copy(out[6:12], testMAC)
	ip, tcp := out[14:34], out[34:54]
	ip[8] = 63
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])
	binary.BigEndian.PutUint16(tcp[:2], sport)
	binary.BigEndian.PutUint16(tcp[2:4], dport)
	extendedFix4ForTest(out)
	return out
}

func extendedFix4ForTest(frame []byte) {
	ip, tcp := frame[14:34], frame[34:54]
	ip[10], ip[11], tcp[16], tcp[17] = 0, 0, 0, 0
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip))
	binary.BigEndian.PutUint16(tcp[16:18], extendedTransportChecksum(ip[12:16], ip[16:20], tcp, 6))
}

func TestExtendedTCPRequiresNATAndExactReverseTuple(t *testing.T) {
	const sourcePort = 51000
	const natPort = 52000
	for _, source := range []byte{10, 11} {
		request, err := extendedTCPSYN(testMAC, source, sourcePort, testNonce)
		if err != nil || checksum(request[14:34]) != 0 || extendedTransportChecksum(request[26:30], request[30:34], request[34:54], 6) != 0 {
			t.Fatal("invalid fixed SYN", err)
		}
		if _, ok := extendedTCPNAT(request, testMAC, sourcePort, testNonce); ok {
			t.Fatal("own request counted as translated forwarding")
		}
		translated := extendedForwardForTest(request, extendedWAN4, extendedRemote4, natPort, extendedTCPPort)
		if got, ok := extendedTCPNAT(translated, testMAC, sourcePort, testNonce); !ok || got != natPort {
			t.Fatal("translated SYN rejected")
		}
		reply, err := extendedTCPSYNACK(testMAC, natPort, testNonce)
		if err != nil {
			t.Fatal(err)
		}
		dst, _ := extendedSource4(source)
		denat := extendedForwardForTest(reply, extendedRemote4, dst, extendedTCPPort, sourcePort)
		if !extendedTCPDeNAT(denat, testMAC, source, sourcePort, testNonce) {
			t.Fatal("exact reverse translation rejected")
		}
		if extendedTCPDeNAT(reply, testMAC, source, sourcePort, testNonce) || extendedTCPDeNAT(denat, testMAC, source, sourcePort+1, testNonce) || extendedTCPDeNAT(denat, testMAC, 20, sourcePort, testNonce) {
			t.Fatal("unforwarded/wrong-tuple reverse accepted")
		}
		for _, index := range []int{6, 19, 22, 26, 30, 34, 36, 38, 42, 47, 52} {
			bad := append([]byte(nil), denat...)
			bad[index] ^= 1
			// Even a checksum-valid changed identity, hop or TCP field fails.
			extendedFix4ForTest(bad)
			if extendedTCPDeNAT(bad, testMAC, source, sourcePort, testNonce) {
				t.Fatalf("checksum-valid corruption accepted at byte %d", index)
			}
		}
		bad := append([]byte(nil), translated...)
		bad[20] |= 0x20 // More fragments, despite valid checksums.
		extendedFix4ForTest(bad)
		if _, ok := extendedTCPNAT(bad, testMAC, sourcePort, testNonce); ok {
			t.Fatal("fragment accepted")
		}
		stale := testNonce
		stale[0]++
		if _, ok := extendedTCPNAT(translated, testMAC, sourcePort, stale); ok {
			t.Fatal("old sequence accepted")
		}
	}
	if _, err := extendedTCPSYN(testMAC, 9, sourcePort, testNonce); err == nil {
		t.Fatal("foreign LAN source accepted")
	}
	if _, err := extendedTCPSYN(testMAC, 10, 45090, testNonce); err == nil {
		t.Fatal("non-ephemeral source accepted")
	}
	if _, err := extendedTCPSYNACK(testMAC, 0, testNonce); err == nil {
		t.Fatal("zero NAT port accepted")
	}
}

func TestExtendedEcho6RequiresExactHostPeerAndNonce(t *testing.T) {
	for _, source := range []byte{10, 11} {
		frame, err := extendedEcho6Request(testMAC, source, testNonce)
		if err != nil || extendedTransportChecksum(frame[22:38], frame[38:54], frame[54:], 58) != 0 {
			t.Fatal("invalid emitted IPv6 checksum")
		}
		if extendedIsEcho6Reply(frame, testMAC, source, testNonce) {
			t.Fatal("own IPv6 request accepted as reply")
		}
		dst, _ := extendedSource6(source)
		copy(frame[:6], emulatorMAC[:])
		copy(frame[6:12], testMAC)
		copy(frame[22:38], extendedGateway6[:])
		copy(frame[38:54], dst[:])
		frame[54] = 129
		extendedFix6ForTest(frame)
		if !extendedIsEcho6Reply(frame, testMAC, source, testNonce) {
			t.Fatal("valid IPv6 reply rejected")
		}
		for _, index := range []int{6, 18, 20, 21, 22, 37, 38, 53, 54, 55, 60, 70} {
			bad := append([]byte(nil), frame...)
			bad[index] ^= 1
			extendedFix6ForTest(bad)
			if extendedIsEcho6Reply(bad, testMAC, source, testNonce) {
				t.Fatalf("changed IPv6 identity/header/nonce accepted at byte %d", index)
			}
		}
	}
	if _, err := extendedEcho6Request(testMAC, 12, testNonce); err == nil {
		t.Fatal("foreign IPv6 peer allowed")
	}
}

func extendedFix6ForTest(frame []byte) {
	frame[56], frame[57] = 0, 0
	binary.BigEndian.PutUint16(frame[56:58], extendedTransportChecksum(frame[22:38], frame[38:54], frame[54:], 58))
}

func TestExtendedNeighborAdvertisementRefusesDADAndForeignSolicitations(t *testing.T) {
	for _, source := range []byte{10, 11} {
		target, _ := extendedSource6(source)
		frame := make([]byte, 86)
		copy(frame[:6], []byte{0x33, 0x33, 0xff, 0, 0, target[15]})
		copy(frame[6:12], testMAC)
		binary.BigEndian.PutUint16(frame[12:14], 0x86dd)
		ip, ns := frame[14:54], frame[54:]
		ip[0], ip[6], ip[7] = 0x60, 58, 255
		binary.BigEndian.PutUint16(ip[4:6], 32)
		copy(ip[8:24], extendedGateway6[:])
		copy(ip[24:40], []byte{0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, 0, 0, target[15]})
		ns[0], ns[24], ns[25] = 135, 1, 1
		copy(ns[8:24], target[:])
		copy(ns[26:32], testMAC)
		extendedFix6ForTest(frame)
		reply := extendedNeighborAdvertisement(frame, testMAC)
		if len(reply) != 86 || !bytes.Equal(reply[:6], testMAC) || !bytes.Equal(reply[22:38], target[:]) || !bytes.Equal(reply[38:54], extendedGateway6[:]) || reply[54] != 136 || reply[58] != 0x60 || extendedTransportChecksum(reply[22:38], reply[38:54], reply[54:], 58) != 0 {
			t.Fatal("invalid fixed-scope neighbor advertisement")
		}
		for _, index := range []int{0, 6, 20, 21, 22, 38, 54, 58, 62, 77, 78, 79, 80} {
			bad := append([]byte(nil), frame...)
			bad[index] ^= 1
			extendedFix6ForTest(bad)
			if extendedNeighborAdvertisement(bad, testMAC) != nil {
				t.Fatalf("foreign neighbor solicitation accepted at byte %d", index)
			}
		}
		clear(frame[22:38])
		extendedFix6ForTest(frame)
		if extendedNeighborAdvertisement(frame, testMAC) != nil {
			t.Fatal("DAD solicitation answered")
		}
	}
}

func TestExtendedARPScopesBothTAPs(t *testing.T) {
	for _, wan := range []bool{false, true} {
		gateway, peer := extendedLAN4, [4]byte{192, 0, 2, 10}
		if wan {
			gateway, peer = extendedWAN4, extendedRemote4
		}
		frame := make([]byte, 60)
		copy(frame[:6], []byte{255, 255, 255, 255, 255, 255})
		copy(frame[6:12], testMAC)
		binary.BigEndian.PutUint16(frame[12:14], 0x0806)
		a := frame[14:42]
		copy(a[:8], []byte{0, 1, 8, 0, 6, 4, 0, 1})
		copy(a[8:14], testMAC)
		copy(a[14:18], gateway[:])
		copy(a[24:28], peer[:])
		reply := extendedARPResponse(frame, testMAC, wan)
		if len(reply) != 60 || !bytes.Equal(reply[28:32], peer[:]) || !bytes.Equal(reply[38:42], gateway[:]) {
			t.Fatal("incorrect ARP response")
		}
		if extendedARPResponse(frame, testMAC, !wan) != nil {
			t.Fatal("answered on wrong TAP role")
		}
		frame[41] = 20
		if extendedARPResponse(frame, testMAC, wan) != nil {
			t.Fatal("foreign address answered")
		}
	}
}
