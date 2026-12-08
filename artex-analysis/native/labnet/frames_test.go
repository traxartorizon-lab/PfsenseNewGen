// SPDX-License-Identifier: AGPL-3.0-only
package labnet

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

var testMAC = []byte{2, 0x11, 0x22, 0x33, 0x44, 0x55}
var testNonce = [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

func TestInternetChecksumKnownVector(t *testing.T) {
	if got := checksum([]byte{0, 1, 0xf2, 3, 0xf4, 0xf5, 0xf6, 0xf7}); got != 0x220d {
		t.Fatalf("checksum=%04x", got)
	}
}

func TestARPAnswersOnlyExactHostAndFixedPeers(t *testing.T) {
	request, _ := hex.DecodeString("ffffffffffff02112233445508060001080006040001021122334455cb007101000000000000cb007109")
	want, _ := hex.DecodeString("02112233445502415254455808060001080006040002024152544558cb007109021122334455cb007101")
	reply := arpResponse(request, testMAC)
	if len(reply) != 60 || !bytes.Equal(reply[:42], want) {
		t.Fatal("incorrect fixed-scope ARP reply")
	}
	for _, index := range []int{6, 22, 28, 38, 41} {
		changed := append([]byte(nil), request...)
		changed[index] ^= 0x40
		if arpResponse(changed, testMAC) != nil {
			t.Fatal("answered foreign ARP identity/scope")
		}
	}
}

func TestEchoReplyRequiresChecksumsExactNonceAndPeer(t *testing.T) {
	frame, err := echoRequest(testMAC, 9, testNonce)
	if err != nil {
		t.Fatal(err)
	}
	if checksum(frame[14:34]) != 0 || checksum(frame[34:58]) != 0 {
		t.Fatal("invalid emitted checksums")
	}
	if isEchoReply(frame, testMAC, 9, testNonce) {
		t.Fatal("injected request counted as a host reply")
	}
	copy(frame[:6], emulatorMAC[:])
	copy(frame[6:12], testMAC)
	copy(frame[26:30], hostIPv4[:])
	copy(frame[30:34], []byte{203, 0, 113, 9})
	frame[24], frame[25] = 0, 0
	binary.BigEndian.PutUint16(frame[24:26], checksum(frame[14:34]))
	frame[34] = 0
	frame[36], frame[37] = 0, 0
	binary.BigEndian.PutUint16(frame[36:38], checksum(frame[34:58]))
	if !isEchoReply(frame, testMAC, 9, testNonce) {
		t.Fatal("valid host echo reply rejected")
	}
	old := testNonce
	old[15]++
	if isEchoReply(frame, testMAC, 9, old) || isEchoReply(frame, testMAC, 10, testNonce) {
		t.Fatal("stale nonce or wrong peer accepted")
	}
	frame[45] ^= 1
	if isEchoReply(frame, testMAC, 9, testNonce) {
		t.Fatal("corrupted reply accepted")
	}
	if _, err := echoRequest(testMAC, 11, testNonce); err == nil {
		t.Fatal("arbitrary sender allowed")
	}
}

func TestUploadProofRequiresRealForwardingTTLDecrement(t *testing.T) {
	frame, err := uploadRequest(testMAC, testNonce)
	if err != nil {
		t.Fatal(err)
	}
	if isUploadForwarded(frame, testMAC, testNonce) {
		t.Fatal("own injected request mistaken for forwarding")
	}
	copy(frame[:6], emulatorMAC[:])
	copy(frame[6:12], testMAC)
	if isUploadForwarded(frame, testMAC, testNonce) {
		t.Fatal("undecremented request mistaken for forwarding")
	}
	frame[22] = 63
	frame[24], frame[25] = 0, 0
	binary.BigEndian.PutUint16(frame[24:26], checksum(frame[14:34]))
	if !isUploadForwarded(frame, testMAC, testNonce) {
		t.Fatal("valid forwarded request rejected")
	}
	frame[20] |= 0x80
	frame[24], frame[25] = 0, 0
	binary.BigEndian.PutUint16(frame[24:26], checksum(frame[14:34]))
	if isUploadForwarded(frame, testMAC, testNonce) {
		t.Fatal("reserved IPv4 flag accepted")
	}
	frame[20] &= 0x7f
	frame[22] = 62
	frame[24], frame[25] = 0, 0
	binary.BigEndian.PutUint16(frame[24:26], checksum(frame[14:34]))
	if isUploadForwarded(frame, testMAC, testNonce) {
		t.Fatal("unexpected extra hop accepted")
	}
}
