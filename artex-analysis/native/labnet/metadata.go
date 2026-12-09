// SPDX-License-Identifier: AGPL-3.0-only
package labnet

import (
	"encoding/binary"
	"errors"
)

// Fixed documentation addresses, twelve local UDP headers, no payload. This
// cannot select a real destination, arbitrary ports, a scan range or a command.
func metadataProbe(hostMAC []byte, index int) ([]byte, error) {
	if len(hostMAC) != 6 || index < 0 || index >= 12 {
		return nil, errors.New("invalid_metadata_probe_scope")
	}
	frame := make([]byte, 60)
	copy(frame[:6], hostMAC)
	copy(frame[6:12], emulatorMAC[:])
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	ip := frame[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], 28)
	binary.BigEndian.PutUint16(ip[4:6], uint16(45001+index))
	ip[6] = 0x40
	ip[8] = 64
	ip[9] = 17
	copy(ip[12:16], []byte{203, 0, 113, 9})
	copy(ip[16:20], hostIPv4[:])
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip))
	udp := frame[34:42]
	binary.BigEndian.PutUint16(udp[:2], 40000)
	binary.BigEndian.PutUint16(udp[2:4], uint16(45001+index))
	binary.BigEndian.PutUint16(udp[4:6], 8)
	return frame, nil
}
