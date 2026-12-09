// SPDX-License-Identifier: AGPL-3.0-only
package labnet

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestMetadataProbesHaveFixedLocalScopeAndNoPayload(t *testing.T) {
	mac := []byte{2, 0, 0, 0, 0, 1}
	for i := 0; i < 12; i++ {
		frame, err := metadataProbe(mac, i)
		if err != nil || len(frame) != 60 || !bytes.Equal(frame[:6], mac) || checksum(frame[14:34]) != 0 || binary.BigEndian.Uint16(frame[16:18]) != 28 || frame[23] != 17 ||
			!bytes.Equal(frame[26:34], []byte{203, 0, 113, 9, 203, 0, 113, 1}) || binary.BigEndian.Uint16(frame[34:36]) != 40000 || binary.BigEndian.Uint16(frame[36:38]) != uint16(45001+i) || binary.BigEndian.Uint16(frame[38:40]) != 8 || !bytes.Equal(frame[40:], make([]byte, 20)) {
			t.Fatal("probe_escaped_fixed_scope")
		}
	}
	for _, index := range []int{-1, 12, 65535} {
		if _, err := metadataProbe(mac, index); err == nil {
			t.Fatal("arbitrary_probe_index_accepted")
		}
	}
}
