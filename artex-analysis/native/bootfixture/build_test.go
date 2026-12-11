// SPDX-License-Identifier: AGPL-3.0-only
package bootfixture

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// Regression for the identifier that Microsoft's Get-VHD interprets as a GUID,
// unlike the numeric VHD footer fields, which use network byte order.
func TestFixedVHDFooterUsesMicrosoftGUIDByteOrder(t *testing.T) {
	var id [16]byte
	rfc, _ := hex.DecodeString("00112233445546778899aabbccddeeff")
	copy(id[:], rfc)
	expected, _ := hex.DecodeString("33221100554477468899aabbccddeeff")
	if !bytes.Equal(footer(id)[68:84], expected) {
		t.Fatal("footer would expose a different identifier through Get-VHD")
	}
}
