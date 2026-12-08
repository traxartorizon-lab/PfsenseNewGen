// SPDX-License-Identifier: AGPL-3.0-only
package labnet

import (
	"io"
	"os"
	"strings"
	"testing"
)

func TestPrefixPreflightRejectsOverlappingHostNetworks(t *testing.T) {
	for _, address := range []string{"203.0.113.9/32", "203.0.113.8/30", "203.0.112.1/23", "203.0.0.1/16", "0.0.0.0/0", "invalid"} {
		if !prefixConflict([]string{address}) {
			t.Fatalf("accepted overlap or unreadable scope: %s", address)
		}
	}
	if prefixConflict([]string{"127.0.0.1/8", "192.168.10.1/24", "fe80::1/64", "203.0.114.1/24"}) {
		t.Fatal("unrelated interfaces prevented isolation")
	}
}

func TestInitialTapDeviceAcceptsOnlyRootOrFreeBSDUucpCharacterNode(t *testing.T) {
	character := os.ModeDevice | os.ModeCharDevice | 0600
	for _, uid := range []uint32{0, 66} {
		if !initialTapDeviceAllowed(uid, character) {
			t.Fatal("official initial tuntap owner rejected")
		}
	}
	for _, uid := range []uint32{1, 65, 67, 65534} {
		if initialTapDeviceAllowed(uid, character) {
			t.Fatal("unexpected initial device owner accepted")
		}
	}
	for _, mode := range []os.FileMode{0600, os.ModeDevice | 0600, character | 0044, character | 0020, character | 0002, character | os.ModeSymlink, character | os.ModeSetuid} {
		if initialTapDeviceAllowed(66, mode) {
			t.Fatal("unsafe initial device mode accepted")
		}
	}
}

func TestCommandPipeCannotBypassOutputLimit(t *testing.T) {
	var output boundedBuffer
	reader := struct{ io.Reader }{strings.NewReader(strings.Repeat("x", outputLimit+1))}
	if _, err := io.Copy(&output, reader); err == nil || !output.overflow || output.data.Len() > outputLimit {
		t.Fatal("unbounded command pipe")
	}
}
