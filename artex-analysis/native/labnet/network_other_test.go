//go:build !freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package labnet

import (
	"context"
	"testing"
)

func TestUnsupportedPlatformNeverClaimsNetworkOrPacketProof(t *testing.T) {
	network := New(context.Background())
	if network.Setup() == nil || network.Probe(9, false, false) == nil || network.Cleanup() == nil || network.Interface() != "" || network.UserOpen() != nil {
		t.Fatal("unsupported platform supplied a fake network proof")
	}
}
