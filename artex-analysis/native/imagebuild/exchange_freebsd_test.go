//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imagebuild

import (
	"os"
	"testing"
)

func TestNativeExchangePartitionIdentity(t *testing.T) {
	uuid := os.Getenv("ARTEX_EXCHANGE_PARTITION_UUID")
	if os.Getenv("ARTEX_ISOLATED_LAB") != "1" || os.Geteuid() != 0 || uuid == "" {
		t.Skip("explicit isolated exchange identity required")
	}
	if device, err := exchangeDevice(uuid); err != nil || device == "" {
		t.Fatal("recorded GPT exchange partition not found through its DISK provider")
	}
}
