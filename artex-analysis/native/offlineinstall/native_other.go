//go:build !freebsd || !amd64

// SPDX-License-Identifier: AGPL-3.0-only
package offlineinstall

func NativeInventory() (*Inventory, error) { return nil, ErrInventory }
