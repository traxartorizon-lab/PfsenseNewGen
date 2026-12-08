//go:build !freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package localinput

func loadPath(string) (Snapshot, error) { return Snapshot{}, ErrUnsupportedPlatform }
