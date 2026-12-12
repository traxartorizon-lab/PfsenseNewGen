//go:build !freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package labpf

func NewExtended(string, string) (*Extended, error) { return nil, ErrUnsupportedPlatform }
