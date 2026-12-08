//go:build !freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package labpf

func New(string) (*Adapter, error) { return nil, ErrUnsupportedPlatform }
