//go:build !freebsd || !amd64

// SPDX-License-Identifier: AGPL-3.0-only
package pfcontrol

func platformBackend() (*Backend, error) { return nil, ErrScope }
