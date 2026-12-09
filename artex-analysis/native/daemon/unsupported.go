//go:build !freebsd || !amd64

// SPDX-License-Identifier: AGPL-3.0-only
package daemon

func platformRun(bool) error { return ErrRuntime }
