//go:build !freebsd || !amd64

// SPDX-License-Identifier: AGPL-3.0-only
package daemon

func platformRun(bool) error    { return ErrRuntime }
func platformExpireOnce() error { return ErrRuntime }
func platformSupervise() error  { return ErrRuntime }
