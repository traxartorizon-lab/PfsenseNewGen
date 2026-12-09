//go:build !freebsd || !amd64

// SPDX-License-Identifier: AGPL-3.0-only
package update

func platformInstall(string, InputPaths) error { return ErrActivation }
func platformReady() error                     { return ErrActivation }
