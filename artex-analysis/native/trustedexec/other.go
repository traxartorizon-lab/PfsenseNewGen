//go:build !freebsd || !amd64

// SPDX-License-Identifier: AGPL-3.0-only
package trustedexec

func Check(string) bool { return false }
