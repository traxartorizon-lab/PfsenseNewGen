//go:build !freebsd || !amd64

// SPDX-License-Identifier: AGPL-3.0-only
package imageidentity

func Initialize() error      { return ErrIdentity }
func Pending() (bool, error) { return false, ErrIdentity }
