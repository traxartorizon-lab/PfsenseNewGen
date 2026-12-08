//go:build !freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package labpf

import (
	"errors"
	"testing"
)

func TestNonFreeBSDFailsClosed(t *testing.T) {
	if adapter, err := New("epair1a"); adapter != nil || !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatal("non-FreeBSD executor available")
	}
}
