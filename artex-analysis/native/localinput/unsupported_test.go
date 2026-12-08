//go:build !freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package localinput

import (
	"errors"
	"reflect"
	"testing"
)

func TestUnsupportedPlatformFailsClosed(t *testing.T) {
	for _, path := range []string{DefaultConfigPath, "", "/does/not/exist"} {
		snapshot, err := LoadPath(path)
		if !errors.Is(err, ErrUnsupportedPlatform) || !reflect.DeepEqual(snapshot, Snapshot{}) {
			t.Fatalf("nonempty or accepted snapshot: %#v %v", snapshot, err)
		}
	}
	if snapshot, err := Load(); !errors.Is(err, ErrUnsupportedPlatform) || !reflect.DeepEqual(snapshot, Snapshot{}) {
		t.Fatal("Load did not fail closed")
	}
}
