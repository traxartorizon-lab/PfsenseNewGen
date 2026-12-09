// SPDX-License-Identifier: AGPL-3.0-only
package pfcontrol

import (
	"errors"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/noc"
	"testing"
)

func TestGlobalTableCannotConfirmPartialInterfaceRelease(t *testing.T) {
	first := noc.Block{ID: "wan-one", Interface: "wan", Action: "block_source", IP: "198.51.100.9", Desired: false}
	second := first
	second.ID = "wan-two"
	second.Interface = "opt1"
	second.Desired = true
	calls := 0
	b := &Backend{read: func() (noc.State, error) { return noc.State{Blocks: []noc.Block{first, second}}, nil }, call: func(string) error { calls++; return nil }}
	if err := b.Set(first, false); !errors.Is(err, ErrScope) || calls != 0 {
		t.Fatal("global block falsely reported released on one interface", err)
	}
	if err := b.Verify([]noc.Block{first, second}, first.ExpiresAt); !errors.Is(err, ErrScope) {
		t.Fatal("conflicting global scope accepted", err)
	}
}
