// SPDX-License-Identifier: AGPL-3.0-only
package pfcontrol

import (
	"errors"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/noc"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
	"testing"
	"time"
)

func TestOnlyDurableExactIntentCanReachNativeHelper(t *testing.T) {
	block := noc.Block{ID: "owned", Revision: 4, Desired: true, IP: "198.51.100.4", Alias: "AI_SUSPECT_SOURCES", Action: "block_source", Interface: "wan", Policy: policy.Block{Action: "block_source", IP: "198.51.100.4", Revision: 2}}
	state := noc.State{Version: 1, Blocks: []noc.Block{block}}
	block.ExpiresAt = time.Now().Add(time.Minute)
	state.Blocks[0] = block
	calls := []string{}
	b := &Backend{read: func() (noc.State, error) { return state, nil }, call: func(op string) error { calls = append(calls, op); return nil }}
	if err := b.Set(block, true); err != nil || len(calls) != 1 || calls[0] != "sync" {
		t.Fatal(err, calls)
	}
	for _, mutate := range []func(*noc.Block){func(x *noc.Block) { x.IP = "1.2.3.4" }, func(x *noc.Block) { x.Revision++ }, func(x *noc.Block) { x.Interface = "lan" }, func(x *noc.Block) { x.Policy.EventID = "invented" }} {
		other := block
		mutate(&other)
		if err := b.Set(other, true); !errors.Is(err, ErrScope) {
			t.Fatal("undurable change accepted", err)
		}
	}
	if err := b.Set(block, false); !errors.Is(err, ErrScope) {
		t.Fatal("undurable release accepted")
	}
	if len(calls) != 1 {
		t.Fatal("scope rejection reached helper")
	}
	if err := b.Verify([]noc.Block{block}, time.Now()); err != nil || calls[1] != "verify" {
		t.Fatal(err)
	}
	if err := b.Verify(nil, time.Now()); err == nil {
		t.Fatal("partial desired set accepted")
	}
	b.read = func() (noc.State, error) { return noc.State{}, errors.New("private disk detail") }
	if err := b.Set(block, true); err != ErrBackend {
		t.Fatal("private storage detail leaked", err)
	}
}

func TestLeaseExpiringDuringNativeCallIsNeverConfirmed(t *testing.T) {
	now := time.Now()
	block := noc.Block{ID: "owned", Revision: 1, Desired: true, ExpiresAt: now.Add(time.Second)}
	b := &Backend{now: func() time.Time { return now }, read: func() (noc.State, error) { return noc.State{Blocks: []noc.Block{block}}, nil }, call: func(string) error { now = now.Add(2 * time.Second); return nil }}
	if err := b.Set(block, true); err != ErrBackend {
		t.Fatal("expired containment reported as applied", err)
	}
}
