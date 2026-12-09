// SPDX-License-Identifier: AGPL-3.0-only
// Package pfcontrol uses the fixed native pfSense adapter. Desired intent must
// already be durable; neither model text nor a browser chooses helper arguments.
package pfcontrol

import (
	"errors"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/noc"
)

var ErrScope = errors.New("native_pf_scope_refused")
var ErrBackend = errors.New("native_pf_backend_failed")

type Backend struct {
	read func() (noc.State, error)
	call func(string) error
	now  func() time.Time
}

func New() (*Backend, error) { return platformBackend() }

// ExpireOnly requires the caller to hold the exclusive runtime store lock.
// The native adapter intersects desired addresses with already applied effects;
// it cannot introduce a new block or kill unrelated connection states.
func (b *Backend) ExpireOnly() error {
	if b == nil || b.read == nil || b.call == nil {
		return ErrBackend
	}
	if _, err := b.read(); err != nil {
		return ErrBackend
	}
	return b.call("expire")
}

// One native table represents an action/IP across the firewall. Never confirm
// a scoped release while another interface record keeps that same IP blocked.
func globalGraphSafe(blocks []noc.Block) bool {
	for _, a := range blocks {
		if !a.Desired {
			continue
		}
		for _, b := range blocks {
			if a.Action == b.Action && a.IP == b.IP && a.Interface != b.Interface {
				return false
			}
		}
	}
	return true
}

func (b *Backend) Set(block noc.Block, present bool) error {
	if b == nil || b.read == nil || b.call == nil {
		return ErrBackend
	}
	state, err := b.read()
	if err != nil {
		return ErrBackend
	}
	if !globalGraphSafe(state.Blocks) {
		return ErrScope
	}
	for _, stored := range state.Blocks {
		if stored.ID != block.ID {
			continue
		}
		if stored.Revision != block.Revision || stored.Desired != present || stored.Policy != block.Policy || stored.Interface != block.Interface || stored.Alias != block.Alias || stored.IP != block.IP || stored.Action != block.Action {
			return ErrScope
		}
		now := time.Now
		if b.now != nil {
			now = b.now
		}
		if present && !block.ExpiresAt.After(now()) {
			return ErrScope
		}
		if err := b.call("sync"); err != nil {
			return err
		}
		// The journal's lease can expire while native PHP is running. Never
		// confirm "blocked" after the helper legitimately omitted that lease.
		if present && !block.ExpiresAt.After(now()) {
			return ErrBackend
		}
		return nil
	}
	return ErrScope
}

func (b *Backend) Verify(blocks []noc.Block, _ time.Time) error {
	if b == nil || b.read == nil || b.call == nil {
		return ErrBackend
	}
	state, err := b.read()
	if err != nil || len(state.Blocks) != len(blocks) {
		return ErrBackend
	}
	if !globalGraphSafe(state.Blocks) {
		return ErrScope
	}
	for i, stored := range state.Blocks {
		block := blocks[i]
		if stored.ID != block.ID || stored.Revision != block.Revision || stored.Policy != block.Policy || stored.Desired != block.Desired || stored.LastApplied != block.LastApplied {
			return ErrScope
		}
	}
	if err := b.call("verify"); err != nil {
		return err
	}
	now := time.Now
	if b.now != nil {
		now = b.now
	}
	for _, block := range blocks {
		if block.Desired && !block.ExpiresAt.After(now()) {
			return ErrBackend
		}
	}
	return nil
}
