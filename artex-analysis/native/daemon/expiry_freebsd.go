//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package daemon

import (
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/noc"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/noclocal"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/pfcontrol"
	"os"
)

func platformExpireOnce() error {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return ErrRuntime
	}
	store, err := noclocal.OpenDefenseStore()
	if err != nil {
		return ErrRuntime
	}
	defer store.Close()
	state, err := store.Load()
	if err != nil {
		return ErrRuntime
	}
	backend, err := pfcontrol.New()
	if err != nil {
		return ErrRuntime
	}
	if state.Mode != "" {
		// Validate the durable journal without relabeling laboratory evidence.
		if _, err = noc.NewForMode(state, backend, store, state.Mode); err != nil {
			return ErrRuntime
		}
	} else if state.Version != 1 || state.Sequence != 0 || !state.LastNow.IsZero() || len(state.Blocks)+len(state.Pending)+len(state.Exceptions)+len(state.Audit)+len(state.Replay) > 0 {
		return ErrRuntime
	}
	return backend.ExpireOnly()
}
