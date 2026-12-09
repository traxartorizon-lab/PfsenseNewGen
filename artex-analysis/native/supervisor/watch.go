// SPDX-License-Identifier: AGPL-3.0-only
// Package supervisor watches independent ingestion and effects progress. It
// never receives log contents, model output, shell commands or destination PIDs.
package supervisor

import (
	"context"
	"errors"
	"time"
)

var ErrStopped = errors.New("defensive_worker_stopped_or_stalled")

type Process struct {
	Progress <-chan byte
	// StopWait must terminate the entire private group before reaping its leader.
	StopWait func() error
}

type Limits struct{ Startup, Stalled, Poll time.Duration }

func Watch(ctx context.Context, process Process, limits Limits) (err error) {
	if process.Progress == nil || process.StopWait == nil || limits.Startup <= 0 || limits.Stalled <= 0 || limits.Poll <= 0 {
		return ErrStopped
	}
	defer func() { err = errors.Join(err, process.StopWait()) }()
	started := time.Now()
	last := map[byte]time.Time{'i': {}, 'e': {}}
	ticker := time.NewTicker(limits.Poll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case lane, ok := <-process.Progress:
			if !ok || lane != 'i' && lane != 'e' {
				return ErrStopped
			}
			last[lane] = time.Now()
		case now := <-ticker.C:
			for _, at := range last {
				if at.IsZero() && now.Sub(started) >= limits.Startup || !at.IsZero() && now.Sub(at) >= limits.Stalled {
					return ErrStopped
				}
			}
		}
	}
}
