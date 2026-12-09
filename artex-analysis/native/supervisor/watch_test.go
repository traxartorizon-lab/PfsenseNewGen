// SPDX-License-Identifier: AGPL-3.0-only
package supervisor

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestWatchRequiresBothProgressLanes(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	progress := make(chan byte, 2)
	stopped := 0
	go func() {
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				select {
				case progress <- 'i':
				default:
				}
			}
		}
	}()
	if !errors.Is(Watch(ctx, Process{progress, func() error { stopped++; return nil }}, Limits{30 * time.Millisecond, time.Second, time.Millisecond}), ErrStopped) || stopped != 1 {
		t.Fatal("missing_effects_progress_not_terminated_once")
	}
}

func TestWatchTerminatesBeforeReturningOnEOFOrProtocolError(t *testing.T) {
	for _, invalid := range []bool{false, true} {
		progress := make(chan byte, 1)
		if invalid {
			progress <- 'x'
		} else {
			close(progress)
		}
		stopped := false
		err := Watch(context.Background(), Process{progress, func() error { stopped = true; return nil }}, Limits{time.Second, time.Second, time.Millisecond})
		if !errors.Is(err, ErrStopped) || !stopped {
			t.Fatal("termination_missing")
		}
	}
}

func TestWatchCancellationStillWaitsForCleanup(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cleanup := errors.New("cleanup_failed")
	err := Watch(ctx, Process{make(chan byte), func() error { return cleanup }}, Limits{time.Second, time.Second, time.Millisecond})
	if !errors.Is(err, cleanup) {
		t.Fatal("cleanup_error_hidden")
	}
}

func TestWatchStaleLaneDespiteOtherProgress(t *testing.T) {
	progress := make(chan byte, 2)
	progress <- 'i'
	progress <- 'e'
	if !errors.Is(Watch(context.Background(), Process{progress, func() error { return nil }}, Limits{time.Second, 20 * time.Millisecond, time.Millisecond}), ErrStopped) {
		t.Fatal("stalled_worker_accepted")
	}
}
