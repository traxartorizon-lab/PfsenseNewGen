// SPDX-License-Identifier: AGPL-3.0-only
package analysis

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

type usageMemory struct {
	state UsageState
	fail  bool
}

func (s *usageMemory) LoadUsage() (UsageState, error) { return s.state, nil }
func (s *usageMemory) SaveUsage(v UsageState) error {
	if s.fail {
		return errors.New("disk")
	}
	s.state = v
	return nil
}

type usageProvider struct {
	calls   atomic.Int32
	enter   chan struct{}
	release chan struct{}
	fail    bool
}

func (p *usageProvider) Complete(ctx context.Context, _ CompletionRequest) (CompletionResponse, error) {
	p.calls.Add(1)
	if p.enter != nil {
		close(p.enter)
		select {
		case <-p.release:
		case <-ctx.Done():
		}
	}
	if p.fail {
		return CompletionResponse{}, ErrProviderUnavailable
	}
	return CompletionResponse{}, nil
}
func usageRequest() CompletionRequest {
	return CompletionRequest{System: []string{"private-system"}, Messages: []Message{UserText("opaque-input")}, MaxTokens: 1500}
}
func TestPersistentUsageReservationsAndRestart(t *testing.T) {
	s := &usageMemory{}
	p := &usageProvider{fail: true}
	l := DefaultUsageLimits()
	l.DailyRequests = 1
	b, err := NewBudgetedCompleter(p, s, l)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = b.Complete(context.Background(), usageRequest()); !errors.Is(err, ErrProviderUnavailable) || s.state.Requests != 1 || s.state.OutputTokens != 1500 || s.state.EstimatedMicrosUSD == 0 {
		t.Fatal("failed call did not retain reservation")
	}
	b, err = NewBudgetedCompleter(p, s, l)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = b.Complete(context.Background(), usageRequest()); !errors.Is(err, ErrUsageLimit) || p.calls.Load() != 1 {
		t.Fatal("restart bypassed daily allowance")
	}
	day, _ := time.Parse("2006-01-02", s.state.Day)
	b.now = func() time.Time { return day.Add(-time.Hour) }
	if _, err = b.Complete(context.Background(), usageRequest()); !errors.Is(err, ErrUsageLimit) {
		t.Fatal("clock rollback reset allowance")
	}
	b.now = func() time.Time { return day.Add(25 * time.Hour) }
	_, _ = b.Complete(context.Background(), usageRequest())
	if s.state.Requests != 1 || s.state.Day == day.Format("2006-01-02") {
		t.Fatal("new UTC day not bounded/reset")
	}
}
func TestBudgetMoneyTokensPersistenceAndConcurrency(t *testing.T) {
	for _, kind := range []string{"money", "input", "output", "disk"} {
		t.Run(kind, func(t *testing.T) {
			s := &usageMemory{}
			p := &usageProvider{}
			l := DefaultUsageLimits()
			switch kind {
			case "money":
				l.DailyMicrosUSD = 1
			case "input":
				l.DailyInputTokens = 1
			case "output":
				l.DailyOutputTokens = 1
			case "disk":
				s.fail = true
			}
			b, _ := NewBudgetedCompleter(p, s, l)
			if _, err := b.Complete(context.Background(), usageRequest()); !errors.Is(err, ErrUsageLimit) || p.calls.Load() != 0 {
				t.Fatal("limit or persistence failure called provider")
			}
		})
	}
	s := &usageMemory{}
	p := &usageProvider{enter: make(chan struct{}), release: make(chan struct{})}
	b, _ := NewBudgetedCompleter(p, s, DefaultUsageLimits())
	done := make(chan struct{})
	go func() { _, _ = b.Complete(context.Background(), usageRequest()); close(done) }()
	<-p.enter
	if _, err := b.Complete(context.Background(), usageRequest()); !errors.Is(err, ErrBusy) {
		t.Fatal("concurrent request was queued")
	}
	close(p.release)
	<-done
	for _, l := range []UsageLimits{{}, {BytesPerToken: 0}, {MarginPercent: 99}} {
		if l.Valid() {
			t.Fatal("unbounded limits")
		}
	}
}
