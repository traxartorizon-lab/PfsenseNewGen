// SPDX-License-Identifier: AGPL-3.0-only
package analysis

import (
	"context"
	"errors"
	"sync"
	"time"
)

var ErrUsageLimit = errors.New("analysis_local_limit_reached")

// These are operator estimates, never a quote or a provider billing guarantee.
type UsageLimits struct {
	DailyRequests             uint64 `json:"dailyRequests"`
	DailyInputTokens          uint64 `json:"dailyInputTokens"`
	DailyOutputTokens         uint64 `json:"dailyOutputTokens"`
	DailyMicrosUSD            uint64 `json:"dailyMicrosUSD"`
	InputMicrosUSDPerMillion  uint64 `json:"inputMicrosUSDPerMillion"`
	OutputMicrosUSDPerMillion uint64 `json:"outputMicrosUSDPerMillion"`
	BytesPerToken             uint64 `json:"bytesPerToken"`
	MarginPercent             uint64 `json:"marginPercent"`
}

func DefaultUsageLimits() UsageLimits {
	return UsageLimits{60, 200000, 90000, 1000000, 1000000, 8000000, 3, 200}
}
func (l UsageLimits) Valid() bool {
	return l.DailyRequests > 0 && l.DailyRequests <= 10000 && l.DailyInputTokens > 0 && l.DailyInputTokens <= 100000000 && l.DailyOutputTokens > 0 && l.DailyOutputTokens <= 15000000 && l.DailyMicrosUSD > 0 && l.DailyMicrosUSD <= 1000000000 && l.InputMicrosUSDPerMillion > 0 && l.InputMicrosUSDPerMillion <= 1000000000 && l.OutputMicrosUSDPerMillion > 0 && l.OutputMicrosUSDPerMillion <= 1000000000 && l.BytesPerToken >= 1 && l.BytesPerToken <= 8 && l.MarginPercent >= 100 && l.MarginPercent <= 1000
}

type UsageState struct {
	Day                string `json:"day"`
	Requests           uint64 `json:"requests"`
	InputTokens        uint64 `json:"inputTokens"`
	OutputTokens       uint64 `json:"outputTokens"`
	EstimatedMicrosUSD uint64 `json:"estimatedMicrosUSD"`
}

func (s UsageState) Valid() bool {
	if s.Day == "" {
		return s.Requests == 0 && s.InputTokens == 0 && s.OutputTokens == 0 && s.EstimatedMicrosUSD == 0
	}
	_, err := time.Parse("2006-01-02", s.Day)
	return err == nil && s.Requests <= 10000 && s.InputTokens <= 100000000 && s.OutputTokens <= 15000000 && s.EstimatedMicrosUSD <= 1000000000
}

type UsageStore interface {
	LoadUsage() (UsageState, error)
	SaveUsage(UsageState) error
}
type UsageSnapshot struct {
	Limits   UsageLimits `json:"limits"`
	Reserved UsageState  `json:"reserved"`
}
type BudgetedCompleter struct {
	mu       sync.Mutex
	provider Completer
	store    UsageStore
	limits   UsageLimits
	active   bool
	now      func() time.Time
}

func NewBudgetedCompleter(p Completer, s UsageStore, l UsageLimits) (*BudgetedCompleter, error) {
	if p == nil || s == nil || !l.Valid() {
		return nil, ErrUsageLimit
	}
	state, err := s.LoadUsage()
	if err != nil || !state.Valid() {
		return nil, ErrUsageLimit
	}
	return &BudgetedCompleter{provider: p, store: s, limits: l, now: time.Now}, nil
}
func (p *BudgetedCompleter) Snapshot() UsageSnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	s, _ := p.store.LoadUsage()
	return UsageSnapshot{p.limits, s}
}
func (p *BudgetedCompleter) Complete(ctx context.Context, r CompletionRequest) (CompletionResponse, error) {
	p.mu.Lock()
	if p.active {
		p.mu.Unlock()
		return CompletionResponse{}, ErrBusy
	}
	s, err := p.store.LoadUsage()
	day := p.now().UTC().Format("2006-01-02")
	if err != nil || !s.Valid() || s.Day > day {
		p.mu.Unlock()
		return CompletionResponse{}, ErrUsageLimit
	}
	if s.Day < day {
		s = UsageState{Day: day}
	}
	bytes := uint64(0)
	for _, v := range r.System {
		bytes += uint64(len(v))
	}
	for _, m := range r.Messages {
		bytes += uint64(len(m.Text()))
	}
	if bytes > 2*MaxPacketBytes || r.MaxTokens < 1 || r.MaxTokens > MaxOutputTokens {
		p.mu.Unlock()
		return CompletionResponse{}, ErrInvalidPacket
	}
	l := p.limits
	input := ((bytes+l.BytesPerToken-1)/l.BytesPerToken+64)*l.MarginPercent/100 + 1
	output := uint64(r.MaxTokens)
	cost := (input*l.InputMicrosUSDPerMillion + output*l.OutputMicrosUSDPerMillion + 999999) / 1000000
	if s.Requests+1 > l.DailyRequests || s.InputTokens+input > l.DailyInputTokens || s.OutputTokens+output > l.DailyOutputTokens || s.EstimatedMicrosUSD+cost > l.DailyMicrosUSD {
		p.mu.Unlock()
		return CompletionResponse{}, ErrUsageLimit
	}
	s.Requests++
	s.InputTokens += input
	s.OutputTokens += output
	s.EstimatedMicrosUSD += cost
	// Reserve the entire estimated input/output before network I/O. Failures are
	// charged to the local allowance and restart cannot erase reservations.
	if p.store.SaveUsage(s) != nil {
		p.mu.Unlock()
		return CompletionResponse{}, ErrUsageLimit
	}
	p.active = true
	p.mu.Unlock()
	defer func() { p.mu.Lock(); p.active = false; p.mu.Unlock() }()
	return p.provider.Complete(ctx, r)
}
