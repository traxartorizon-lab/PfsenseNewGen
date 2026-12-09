//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	analysis "github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/behavior"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/noc"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/noclocal"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/pfcontrol"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/update"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// Experimental local loop. Normal installation remains gated by an approved
// signed release; the supervisor supplies independent failure recovery.
func serve(cfg Config, progress *childProgress) error {
	self, err := os.Executable()
	if err != nil || self != "/usr/local/sbin/artexd" || !trusted(self) {
		return ErrRuntime
	}
	engine, err := policy.New(cfg.Policy)
	if err != nil {
		return ErrRuntime
	}
	statistical := analysis.NewStatisticalProvider()
	detector, err := behavior.NewDetector(engine, analysis.NewAnalyzer(statistical), cfg.WANMap)
	if err != nil {
		return ErrRuntime
	}
	store, err := noclocal.OpenDefenseStore()
	if err != nil {
		return ErrRuntime
	}
	defer store.Close()
	if update.NativeInstallationReady() != nil {
		return ErrRuntime
	}
	state, err := store.Load()
	if err != nil {
		return ErrRuntime
	}
	backend, err := pfcontrol.New()
	if err != nil {
		return ErrRuntime
	}
	controller, err := noc.NewForMode(state, backend, store, "defense")
	if err != nil {
		return ErrRuntime
	}
	if err = controller.Tick(time.Now().UTC()); err != nil {
		return ErrRuntime
	}
	if err = store.PrepareSocket(); err != nil {
		return ErrRuntime
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	serving := make(chan error, 1)
	go func() { serving <- noclocal.Serve(ctx, controller) }()
	ticker, sourceCheck := time.NewTicker(500*time.Millisecond), time.NewTicker(5*time.Second)
	defer ticker.Stop()
	defer sourceCheck.Stop()
	learning := time.NewTicker(30 * time.Second)
	defer learning.Stop()
	var tail *behavior.Tail
	defer func() {
		if tail != nil {
			tail.Close()
		}
	}()
	window := behavior.NewWindow()
	producerOK := false
	configurationCurrent := true
	initial, _ := json.Marshal(cfg)
	fingerprint := sha256.Sum256(initial)
	revision := uint64(0)
	for _, b := range state.Blocks {
		revision = max(revision, b.SourceRevision)
	}
	queue := behavior.NewQueue()
	working := make(chan error, 1)
	go func() { working <- runEffects(ctx, controller, detector, queue, revision, progress) }()
	overloadUntil := time.Time{}
	checkSource := func() {
		queue.SetEnabled(false, time.Now())
		controller.SetCollectorReady(false)
		current, e := configuration()
		if e != nil {
			configurationCurrent = false
		} else {
			encoded, _ := json.Marshal(current)
			configurationCurrent = sha256.Sum256(encoded) == fingerprint
		}
		producerOK = cfg.Enabled && configurationCurrent && behavior.NativeProducerSecure()
		if !producerOK {
			window = behavior.NewWindow()
			return
		}
		if tail == nil {
			tail, _ = behavior.OpenTail()
		}
		controller.SetCollectorReady(tail != nil)
		queue.SetEnabled(tail != nil, time.Now())
	}
	checkSource()
	for {
		select {
		case <-ctx.Done():
			cancel()
			return errors.Join(<-serving, <-working)
		case e := <-serving:
			cancel()
			return errors.Join(ErrRuntime, e, <-working)
		case e := <-working:
			cancel()
			return errors.Join(ErrRuntime, e, <-serving)
		case <-sourceCheck.C:
			checkSource()
			if !configurationCurrent {
				cancel()
				return errors.Join(ErrRuntime, <-serving, <-working)
			}
		case <-learning.C:
			if producerOK && tail != nil {
				for _, sample := range window.Baselines(time.Now()) {
					statistical.LearnNormal(analysis.Signal{SignatureID: &sample.SignatureID, Occurrences: &sample.Count})
				}
			}
		case <-ticker.C:
			progress.beat('i')
			if !producerOK || tail == nil {
				continue
			}
			lines, e := tail.Poll()
			if e != nil {
				controller.SetCollectorReady(false)
				queue.SetEnabled(false, time.Now())
				tail.Close()
				tail = nil
				continue
			}
			if tail.Backlogged() {
				overloadUntil = time.Now().Add(30 * time.Second)
			}
			for _, line := range lines {
				if ctx.Err() != nil {
					break
				}
				record, at, e := behavior.ParseLocalLine(line, time.Now())
				if e != nil {
					continue
				}
				if _, known := cfg.WANMap[record.Interface]; !known {
					continue
				}
				sample, e := window.Add(record, at)
				if e != nil {
					if errors.Is(e, behavior.ErrCapacity) {
						overloadUntil = time.Now().Add(30 * time.Second)
					}
					continue
				}
				if sample == nil {
					continue
				}
				_ = queue.Offer(*sample, time.Now())
			}
			controller.SetCollectorOverloaded(time.Now().Before(overloadUntil) || queue.Overloaded(time.Now()))
		}
	}
}

// Effects are serialized separately from ingestion. Reconciliation takes
// priority over another candidate, including when the source is unavailable.
func runEffects(ctx context.Context, controller *noc.Controller, detector *behavior.Detector, queue *behavior.Queue, revision uint64, progress *childProgress) error {
	quantum := time.NewTicker(250 * time.Millisecond)
	defer quantum.Stop()
	lastReconcile := time.Now()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-quantum.C:
			progress.beat('e')
			if time.Since(lastReconcile) >= 2*time.Second {
				_ = controller.Tick(time.Now().UTC())
				lastReconcile = time.Now()
			}
			sample, epoch, ok := queue.Take(time.Now())
			if !ok {
				continue
			}
			blocks, risk, err := detector.Probe(ctx, sample)
			if ctx.Err() != nil {
				return nil
			}
			if err != nil {
				if errors.Is(err, policy.ErrCapacity) {
					queue.MarkLoss(time.Now())
				}
				continue
			}
			if !queue.Current(epoch) {
				queue.MarkLoss(time.Now())
				continue
			}
			for _, block := range blocks {
				if revision >= noc.MaxRevision {
					return ErrRuntime
				}
				revision++
				block.Revision = revision
				if controller.Observe(noc.Observation{Block: block, Interface: "global", OriginInterface: sample.Interface, Risk: risk, ObservedAt: sample.ObservedAt.UTC()}, time.Now().UTC()) != nil {
					queue.MarkLoss(time.Now())
				}
			}
		}
	}
}
