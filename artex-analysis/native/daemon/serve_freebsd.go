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
// signed release and the still-pending independent startup/guardian lifecycle.
func serve(cfg Config) error {
	self, err := os.Executable()
	if err != nil || self != "/usr/local/sbin/artexd" || !trusted(self) || !cfg.Enabled {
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
	ticker, heartbeat, sourceCheck := time.NewTicker(500*time.Millisecond), time.NewTicker(2*time.Second), time.NewTicker(5*time.Second)
	defer ticker.Stop()
	defer heartbeat.Stop()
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
	checkSource := func() {
		current, e := configuration()
		if e != nil {
			configurationCurrent = false
		} else {
			encoded, _ := json.Marshal(current)
			configurationCurrent = sha256.Sum256(encoded) == fingerprint
		}
		producerOK = configurationCurrent && behavior.NativeProducerSecure()
		if !producerOK {
			controller.SetCollectorReady(false)
			return
		}
		if tail == nil {
			tail, _ = behavior.OpenTail()
		}
		controller.SetCollectorReady(tail != nil)
	}
	checkSource()
	for {
		select {
		case <-ctx.Done():
			cancel()
			return <-serving
		case e := <-serving:
			return errors.Join(ErrRuntime, e)
		case <-sourceCheck.C:
			checkSource()
		case <-learning.C:
			if producerOK && tail != nil {
				for _, sample := range window.Baselines(time.Now()) {
					statistical.LearnNormal(analysis.Signal{SignatureID: &sample.SignatureID, Occurrences: &sample.Count})
				}
			}
		case <-heartbeat.C:
			// Reconciliation continues during a collector outage, retaining operator
			// recovery and expiry instead of tying them to model/network availability.
			_ = controller.Tick(time.Now().UTC())
		case <-ticker.C:
			if !producerOK || tail == nil {
				continue
			}
			lines, e := tail.Poll()
			if e != nil {
				controller.SetCollectorReady(false)
				tail.Close()
				tail = nil
				continue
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
					controller.SetCollectorReady(false)
					continue
				}
				if sample == nil {
					continue
				}
				blocks, risk, e := detector.Probe(ctx, *sample)
				if e != nil {
					continue
				}
				for _, block := range blocks {
					if revision >= noc.MaxRevision {
						return ErrRuntime
					}
					revision++
					block.Revision = revision
					now := time.Now().UTC()
					if e = controller.Observe(noc.Observation{Block: block, Interface: "global", Risk: risk, ObservedAt: sample.ObservedAt.UTC()}, now); e != nil {
						controller.SetCollectorReady(false)
					}
				}
			}
		}
	}
}
