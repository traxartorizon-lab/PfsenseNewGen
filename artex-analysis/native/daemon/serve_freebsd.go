//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/behavior"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/noc"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/noclocal"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/pfcontrol"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/sensor"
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
	engine, err := policy.New(sensor.PolicyConfig(cfg.Policy))
	if err != nil {
		return ErrRuntime
	}
	// Local detection, operator controls and independent expiry need no external service.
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
	detector, err := behavior.NewDetector(engine, nil, cfg.WANMap)
	if err != nil {
		return ErrRuntime
	}
	// Old host quarantines are not reasserted before a current DHCP source is
	// revalidated. WAN/remote effects retain their existing independent expiry.
	if err = controller.ReconcileAssetBindings(nil, time.Now().UTC()); err != nil {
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
	lan := behavior.NewLANWatch(cfg.InterfaceMap, cfg.Policy.InternalInterfaces, cfg.Policy.LANCIDRs, cfg.Policy.ProtectedIPs)
	working := make(chan error, 1)
	nativeSensor, processor := sensor.OpenNative(ctx, engine, cfg.Policy, cfg.InterfaceMap, cfg.SensorProfiles, uint64(time.Now().UnixMilli()))
	defer nativeSensor.Close()
	go func() {
		working <- runEffects(ctx, controller, detector, queue, revision, progress, nativeSensor, processor)
	}()
	overloadUntil := time.Time{}
	checkSource := func() {
		current, e := configuration()
		if e != nil {
			configurationCurrent = false
		} else {
			encoded, _ := json.Marshal(current)
			configurationCurrent = sha256.Sum256(encoded) == fingerprint
		}
		producerOK = cfg.Enabled && detector != nil && configurationCurrent && behavior.NativeProducerSecure()
		if !producerOK {
			queue.SetEnabled(false, time.Now())
			controller.SetCollectorReady(false)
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
					if lan.Observe(record, at) != nil {
						overloadUntil = time.Now().Add(30 * time.Second)
					}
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
			if report, ok := lan.Report(time.Now()); ok {
				controller.SetLANReport(report)
			}
			controller.SetCollectorOverloaded(time.Now().Before(overloadUntil) || queue.Overloaded(time.Now()))
		}
	}
}

// Effects are serialized separately from ingestion. Reconciliation takes
// priority over another candidate, including when the source is unavailable.
func runEffects(ctx context.Context, controller *noc.Controller, detector *behavior.Detector, queue *behavior.Queue, revision uint64, progress *childProgress, nativeSensor *sensor.Native, processor *sensor.Processor) error {
	quantum := time.NewTicker(250 * time.Millisecond)
	defer quantum.Stop()
	lastReconcile := time.Now()
	sensorReady := false
	var bindingCheck time.Time
	applySensor := func(effects []sensor.Effect) error {
		for _, effect := range effects {
			if revision >= noc.MaxRevision {
				return ErrRuntime
			}
			revision++
			effect.Block.Revision = revision
			o := noc.Observation{Block: effect.Block, Interface: "global", OriginInterface: effect.Interface, Risk: effect.Risk, ObservedAt: effect.At}
			if effect.Binding != nil {
				o.AssetID = effect.Binding.AssetID
				o.BindingID = effect.Binding.BindingID
				o.Generation = effect.Binding.Generation
				until, _ := time.Parse(time.RFC3339Nano, effect.Binding.ValidUntil)
				expires, _ := time.Parse(time.RFC3339Nano, o.Block.ExpiresAt)
				if o.Block.Action == "quarantine_host" && until.Before(expires) {
					o.Block.ExpiresAt = until.Format(time.RFC3339Nano)
				}
			}
			if e := controller.Observe(o, time.Now().UTC()); e != nil && !errors.Is(e, noc.ErrStaleObservation) {
				queue.MarkLoss(time.Now())
			}
		}
		return nil
	}
	apply := func(blocks []policy.Block, risk string, sample behavior.Signal, epoch uint64) error {
		if !queue.Current(epoch) {
			queue.MarkLoss(time.Now())
			return nil
		}
		for _, block := range blocks {
			if revision >= noc.MaxRevision {
				return ErrRuntime
			}
			revision++
			block.Revision = revision
			if err := controller.Observe(noc.Observation{Block: block, Interface: "global", OriginInterface: sample.Interface, Risk: risk, ObservedAt: sample.ObservedAt.UTC()}, time.Now().UTC()); err != nil && !errors.Is(err, noc.ErrStaleObservation) {
				queue.MarkLoss(time.Now())
			}
		}
		return nil
	}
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
			if nativeSensor != nil {
				batch := nativeSensor.Poll(time.Now().UTC())
				wasReady := sensorReady
				sensorReady = batch.State == "sensor_ready"
				if processor != nil {
					if batch.Changed || wasReady && !sensorReady {
						if e := processor.ResetSource(fmt.Sprintf("sensor-%d-%d", batch.Epoch, time.Now().UnixNano())); e != nil {
							return e
						}
					}
					if !batch.CheckedAt.Equal(bindingCheck) || wasReady != sensorReady || batch.Changed {
						bindings := batch.Bindings
						if !sensorReady {
							bindings = nil
						}
						current, e := processor.UpdateBindings(bindings, time.Now().UTC())
						if e != nil {
							sensorReady = false
							current, _ = processor.UpdateBindings(nil, time.Now().UTC())
							batch.State = "sensor_binding_snapshot_rejected"
						}
						if e = controller.ReconcileAssetBindings(current, time.Now().UTC()); e != nil {
							return e
						}
						bindingCheck = batch.CheckedAt
					}
					if sensorReady {
						for _, input := range batch.Inputs {
							effects, e := processor.Feed(input.Data, input.Channel, time.Now().UTC())
							if e != nil {
								queue.MarkLoss(time.Now())
							}
							if e = applySensor(effects); e != nil {
								return e
							}
						}
					}
				}
				status := noc.SensorSnapshot{State: batch.State, Epoch: batch.Epoch, Flows: []sensor.FlowView{}}
				if !batch.LastMetadata.IsZero() {
					at := batch.LastMetadata
					status.LastMetadata = &at
				}
				if processor != nil {
					status.Flows = processor.FlowViews()
				}
				controller.SetSensorState(status)
				if batch.Overloaded {
					queue.MarkLoss(time.Now())
				}
			}
			sample, epoch, ok := queue.Take(time.Now())
			if !ok || detector == nil {
				continue
			}
			blocks, risk, err := detector.ProbeLocal(sample)
			// Commit and confirm effects admitted by the local policy.
			if err == nil {
				if err = apply(blocks, risk, sample, epoch); err != nil {
					return err
				}
			} else if errors.Is(err, policy.ErrCapacity) {
				queue.MarkLoss(time.Now())
			}
		}
	}
}
