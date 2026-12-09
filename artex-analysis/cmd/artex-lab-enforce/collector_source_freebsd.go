//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	analysis "github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/behavior"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/labnet"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/labpf"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/noc"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
)

// Tests kernel-produced metadata and the resulting source containment on a new
// isolated TAP. No fixture log is injected and no remote traffic is sent.
func runCollectorSource() (err error) {
	self, e := os.Executable()
	if e != nil || self != helperPath || os.Getuid() != 0 || os.Geteuid() != 0 {
		return errors.New("fixed_root_lab_installation_required")
	}
	if !behavior.NativeProducerSecure() {
		return errors.New("trusted_native_producer_required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	network := labnet.New(ctx)
	defer func() { err = errors.Join(err, network.Cleanup()) }()
	if e = network.Setup(); e != nil {
		return e
	}
	tail, e := behavior.OpenTail()
	if e != nil {
		return e
	}
	defer tail.Close()
	data, e := readTrusted(installDir+"/policy.json", 65536)
	if e != nil {
		return e
	}
	cfg, e := policy.ParseConfig(data)
	if e != nil {
		return e
	}
	cfg.Collectors = map[string][]string{"pf-local": {"external_probe"}}
	engine, e := policy.New(cfg)
	if e != nil {
		return e
	}
	detector, e := behavior.NewDetector(engine, analysis.NewAnalyzer(analysis.NewStatisticalProvider()), map[string]string{network.Interface(): "wan"})
	if e != nil {
		return e
	}
	window := behavior.NewWindow()
	queue := behavior.NewQueue()
	queue.SetEnabled(true, time.Now())
	if e = network.MetadataProbes(); e != nil {
		return e
	}
	count, signals := 0, 0
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for count < 12 {
		select {
		case <-ctx.Done():
			return fmt.Errorf("native_metadata_timeout_records_%d_signals_%d", count, signals)
		case <-ticker.C:
			lines, e := tail.Poll()
			if e != nil {
				return e
			}
			for _, line := range lines {
				r, at, e := behavior.ParseLocalLine(line, time.Now())
				if e != nil || r.Interface != network.Interface() || r.Source.String() != "203.0.113.9" || r.Destination.String() != "203.0.113.1" || r.Protocol != "UDP" || r.SourcePort != 40000 || r.DestinationPort < 45001 || r.DestinationPort > 45012 {
					continue
				}
				count++
				sample, e := window.Add(r, at)
				if e != nil {
					return e
				}
				if sample != nil {
					signals++
					if e = queue.Offer(*sample, time.Now()); e != nil {
						return e
					}
				}
			}
		}
	}
	if !behavior.NativeProducerSecure() {
		return errors.New("native_producer_changed")
	}
	sample, epoch, ok := queue.Take(time.Now())
	if !ok || !queue.Current(epoch) {
		return errors.New("fresh_native_signal_required")
	}
	blocks, risk, e := detector.Probe(ctx, sample)
	if e != nil || len(blocks) != 1 || risk != "high" || blocks[0].IP != "203.0.113.9" || blocks[0].Action != "block_source" {
		return errors.New("native_statistical_analysis_failed")
	}
	if e = collectorContainmentProof(network, blocks[0], risk, sample.ObservedAt); e != nil {
		return e
	}
	if e = network.Cleanup(); e != nil {
		return e
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"status": "passed", "controlledLabTraffic": true, "kernelProducedMetadata": true, "trustedProducer": true, "records": count, "signals": signals, "classifier": "artex_statistical", "risk": risk, "automaticSourceContainment": true, "controlUnaffected": true, "nocTemporaryReleaseRestoredTraffic": true, "childAnchorOnly": true, "testJournalInMemory": true, "firewallEffectsApplied": true, "cloudRequests": 0, "productionTrafficTested": false, "tapCleaned": true})
}

type collectorProofStore struct{ encoded []byte }

func (s *collectorProofStore) Save(state noc.State) error {
	data, err := json.Marshal(state)
	if err == nil {
		s.encoded = data
	}
	return err
}

func collectorContainmentProof(network *labnet.Network, block policy.Block, risk string, at time.Time) (err error) {
	adapter, e := labpf.New(network.Interface())
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, adapter.Cleanup(), adapter.VerifyUnchangedMain()) }()
	if e = adapter.Install(); e != nil {
		return e
	}
	if e = network.Probe(9, false, true); e != nil {
		return fmt.Errorf("source_baseline: %w", e)
	}
	controller, e := noc.New(noc.State{}, nocBackend{adapter, network.Interface()}, &collectorProofStore{})
	if e != nil {
		return e
	}
	if e = controller.Observe(noc.Observation{Block: block, Interface: network.Interface(), OriginInterface: network.Interface(), Risk: risk, ObservedAt: at}, time.Now().UTC()); e != nil {
		return e
	}
	if e = network.Probe(9, false, false); e != nil {
		return fmt.Errorf("source_automatic_block: %w", e)
	}
	if e = network.Probe(10, false, true); e != nil {
		return fmt.Errorf("source_control: %w", e)
	}
	snapshot := controller.Snapshot(time.Now().UTC())
	if !snapshot.Healthy || len(snapshot.Blocks) != 1 || snapshot.Blocks[0].Status != "blocked" || snapshot.Blocks[0].OriginInterface != network.Interface() {
		return errors.New("source_block_not_confirmed")
	}
	_, e = controller.Execute(noc.Command{Action: "release_temporary", BlockID: snapshot.Blocks[0].ID, ExpectedRevision: snapshot.Blocks[0].Revision, Minutes: 15, Reason: "Controlled laboratory source verified", RequestID: "kernel-source-proof-release"}, noc.Actor{Name: "root-lab-operator", CanRead: true, CanWrite: true}, time.Now().UTC())
	if e != nil {
		return e
	}
	if e = network.Probe(9, false, true); e != nil {
		return fmt.Errorf("source_release: %w", e)
	}
	return nil
}
