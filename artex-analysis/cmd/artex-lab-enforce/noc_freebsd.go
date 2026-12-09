//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/labnet"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/labpf"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/noc"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/noclocal"
)

// This daemon deliberately retains the verified LAB address/interface boundary.
// Its periodic fixture is never represented as a live sensor or AI judgment.
type nocBackend struct {
	adapter *labpf.Adapter
	iface   string
}

func (b nocBackend) Set(block noc.Block, present bool) error {
	if block.Interface != b.iface || block.Action != block.Policy.Action || block.IP != block.Policy.IP {
		return errors.New("noc_backend_scope")
	}
	return b.adapter.OperatorReconcile(block.Policy, block.Revision, present, time.Now().UTC())
}

type nocLab struct {
	controller *noc.Controller
	store      *noclocal.Store
	network    *labnet.Network
	backend    noc.Backend
	pipeline   *nativePipeline
	generation uint64
	sourceRev  uint64
	serveStop  context.CancelFunc
	serveDone  chan error
	nativeMode bool
}

func (s *nocLab) observe(ttl time.Duration) error {
	now := time.Now().UTC()
	blocks, err := s.pipeline.observe(s.generation, now)
	if err != nil {
		return err
	}
	s.generation++
	for _, block := range blocks {
		if s.sourceRev >= noc.MaxRevision {
			return noc.ErrCapacity
		}
		s.sourceRev++
		// Persisted source sequence survives a new in-memory policy engine.
		// The trusted fixture's unique event includes that sequence as well.
		block.Revision = s.sourceRev
		block.EventID = fmt.Sprintf("noc-lab-%d-%s", s.sourceRev, block.Action)
		block.EvidenceID = fmt.Sprintf("noc-lab-evidence-%d", s.sourceRev)
		if ttl > 0 {
			block.ExpiresAt = now.Add(ttl).Format(time.RFC3339Nano)
		}
		if err = s.controller.Observe(noc.Observation{Block: block, Interface: s.network.Interface(), Risk: "high", ObservedAt: now}, now); err != nil {
			return err
		}
	}
	return nil
}

func (s *nocLab) load() error {
	state, err := s.store.Load()
	if err != nil {
		return err
	}
	for _, block := range state.Blocks {
		if block.Interface != s.network.Interface() {
			return errors.New("noc_persisted_interface_changed")
		}
		if block.SourceRevision > s.sourceRev {
			s.sourceRev = block.SourceRevision
		}
	}
	s.generation = s.sourceRev + 1
	s.controller, err = noc.New(state, s.backend, s.store)
	if err != nil {
		return err
	}
	return s.controller.Tick(time.Now().UTC())
}

func (s *nocLab) start(ctx context.Context) error {
	if err := s.store.PrepareSocket(); err != nil {
		return err
	}
	serveCtx, cancel := context.WithCancel(ctx)
	s.serveStop, s.serveDone = cancel, make(chan error, 1)
	go func() { s.serveDone <- noclocal.Serve(serveCtx, s.controller) }()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Lstat(noclocal.SocketPath); err == nil {
			return nil
		}
		select {
		case err := <-s.serveDone:
			s.serveDone = nil
			cancel()
			return errors.Join(errors.New("noc_listener_failed"), err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	return errors.New("noc_listener_timeout")
}

func (s *nocLab) stop() error {
	if s.serveStop == nil {
		return nil
	}
	s.serveStop()
	s.serveStop = nil
	if s.serveDone == nil {
		return nil
	}
	err := <-s.serveDone
	s.serveDone = nil
	return err
}

func runNOC(selftest bool) (err error) {
	self, e := os.Executable()
	if e != nil || self != helperPath || os.Getuid() != 0 || os.Geteuid() != 0 {
		return errors.New("fixed_root_lab_installation_required")
	}
	for _, path := range []string{helperPath, installDir + "/policy.json", installDir + "/eveconf.json", installDir + "/eve.jsonl"} {
		if _, e = trustedPath(path, true); e != nil {
			return e
		}
	}
	policy, e := readTrusted(installDir+"/policy.json", 65536)
	if e != nil {
		return e
	}
	rules, e := readTrusted(installDir+"/eveconf.json", 65536)
	if e != nil {
		return e
	}
	fixture, e := readTrusted(installDir+"/eve.jsonl", 8*1024*1024)
	if e != nil {
		return e
	}
	pipeline, e := newPipeline(policy, rules, fixture)
	if e != nil {
		return e
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	store, e := noclocal.OpenStore()
	if e != nil {
		return e
	}
	defer store.Close()
	network := labnet.New(ctx)
	defer func() { err = errors.Join(err, network.Cleanup()) }()
	if e = network.Setup(); e != nil {
		return e
	}
	adapter, e := labpf.New(network.Interface())
	if e != nil {
		return e
	}
	defer func() { err = errors.Join(err, adapter.Cleanup(), adapter.VerifyUnchangedMain()) }()
	if e = adapter.Install(); e != nil {
		return e
	}
	s := &nocLab{store: store, network: network, backend: nocBackend{adapter, network.Interface()}, pipeline: pipeline}
	defer func() { err = errors.Join(err, s.stop()) }()
	if e = s.load(); e != nil {
		return e
	}
	if e = s.observe(time.Hour); e != nil {
		return e
	}
	if e = s.start(ctx); e != nil {
		return e
	}
	if selftest {
		return s.selftest(ctx)
	}
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{"status": "ready", "mode": "synthetic_lab", "socket": noclocal.SocketPath, "liveSensor": false, "realAI": false})
	tick, sample := time.NewTicker(2*time.Second), time.NewTicker(30*time.Second)
	defer tick.Stop()
	defer sample.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case e := <-s.serveDone:
			s.serveDone = nil
			return errors.Join(errors.New("noc_listener_stopped"), e)
		case <-tick.C:
			if e = s.controller.Tick(time.Now().UTC()); e != nil {
				return e
			}
		case <-sample.C:
			if e = s.observe(time.Hour); e != nil {
				return e
			}
		}
	}
}
