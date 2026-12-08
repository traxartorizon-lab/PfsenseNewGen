//go:build freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"errors"
	"fmt"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/labnet"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/labpf"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	installDir = "/usr/local/share/pfsense-ligth-lab"
	helperPath = installDir + "/pfenforce"
	ifconfig   = "/sbin/ifconfig"
)

type labNetwork struct {
	network *labnet.Network
	adapter *labpf.Adapter
}

func (s *labNetwork) cleanup() error {
	var failures []error
	if s.adapter != nil {
		if err := s.adapter.Cleanup(); err != nil {
			failures = append(failures, fmt.Errorf("adapter_cleanup: %w", err))
		}
	}
	if err := s.network.Cleanup(); err != nil {
		failures = append(failures, fmt.Errorf("network_cleanup: %w", err))
	}
	if s.adapter != nil {
		if err := s.adapter.VerifyUnchangedMain(); err != nil {
			failures = append(failures, fmt.Errorf("main_verify: %w", err))
		}
	}
	if len(failures) != 0 {
		return fmt.Errorf("lab_cleanup_failed: %w", errors.Join(failures...))
	}
	return nil
}

func trustedPath(path string, regular bool) (os.FileInfo, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("unsafe_installation")
	}
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	current := "/"
	for i := -1; i < len(parts); i++ {
		if i >= 0 {
			current = filepath.Join(current, parts[i])
		}
		info, err := os.Lstat(current)
		if err != nil {
			return nil, errors.New("unsafe_installation")
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != 0 || info.Mode().Perm()&0022 != 0 || info.Mode()&os.ModeSymlink != 0 {
			return nil, errors.New("unsafe_installation")
		}
		if i == len(parts)-1 {
			if regular && !info.Mode().IsRegular() || !regular && !info.IsDir() {
				return nil, errors.New("unsafe_installation")
			}
			return info, nil
		}
		if !info.IsDir() {
			return nil, errors.New("unsafe_installation")
		}
	}
	return nil, errors.New("unsafe_installation")
}

func readTrusted(path string, limit int64) ([]byte, error) {
	info, err := trustedPath(path, true)
	if err != nil || info.Size() > limit {
		return nil, errors.New("invalid_lab_resource")
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New("invalid_lab_resource")
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		return nil, errors.New("invalid_lab_resource")
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("invalid_lab_resource")
	}
	return data, nil
}

func actionBlock(blocks []policy.Block, action string) (policy.Block, error) {
	for _, b := range blocks {
		if b.Action == action {
			return b, nil
		}
	}
	return policy.Block{}, errors.New("lab_intent_missing")
}
func (s *labNetwork) apply(blocks []policy.Block, now time.Time) error {
	for _, b := range blocks {
		if err := s.adapter.Apply(b, now); err != nil {
			return fmt.Errorf("lab_pf_apply_failed: %w", err)
		}
	}
	return nil
}
func (s *labNetwork) release(pipeline *nativePipeline, b policy.Block) error {
	released, err := pipeline.engine.Release(b.Action, b.IP, b.Revision, time.Now().UTC())
	if err != nil || !released {
		return errors.New("native_manual_release_failed")
	}
	if err := s.adapter.Release(b.Action, b.Revision); err != nil {
		return errors.New("lab_pf_manual_release_failed")
	}
	return nil
}

func runLab() (result proof, err error) {
	result = proof{Status: "failed", LabOnly: true, SyntheticObservations: true, SyntheticAnalyzer: true, AnalysisBackend: "fixture", Transport: "tap", LeaseSeconds: 10}
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return result, errors.New("root_required")
	}
	self, selfErr := os.Executable()
	if selfErr != nil || self != helperPath {
		return result, errors.New("fixed_installation_required")
	}
	for _, path := range []string{helperPath, installDir + "/agent", installDir + "/policy.json", installDir + "/eveconf.json", installDir + "/eve.jsonl", ifconfig} {
		info, checkErr := trustedPath(path, true)
		if checkErr != nil || strings.HasPrefix(path, installDir+"/") && info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
			return result, errors.New("unsafe_installation")
		}
	}
	policyData, err := readTrusted(installDir+"/policy.json", 65536)
	if err != nil {
		return result, err
	}
	rulesData, err := readTrusted(installDir+"/eveconf.json", 65536)
	if err != nil {
		return result, err
	}
	fixture, err := readTrusted(installDir+"/eve.jsonl", 8*1024*1024)
	if err != nil {
		return result, err
	}
	pipeline, err := newPipeline(policyData, rulesData, fixture)
	if err != nil {
		return result, err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	s := &labNetwork{network: labnet.New(ctx)}
	defer func() {
		if cleanupErr := s.cleanup(); cleanupErr != nil {
			err = errors.Join(err, cleanupErr)
			result.CleanupCompleted = false
		} else {
			result.CleanupCompleted = true
		}
	}()
	if setupErr := s.network.Setup(); setupErr != nil {
		result.TAPUserOpen = s.network.UserOpen()
		return result, setupErr
	}
	result.TAPUserOpen = s.network.UserOpen()
	result.IsolatedVirtualInterface = true
	s.adapter, err = labpf.New(s.network.Interface())
	if err != nil {
		return result, fmt.Errorf("lab_pf_preflight_failed: %w", err)
	}
	if err := s.adapter.Install(); err != nil {
		return result, fmt.Errorf("lab_pf_install_failed: %w", err)
	}
	if err := s.network.Probe(9, false, true); err != nil {
		return result, err
	}
	if err := s.network.Probe(10, false, true); err != nil {
		return result, err
	}
	if err := s.network.Probe(10, true, true); err != nil {
		return result, err
	}
	result.ActualPackets, result.BaselinePassed, result.UploadForwardingVerified = true, true, true
	blocks, err := pipeline.observe(0, time.Now().UTC())
	if err != nil {
		return result, err
	}
	result.NativeIntents = len(blocks)
	source, err := actionBlock(blocks, "block_source")
	if err != nil {
		return result, err
	}
	destination, err := actionBlock(blocks, "block_destination")
	if err != nil {
		return result, err
	}
	if err := s.apply([]policy.Block{source}, time.Now().UTC()); err != nil {
		return result, err
	}
	if err := s.network.Probe(9, false, false); err != nil {
		return result, err
	}
	if err := s.network.Probe(10, false, true); err != nil {
		return result, err
	}
	if err := s.network.Probe(10, true, true); err != nil {
		return result, err
	}
	result.IngressBlocked = true
	if err := s.apply([]policy.Block{destination}, time.Now().UTC()); err != nil {
		return result, err
	}
	if err := s.release(pipeline, source); err != nil {
		return result, err
	}
	if err := s.network.Probe(10, true, false); err != nil {
		return result, err
	}
	if err := s.network.Probe(10, false, true); err != nil {
		return result, err
	}
	result.EgressBlocked, result.PartialReleaseVerified = true, true
	result.LocalPreventionBlocked, result.ControlUnaffected = true, true
	if err := s.release(pipeline, destination); err != nil {
		return result, err
	}
	if err := s.network.Probe(9, false, true); err != nil {
		return result, err
	}
	if err := s.network.Probe(10, false, true); err != nil {
		return result, err
	}
	if err := s.network.Probe(10, true, true); err != nil {
		return result, err
	}
	result.ManualReleaseRestored = true
	fresh, err := pipeline.analyzeFixture(ctx, time.Now().UTC())
	if err != nil {
		return result, err
	}
	result.RestrictedAnalysisValidated = true
	for _, b := range fresh {
		if b.Revision <= blocks[0].Revision {
			return result, errors.New("native_revision_not_fresh")
		}
	}
	started := time.Now().UTC()
	if err := s.apply(fresh, started); err != nil {
		return result, err
	}
	if err := s.network.Probe(9, false, false); err != nil {
		return result, err
	}
	if err := s.network.Probe(10, true, false); err != nil {
		return result, err
	}
	if err := s.network.Probe(10, false, true); err != nil {
		return result, err
	}
	result.FreshRevisionBlocked = true
	delay := time.Until(started.Add(10*time.Second + 100*time.Millisecond))
	if delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return result, errors.New("lab_interrupted")
		}
	}
	if err := s.adapter.Expire(time.Now().UTC()); err != nil {
		return result, errors.New("lab_pf_expiry_failed")
	}
	if err := s.network.Probe(9, false, true); err != nil {
		return result, err
	}
	if err := s.network.Probe(10, false, true); err != nil {
		return result, err
	}
	if err := s.network.Probe(10, true, true); err != nil {
		return result, err
	}
	result.TTLRestored = true
	if err := s.adapter.VerifyUnchangedMain(); err != nil {
		return result, errors.New("main_rules_changed")
	}
	result.MainRulesUnchanged = true
	result.Status = "passed"
	return result, nil
}
