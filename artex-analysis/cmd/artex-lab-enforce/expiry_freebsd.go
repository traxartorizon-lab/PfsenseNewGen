//go:build freebsd && amd64

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/noclocal"
)

func expiryChild(ctx context.Context) error {
	path := installDir + "/artexd-expiry-check"
	if _, err := trustedPath(path, true); err != nil {
		return err
	}
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(bounded, path, "--expire-once")
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin", "LC_ALL=C", "GOMEMLIMIT=96MiB"}
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	cmd.WaitDelay = time.Second
	if cmd.Run() != nil || bounded.Err() != nil {
		return errors.New("independent_expiry_process_failed")
	}
	return nil
}

// Stops normal reconciliation, tests the separate process, then checks actual
// source/upload/control packets. This is a primitive test, not supervision or
// a production process-crash test. All addresses are fixed documentation IPs.
func (s *nocLab) expirySelftest(ctx context.Context) (err error) {
	if !s.nativeMode {
		return errors.New("native_scope_required")
	}
	if e := s.packets(false); e != nil {
		return e
	}
	// Remove only this LAB address from the owned source table. A removal-only
	// recovery must not recreate it despite a still-live desired journal entry.
	if _, e := trustedPath("/sbin/pfctl", true); e != nil {
		return e
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	cmd := exec.CommandContext(bounded, "/sbin/pfctl", "-t", "AI_SUSPECT_SOURCES", "-T", "delete", "203.0.113.9")
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	cmd.WaitDelay = time.Second
	e := cmd.Run()
	cancel()
	if e != nil {
		return errors.New("owned_source_delete_failed")
	}
	if e = s.store.Close(); e != nil {
		return e
	}
	if e = expiryChild(ctx); e != nil {
		return e
	}
	if e = s.network.Probe(9, false, true); e != nil {
		return errors.New("expiry_created_absent_block")
	}
	if e = s.network.Probe(10, true, false); e != nil {
		return errors.New("expiry_removed_unexpired_upload_block")
	}
	if e = s.network.Probe(10, false, true); e != nil {
		return errors.New("expiry_control_changed")
	}
	store, e := noclocal.OpenDefenseStore()
	if e != nil {
		return e
	}
	s.store = store
	defer store.Close()
	if e = s.load(); e != nil {
		return e
	}
	if e = s.observe(6 * time.Second); e != nil {
		return e
	}
	if e = s.store.Close(); e != nil {
		return e
	}
	time.Sleep(6500 * time.Millisecond)
	if e = s.packets(false); e != nil {
		return errors.New("kernel_effect_did_not_survive_stopped_controller")
	}
	if e = expiryChild(ctx); e != nil {
		return e
	}
	if e = s.packets(true); e != nil {
		return errors.New("independent_expiry_did_not_restore_packets")
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"independentExpiry": "passed", "separateProcess": true, "normalControllerStopped": true, "doesNotCreateAbsentLiveBlock": true, "unexpiredUploadPreserved": true, "expiredSourceAndUploadRestored": true, "controlUnaffected": true, "modelStarted": false, "productionSupervisorTested": false, "labOnly": true})
}
