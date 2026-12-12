//go:build freebsd

// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/labnet"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/labpf"
)

// This opt-in harness changes only its two fresh TAPs and fixed private child
// anchors. A missing existing NAT hook is an error, never permission to add one.
func runExtendedPF() (err error) {
	self, e := os.Executable()
	if e != nil || self != helperPath || os.Getuid() != 0 || os.Geteuid() != 0 {
		return errors.New("fixed_root_lab_installation_required")
	}
	if _, e = trustedPath(helperPath, true); e != nil {
		return e
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 75*time.Second)
	defer cancel()
	network := labnet.NewExtended(ctx)
	var adapter *labpf.Extended
	proof := map[string]any{"status": "failed", "labOnly": true, "productionTrafficTested": false, "syntheticEndpointBindings": true, "syntheticQuarantineObservations": true, "tcpNATCoverage": "partial_syn_synack_only", "tcpEstablishedDataExchange": "pending", "tcpEstablishedSessionTested": false, "applicationUploadTested": false, "existingSessionInvalidationTested": false, "nativeProductionAdapterTested": false, "transport": "two_owned_taps", "cloudRequests": 0}
	defer func() {
		proof["lanTAP"], proof["wanTAP"] = network.LAN(), network.WAN()
		var pfCleanup func() error
		if adapter != nil {
			pfCleanup = func() error { return errors.Join(adapter.Cleanup(), adapter.VerifyUnchangedMain()) }
		}
		retained, cleanupErr := cleanupExtended(pfCleanup, network.Cleanup)
		if adapter != nil {
			proof["pfAudit"] = adapter.Audit()
		}
		proof["cleanupCompleted"] = cleanupErr == nil
		if retained {
			proof["tapsRetainedForCleanup"] = true
		}
		err = errors.Join(err, cleanupErr)
		if err == nil {
			proof["status"] = "passed"
			proof["mainFilterAndNATUnchanged"] = true
		}
		err = errors.Join(err, json.NewEncoder(os.Stdout).Encode(proof))
	}()
	if e = network.Setup(); e != nil {
		return e
	}
	adapter, e = labpf.NewExtended(network.LAN(), network.WAN())
	if e != nil {
		return e
	}
	if e = adapter.Install(); e != nil {
		return e
	}
	for _, source := range []byte{10, 11} {
		if e = network.TCPNAT(source, true); e != nil {
			return e
		}
		if e = network.Echo6(source, true); e != nil {
			return e
		}
	}
	proof["tcpSYNTranslated"] = true
	proof["tcpSYNACKReverseTranslated"] = true
	proof["ipv6EchoBaseline"] = true
	blocks, e := extendedQuarantine(time.Now().UTC())
	if e != nil {
		return e
	}
	if e = adapter.ApplyQuarantine(blocks, time.Now().UTC()); e != nil {
		return e
	}
	if e = network.TCPNAT(10, false); e != nil {
		return e
	}
	if e = network.Echo6(10, false); e != nil {
		return e
	}
	if e = network.TCPNAT(11, true); e != nil {
		return e
	}
	if e = network.Echo6(11, true); e != nil {
		return e
	}
	proof["lanIPv4AndIPv6QuarantineBlocked"] = true
	proof["controlUnaffectedDuringQuarantine"] = true
	if e = adapter.ReleaseQuarantine(); e != nil {
		return e
	}
	if e = network.TCPNAT(10, true); e != nil {
		return e
	}
	if e = network.Echo6(10, true); e != nil {
		return e
	}
	proof["manualReleaseRestored"] = true
	started := time.Now().UTC()
	blocks, e = extendedQuarantine(started)
	if e != nil {
		return e
	}
	if e = adapter.ApplyQuarantine(blocks, started); e != nil {
		return e
	}
	if e = network.TCPNAT(10, false); e != nil {
		return e
	}
	timer := time.NewTimer(time.Until(started.Add(labpf.MaxLease + 100*time.Millisecond)))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return errors.New("extended_lab_interrupted")
	case <-timer.C:
	}
	if e = adapter.Expire(time.Now().UTC()); e != nil {
		return e
	}
	if e = network.TCPNAT(10, true); e != nil {
		return e
	}
	if e = network.Echo6(10, true); e != nil {
		return e
	}
	proof["boundedExpiryRestored"] = true
	return adapter.VerifyUnchangedMain()
}
