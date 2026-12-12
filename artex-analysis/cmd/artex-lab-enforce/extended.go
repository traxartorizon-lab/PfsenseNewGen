// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"errors"
	"fmt"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
)

// Preserve the TAP identities whenever PF cleanup cannot be proved complete;
// dangling rules must never outlive the interfaces they were checked against.
func cleanupExtended(pfCleanup, networkCleanup func() error) (bool, error) {
	if pfCleanup != nil {
		if err := pfCleanup(); err != nil {
			return true, errors.Join(errors.New("extended_lab_taps_retained_for_cleanup"), err)
		}
	}
	return false, networkCleanup()
}

// Fixed synthetic endpoint bindings exercise policy admission without claiming
// that TAP traffic identified a compromised endpoint or authenticated an asset.
func extendedQuarantine(now time.Time) ([]policy.Block, error) {
	cfg := policy.Config{Mode: "simulate", LANCIDRs: []string{"192.0.2.0/24", "2001:db8:100::/64"}, InternalInterfaces: []string{"lab-lan"}, WANInterfaces: []string{"lab-wan"}, TTLSeconds: map[string]int{"suspected": 30, "high": 30, "critical": 30}, MaxEpisodeSeconds: 60, MaxEventAgeSeconds: 30, FutureSkewSeconds: 1, MaxEventBytes: 4096, MaxActiveBlocks: 8, MaxNewBlocksPerMinute: 8, MaxRememberedEvents: 32, MaxAssetBindings: 4, Collectors: map[string][]string{"fixed-endpoint-lab": {"lan_compromise"}}}
	for _, ip := range []string{"192.0.2.10", "2001:db8:100::10"} {
		cfg.AssetBindings = append(cfg.AssetBindings, policy.Binding{IP: ip, AssetID: "fixed-lab-client", BindingID: "fixed-lab-binding", Generation: 1, ValidUntil: now.Add(time.Minute).Format(time.RFC3339Nano)})
	}
	engine, err := policy.New(cfg)
	if err != nil {
		return nil, err
	}
	var blocks []policy.Block
	for i, ip := range []string{"192.0.2.10", "2001:db8:100::10"} {
		event := policy.Event{ID: fmt.Sprintf("extended-host-%d", i), EvidenceID: fmt.Sprintf("extended-evidence-%d", i), ObservedAt: now.Format(time.RFC3339Nano), Detector: "lan_compromise", Risk: "high", SubjectIP: ip, Interface: "lab-lan", Attribution: "endpoint_binding", AssetID: "fixed-lab-client", BindingID: "fixed-lab-binding"}
		result := engine.Ingest(event, policy.Channel{CollectorID: "fixed-endpoint-lab"}, now, policy.Options{OnlyActions: []string{"quarantine_host"}})
		if result.Status != "would_block" || len(result.Actions) != 1 {
			return nil, errors.New("extended_quarantine_admission_failed")
		}
		blocks = append(blocks, result.Actions...)
	}
	return blocks, nil
}
