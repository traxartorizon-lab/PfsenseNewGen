// SPDX-License-Identifier: AGPL-3.0-only
package noc

import (
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
	"time"
)

// ReconcileAssetBindings is an internal trusted-collector operation, never an
// operator/API command. Missing/changed leases release only our own quarantine.
// The durable block expiry never outlives the checked binding, including after
// a crash while the DHCP source is unavailable.
func (c *Controller) ReconcileAssetBindings(bindings []policy.Binding, now time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.checkNow(now) != nil || len(bindings) > 2048 {
		return ErrObservation
	}
	current := map[string]policy.Binding{}
	for _, b := range bindings {
		until, e := time.Parse(time.RFC3339Nano, b.ValidUntil)
		if e != nil || !until.After(now) || b.Generation == 0 || !tokenPattern.MatchString(b.AssetID) || !tokenPattern.MatchString(b.BindingID) || current[b.IP].IP != "" {
			return ErrObservation
		}
		current[b.IP] = b
	}
	for i, block := range c.state.Blocks {
		if block.Action != "quarantine_host" {
			continue
		}
		binding, ok := current[block.IP]
		until, _ := time.Parse(time.RFC3339Nano, binding.ValidUntil)
		expiry := block.ExpiresAt
		changed := !ok || binding.AssetID != block.AssetID || binding.BindingID != block.BindingID || binding.Generation != block.Generation
		if changed {
			if block.BindingInvalidated {
				continue
			}
			next := clone(c.state)
			next.Blocks[i].BindingInvalidated = true
			if err := c.begin(next, i, "expired", "expire", "trusted_local_collector", "asset_binding_changed_or_expired", now); err != nil {
				return err
			}
			continue
		}
		if until.Before(expiry) {
			expiry = until
		}
		if !expiry.Before(block.ExpiresAt) {
			continue
		}
		next := clone(c.state)
		next.Blocks[i].ExpiresAt = expiry.UTC()
		next.Blocks[i].Policy.ExpiresAt = expiry.UTC().Format(time.RFC3339Nano)
		status := "blocked"
		if !expiry.After(now) {
			status = "expired"
		}
		if err := c.begin(next, i, status, "reconcile", "trusted_local_collector", "asset_binding_expiry_capped", now); err != nil {
			return err
		}
	}
	return nil
}
