// SPDX-License-Identifier: AGPL-3.0-only
package labpf

import (
	"strings"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
)

type operationMode uint8

const (
	unusedMode operationMode = iota
	regularMode
	operatorMode
)

// At most two records are retained, one per fixed action. Block preserves the
// original policy revision and evidence; revision is the separate operator CAS.
type operatorIntent struct {
	block            policy.Block
	revision         uint64
	present, pending bool
	deadline         time.Time
}

// OperatorReconcile applies an authenticated ROOT/LAB service's persisted
// desired intent. It is not a model or raw event admission API. The service
// must persist the desired operation first and retry an error with the same
// original block, operator revision and desired state: PF may already have
// changed. Unlike Apply, retries deliberately do not consume evidence again.
// Enables retain the original expiry, capped at 24 hours; Expire still requires
// service ticks and provides no watchdog after process death.
func (a *Adapter) OperatorReconcile(block policy.Block, operatorRevision uint64, present bool, now time.Time) error {
	if a == nil {
		return ErrScope
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.installed || a.closed {
		return ErrNotInstalled
	}
	if a.mode == regularMode {
		return ErrModeConflict
	}
	table := tableFor(block.Action)
	expires, err := time.Parse(time.RFC3339Nano, block.ExpiresAt)
	if table == "" || block.Alias != table || block.IP != AttackerIP || block.Family != 4 || block.ApplicationStatus != "simulation_only" ||
		block.Revision == 0 || block.Revision > policy.MaxSafeInteger || operatorRevision == 0 || !idPattern.MatchString(block.EventID) || !idPattern.MatchString(block.EvidenceID) ||
		block.StateInvalidation != (policy.StateInvalidation{Intent: "matching_remote_states", Remote: AttackerIP}) ||
		err != nil || now.IsZero() || now.Before(a.lastNow) || present && (!expires.After(now) || expires.After(now.Add(24*time.Hour))) {
		return ErrInvalidBlock
	}
	previous, known := a.operators[block.Action]
	if known && (operatorRevision < previous.revision || operatorRevision == previous.revision && (block != previous.block || present != previous.present)) {
		return ErrStaleRevision
	}
	a.mode = operatorMode
	if a.operators == nil {
		a.operators = make(map[string]operatorIntent, 2)
	}
	// Reserve the CAS before any possible kernel side effect, including failure.
	// A pending enable also retains its deadline so Tick can remove an uncertain
	// successful add even when the caller has not yet retried it.
	a.operators[block.Action] = operatorIntent{block: block, revision: operatorRevision, present: present, pending: true, deadline: expires}
	if present {
		a.leases[block.Action] = lease{revision: operatorRevision, deadline: expires}
	}
	a.lastNow = now
	return a.reconcileOperatorKernel(block.Action, present)
}

func (a *Adapter) readOperatorTable(table string) (bool, error) {
	output, err := a.run([]string{"-a", Anchor, "-t", table, "-T", "show"}, nil)
	if err != nil {
		return false, err
	}
	fields := strings.Fields(string(output))
	if len(fields) == 0 {
		return false, nil
	}
	if len(fields) == 1 && fields[0] == AttackerIP {
		return true, nil
	}
	return false, ErrOccupied
}

func (a *Adapter) operatorOwnership() error {
	if err := a.verifyMain(); err != nil {
		return err
	}
	// Reconciliation permits an uncertain add/delete of our one fixed address,
	// while still refusing missing tables, foreign entries, names or rules.
	tables, err := a.ownedTables(false)
	if err != nil {
		return err
	}
	if len(tables) != 2 {
		return ErrOccupied
	}
	return nil
}

func (a *Adapter) reconcileOperatorKernel(action string, want bool) error {
	if err := a.guard(); err != nil {
		return ErrScope
	}
	if err := a.operatorOwnership(); err != nil {
		return err
	}
	table := tableFor(action)
	present, err := a.readOperatorTable(table)
	if err != nil {
		return err
	}
	if present != want {
		verb := "delete"
		if want {
			verb = "add"
		}
		if _, err := a.run([]string{"-a", Anchor, "-t", table, "-T", verb, AttackerIP}, nil); err != nil {
			return err
		}
	}
	if err := a.verifyTable(table, want); err != nil {
		return err
	}
	if err := a.operatorOwnership(); err != nil {
		return err
	}
	intent := a.operators[action]
	if want {
		a.leases[action] = lease{revision: intent.revision, deadline: intent.deadline}
	} else {
		delete(a.leases, action)
	}
	intent.pending = false
	a.operators[action] = intent
	return nil
}

// Caller holds the adapter mutex. Automatic expiry changes effective kernel
// presence without changing the persisted operator CAS or renewing its TTL.
func (a *Adapter) expireOperator(now time.Time) error {
	if err := a.operatorOwnership(); err != nil {
		return err
	}
	for _, action := range []string{"block_source", "block_destination"} {
		intent, known := a.operators[action]
		if !known {
			continue
		}
		entry, leased := a.leases[action]
		due := intent.present && leased && !now.Before(entry.deadline) || !intent.present && intent.pending
		if !due {
			continue
		}
		intent.pending = true
		a.operators[action] = intent
		if err := a.reconcileOperatorKernel(action, false); err != nil {
			return err
		}
	}
	a.lastNow = now
	return a.verifyMain()
}
