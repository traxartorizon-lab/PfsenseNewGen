// SPDX-License-Identifier: AGPL-3.0-only
package update

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

const labHost = "12345678-1234-1234-1234-123456789abc"
const otherHost = "abcdef12-1234-1234-1234-123456789abc"

type scopedDisk struct {
	*transactionDisk
	uuid string
	err  error
}

func (d *scopedDisk) MachineUUID() (string, error) { return d.uuid, d.err }

func labBundle(sequence uint64) *Bundle {
	b := testBundle(sequence)
	b.release.metadata.ProductionReady = false
	b.release.metadata.LabMachineUUID = labHost
	return b
}

func expectNoMutation(t *testing.T, d *transactionDisk, operation func() error) {
	t.Helper()
	journal := append([]byte(nil), d.journal...)
	writes, saves, removes := d.writes, d.saves, d.removes
	if operation() == nil {
		t.Fatal("unauthorized_operation_accepted")
	}
	if !bytes.Equal(journal, d.journal) || writes != d.writes || saves != d.saves || removes != d.removes {
		t.Fatal("unauthorized_operation_mutated_storage")
	}
}

func TestSignedLabScopeMetadata(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	target := Target{Edition: "CE", Version: "2.9.2", Arch: "amd64", KernelABI: 1600018, PHPMajorMinor: "8.5"}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	for _, tc := range []struct {
		name     string
		uuid     string
		approved bool
		want     bool
	}{
		{"scoped_lab", labHost, false, true},
		{"unapproved_inspection", "", false, true},
		{"production", "", true, true},
		{"production_with_lab_scope", labHost, true, false},
		{"zero", "00000000-0000-0000-0000-000000000000", false, false},
		{"uppercase", strings.ToUpper(labHost), false, false},
		{"malformed", "1234", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := testBundle(1).release.Metadata()
			m.ProductionReady, m.LabMachineUUID = tc.approved, tc.uuid
			m.CreatedAt, m.ExpiresAt, m.Targets = now, now.Add(time.Hour), []Target{target}
			data, _ := json.Marshal(m)
			_, err := Verify(data, ed25519.Sign(key, data), pub, target, 0, now)
			if (err == nil) != tc.want {
				t.Fatalf("manifest_acceptance=%v want %v", err == nil, tc.want)
			}
		})
	}
}

func TestLabInstallRequiresTrustedMatchingMachine(t *testing.T) {
	for _, tc := range []struct {
		name string
		uuid string
		err  error
	}{
		{"different_machine", otherHost, nil},
		{"missing_identity", "", nil},
		{"zero_identity", "00000000-0000-0000-0000-000000000000", nil},
		{"malformed_identity", "invalid", nil},
		{"uppercase_identity", strings.ToUpper(labHost), nil},
		{"identity_command_failed", labHost, errors.New("sysctl_failed")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &scopedDisk{transactionDisk: newDisk(), uuid: tc.uuid, err: tc.err}
			expectNoMutation(t, d.transactionDisk, func() error { return ApplyInstallation(d, labBundle(1), "install") })
		})
	}
	d := newDisk()
	expectNoMutation(t, d, func() error { return ApplyInstallation(d, labBundle(1), "install") })
	scoped := &scopedDisk{transactionDisk: newDisk(), uuid: labHost}
	b := labBundle(1)
	b.release.metadata.LabMachineUUID = ""
	expectNoMutation(t, scoped.transactionDisk, func() error { return ApplyInstallation(scoped, b, "install") })
	b.release.metadata.LabMachineUUID, b.release.metadata.ProductionReady = labHost, true
	expectNoMutation(t, scoped.transactionDisk, func() error { return ApplyInstallation(scoped, b, "install") })
	if ApplyInstallation(scoped, labBundle(1), "install") != nil {
		t.Fatal("matching_lab_install_refused")
	}
	state, _ := scoped.Load()
	if readyInstallation(scoped, state) != nil {
		t.Fatal("matching_lab_not_ready")
	}
	scoped.uuid = otherHost
	expectNoMutation(t, scoped.transactionDisk, func() error { return readyInstallation(scoped, state) })
	expectNoMutation(t, scoped.transactionDisk, func() error { return ApplyInstallation(scoped, testBundle(2), "update") })
}

func TestLabRecoveryAndRollbackRemainMachineBound(t *testing.T) {
	d := &scopedDisk{transactionDisk: newDisk(), uuid: labHost}
	d.crashAt = 3
	crashApply(d, labBundle(1), "install")
	d.crashAt, d.uuid = 0, otherHost
	expectNoMutation(t, d.transactionDisk, func() error { return RecoverInstallation(d) })
	d.uuid = labHost
	if RecoverInstallation(d) != nil {
		t.Fatal("matching_lab_recovery_refused")
	}
	assertImage(t, d.transactionDisk, 0)
	if ApplyInstallation(d, labBundle(2), "install") != nil || ApplyInstallation(d, testBundle(3), "update") != nil {
		t.Fatal("lab_to_production_update")
	}
	state, _ := d.Load()
	d.uuid = otherHost
	// A production active image cannot make its previous LAB image portable.
	expectNoMutation(t, d.transactionDisk, func() error { return readyInstallation(d, state) })
	expectNoMutation(t, d.transactionDisk, func() error { return RollbackInstallation(d) })
	expectNoMutation(t, d.transactionDisk, func() error { return RecoverInstallation(d) })
	d.uuid = labHost
	if RollbackInstallation(d) != nil {
		t.Fatal("matching_lab_rollback_refused")
	}
	assertImage(t, d.transactionDisk, 2)
}
