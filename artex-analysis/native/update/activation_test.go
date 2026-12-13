// SPDX-License-Identifier: AGPL-3.0-only
package update

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"strings"
	"testing"
)

type diskFile struct {
	data []byte
	mode uint32
}
type transactionDisk struct {
	journal                 []byte
	files                   map[string]diskFile
	writes, crashAt, failAt int
	removes                 int
	saves, failSave         int
}

func newDisk() *transactionDisk {
	b, _ := json.Marshal(Installation{SchemaVersion: 1})
	return &transactionDisk{journal: b, files: map[string]diskFile{}}
}
func (d *transactionDisk) Load() (Installation, error) {
	var s Installation
	err := json.Unmarshal(d.journal, &s)
	return s, err
}
func (d *transactionDisk) Save(s Installation) error {
	d.saves++
	if d.saves == d.failSave {
		return errors.New("simulated_journal_failure")
	}
	d.journal, _ = json.Marshal(s)
	return nil
}
func (d *transactionDisk) Read(name string) ([]byte, uint32, error) {
	f, ok := d.files[name]
	if !ok {
		return nil, 0, fs.ErrNotExist
	}
	return append([]byte(nil), f.data...), f.mode, nil
}
func (d *transactionDisk) Write(name string, data []byte, mode uint32) error {
	d.writes++
	if d.writes == d.failAt {
		return errors.New("simulated_disk_failure")
	}
	d.files[name] = diskFile{append([]byte(nil), data...), mode}
	if d.writes == d.crashAt {
		panic("simulated_power_loss")
	}
	return nil
}
func (d *transactionDisk) Remove(name string) error {
	d.removes++
	delete(d.files, name)
	return nil
}
func testBundle(sequence uint64) *Bundle {
	m := Manifest{SchemaVersion: 1, Product: "artex-pfsense", Version: "0.1.0", Sequence: sequence, SourceCommit: strings.Repeat("a", 64), ProductionReady: true}
	contents := map[string][]byte{}
	for _, name := range releaseNames() {
		data := []byte(name + strings.Repeat("v", int(sequence)))
		hash := sha256.Sum256(data)
		m.Files = append(m.Files, File{Name: name, Mode: permitted[name], Bytes: int64(len(data)), SHA256: hex.EncodeToString(hash[:])})
		contents[name] = data
	}
	return &Bundle{release: &Verified{metadata: m, valid: true}, files: contents}
}
func crashApply(d InstallationStorage, b *Bundle, action string) {
	defer func() {
		if recover() != "simulated_power_loss" {
			panic("expected_simulated_power_loss")
		}
	}()
	_ = ApplyInstallation(d, b, action)
}
func assertImage(t *testing.T, d *transactionDisk, seq uint64) {
	t.Helper()
	s, err := d.Load()
	if err != nil || !validInstallation(s) || s.Pending != nil {
		t.Fatal("invalid_or_pending_journal")
	}
	if seq == 0 {
		if s.Active != nil || len(d.files) != 0 {
			t.Fatal("initial_state_not_restored")
		}
		return
	}
	if s.Active == nil || s.Active.Metadata.Sequence != seq || checkFiles(d, s.Active, nil) != nil {
		t.Fatal("active_files_differ")
	}
}
func TestInstallationCrashRecoveryAtEveryFile(t *testing.T) {
	for _, updating := range []bool{false, true} {
		for cut := 1; cut <= len(permitted); cut++ {
			d := newDisk()
			previous := uint64(0)
			action := "install"
			if updating {
				if err := ApplyInstallation(d, testBundle(1), action); err != nil {
					t.Fatal(err)
				}
				previous = 1
				action = "update"
			}
			d.writes = 0
			d.crashAt = cut
			crashApply(d, testBundle(2), action)
			s, _ := d.Load()
			if s.Pending == nil || s.Floor != 2 {
				t.Fatal("missing_recovery_gate_or_sequence_floor")
			}
			d.crashAt = 0
			if RecoverInstallation(d) != nil || RecoverInstallation(d) != nil {
				t.Fatal("recovery_not_idempotent")
			}
			assertImage(t, d, previous)
			if ApplyInstallation(d, testBundle(2), action) == nil {
				t.Fatal("network_replay_after_failed_update")
			}
		}
	}
}
func TestInstallationFailuresRollbackAndAdministrativeEdits(t *testing.T) {
	for fail := 1; fail <= len(permitted); fail++ {
		d := newDisk()
		if ApplyInstallation(d, testBundle(1), "install") != nil {
			t.Fatal("initial_install")
		}
		d.writes = 0
		d.failAt = fail
		if ApplyInstallation(d, testBundle(2), "update") == nil {
			t.Fatal("write_failure_accepted")
		}
		assertImage(t, d, 1)
	}
	d := newDisk()
	if ApplyInstallation(d, testBundle(1), "install") != nil || ApplyInstallation(d, testBundle(2), "update") != nil {
		t.Fatal("install_update")
	}
	if RollbackInstallation(d) != nil {
		t.Fatal("local_rollback")
	}
	assertImage(t, d, 1)
	s, _ := d.Load()
	if s.Floor != 2 || ApplyInstallation(d, testBundle(2), "update") == nil {
		t.Fatal("rollback_lowered_floor")
	}
	if ApplyInstallation(d, testBundle(3), "update") != nil {
		t.Fatal("next_update")
	}
	assertImage(t, d, 3)
	d.files["artexd"] = diskFile{[]byte("administrator_edit"), 0555}
	if ApplyInstallation(d, testBundle(4), "update") == nil || RollbackInstallation(d) == nil {
		t.Fatal("overwrote_administrative_edit")
	}
	if string(d.files["artexd"].data) != "administrator_edit" {
		t.Fatal("edit_lost")
	}

	d = newDisk()
	d.files["artexd"] = diskFile{[]byte("foreign_file"), 0555}
	if ApplyInstallation(d, testBundle(1), "install") == nil {
		t.Fatal("claimed_foreign_file")
	}
	d = newDisk()
	d.crashAt = 3
	crashApply(d, testBundle(1), "install")
	d.crashAt = 0
	d.files["artexd"] = diskFile{[]byte("concurrent_edit"), 0555}
	if RecoverInstallation(d) == nil {
		t.Fatal("recovery_overwrote_foreign_edit")
	}
	s, _ = d.Load()
	if s.Pending == nil {
		t.Fatal("recovery_gate_cleared_after_conflict")
	}
}
func TestInstallationJournalAndApprovalGates(t *testing.T) {
	for _, which := range []string{"unapproved", "damaged", "empty", "wrong_action"} {
		d := newDisk()
		b := testBundle(1)
		action := "install"
		switch which {
		case "unapproved":
			b.release.metadata.ProductionReady = false
		case "damaged":
			b.files["artexd"] = []byte("tampered")
		case "empty":
			b = &Bundle{}
		case "wrong_action":
			action = "update"
		}
		if ApplyInstallation(d, b, action) == nil || len(d.files) != 0 {
			t.Fatalf("accepted_%s", which)
		}
	}
	for _, fail := range []int{1, 2} {
		d := newDisk()
		d.failSave = fail
		if ApplyInstallation(d, testBundle(1), "install") == nil {
			t.Fatal("journal_failure_accepted")
		}
		d.failSave = 0
		if RecoverInstallation(d) != nil {
			t.Fatal("journal_recovery_failed")
		}
		assertImage(t, d, 0)
	}
}
