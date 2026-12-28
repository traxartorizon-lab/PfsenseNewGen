// SPDX-License-Identifier: AGPL-3.0-only
package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"
)

var guiReleaseFiles = []string{"pfsense/artex_ai.inc", "pfsense/services_artex.php", "pfsense/artex_nginx.inc"}

func legacyLabImage(sequence uint64) *InstalledImage {
	b := labBundle(sequence)
	m := b.release.Metadata()
	m.Version = "0.1.2"
	m.Files = nil
	for _, file := range b.release.Metadata().Files {
		if _, old := legacyInstalledFiles[file.Name]; old {
			m.Files = append(m.Files, file)
		} else {
			delete(b.files, file.Name)
		}
	}
	return &InstalledImage{Metadata: m, Contents: b.files}
}

func diskWithLegacyLab(t *testing.T) *scopedDisk {
	t.Helper()
	d := &scopedDisk{transactionDisk: newDisk(), uuid: labHost}
	image := legacyLabImage(3)
	if !validImage(image) || len(image.Metadata.Files) != 14 {
		t.Fatal("invalid_legacy_fixture")
	}
	state := Installation{SchemaVersion: 1, Floor: 3, Active: image}
	d.journal, _ = json.Marshal(state)
	for _, file := range image.Metadata.Files {
		d.files[file.Name] = diskFile{append([]byte(nil), image.Contents[file.Name]...), file.Mode}
	}
	return d
}

func TestExactLegacyLabUpgradeRefusesUnhealthyRollback(t *testing.T) {
	d := diskWithLegacyLab(t)
	state, _ := d.Load()
	if readyInstallation(d, state) != nil || ApplyInstallation(d, labBundle(4), "update") != nil {
		t.Fatal("legacy_lab_upgrade_refused")
	}
	assertImage(t, d.transactionDisk, 4)
	for _, name := range guiReleaseFiles {
		file, present := d.files[name]
		if !present || file.mode != 0444 {
			t.Fatal("gui_file_not_installed_read_only", name)
		}
	}
	expectNoMutation(t, d.transactionDisk, func() error { return RollbackInstallation(d) })
	assertImage(t, d.transactionDisk, 4)
	state, _ = d.Load()
	if state.Floor != 4 || state.Previous == nil || state.Pending != nil || len(state.Active.Metadata.Files) != 17 || len(state.Previous.Metadata.Files) != 14 || readyInstallation(d, state) != nil || len(d.files) != 17 {
		t.Fatal("refused_legacy_rollback_changed_state_or_floor")
	}
	for _, name := range guiReleaseFiles {
		if _, present := d.files[name]; !present {
			t.Fatal("refused_rollback_removed_gui_file", name)
		}
	}
	if ApplyInstallation(d, labBundle(4), "update") == nil || ApplyInstallation(d, labBundle(5), "update") != nil {
		t.Fatal("upgrade_sequence_gate")
	}
	if RollbackInstallation(d) != nil {
		t.Fatal("corrected_namespace_rollback_refused")
	}
	assertImage(t, d.transactionDisk, 4)
}

func TestObservedBrokenRuntimeCannotBeRollbackTarget(t *testing.T) {
	b := labBundle(4)
	image := &InstalledImage{Metadata: b.release.Metadata(), Contents: b.files}
	if !operationalRollbackTarget(image) {
		t.Fatal("current image refused")
	}
	for _, hash := range []string{"4b46ee752cefb1a6775d1806c8f1b56ab451ae9daabdd8b41e62d798d1007baa", "13e3e6621de671b4db8a814c4648d287b5fecfe11d2eeb0ec92cd0c8637e045e", "c0a971565c4dcf80992f4432f44ac55068c975acf81656dfbd181685bd6a6735", "a7b4b0ae4ed728c5b40d96e6ed74845b326f216d8aa328d5a9fbf378d692cc8c", "7e30c15faa79bb1568da70c7bb805661d78ff703db7811048c12ac3efdb4e773"} {
		for i := range image.Metadata.Files {
			if image.Metadata.Files[i].Name == "artexd" {
				image.Metadata.Files[i].SHA256 = hash
			}
		}
		if operationalRollbackTarget(image) {
			t.Fatal("observed broken runtime accepted", hash)
		}
	}
}

func TestCurrentNamespaceRollbackRetainsPrevious(t *testing.T) {
	d := &scopedDisk{transactionDisk: newDisk(), uuid: labHost}
	if ApplyInstallation(d, labBundle(3), "install") != nil || ApplyInstallation(d, labBundle(4), "update") != nil || RollbackInstallation(d) != nil {
		t.Fatal("current_namespace_rollback")
	}
	state, _ := d.Load()
	if state.Active == nil || state.Active.Metadata.Sequence != 3 || state.Previous == nil || state.Previous.Metadata.Sequence != 4 || len(state.Previous.Metadata.Files) != 17 || state.Floor != 4 {
		t.Fatal("current_namespace_rollback_lost_previous_or_floor")
	}
}

func TestLegacyUpgradeCrashRecovery(t *testing.T) {
	for cut := 1; cut <= len(permitted); cut++ {
		d := diskWithLegacyLab(t)
		d.crashAt = cut
		crashApply(d, labBundle(4), "update")
		d.crashAt = 0
		if RecoverInstallation(d) != nil {
			t.Fatal("legacy_upgrade_recovery_refused", cut)
		}
		assertImage(t, d.transactionDisk, 3)
		if len(d.files) != 14 {
			t.Fatal("legacy_recovery_left_new_files", cut)
		}
	}
}

func TestInstalledNamespaceRejectsPartialOrForeignJournals(t *testing.T) {
	for _, kind := range []string{"missing_old_file", "only_one_gui_file", "legacy_with_gui_replacement", "foreign_replacement", "extra_contents", "duplicate_entry"} {
		t.Run(kind, func(t *testing.T) {
			d := diskWithLegacyLab(t)
			state, _ := d.Load()
			image := state.Active
			switch kind {
			case "missing_old_file":
				delete(image.Contents, image.Metadata.Files[0].Name)
				image.Metadata.Files = image.Metadata.Files[1:]
			case "only_one_gui_file":
				b := labBundle(4)
				image = &InstalledImage{Metadata: b.release.Metadata(), Contents: b.files}
				for i, file := range image.Metadata.Files {
					if file.Name == guiReleaseFiles[0] {
						delete(image.Contents, file.Name)
						image.Metadata.Files = append(image.Metadata.Files[:i], image.Metadata.Files[i+1:]...)
						break
					}
				}
				state.Active, state.Floor = image, 4
			case "legacy_with_gui_replacement", "foreign_replacement":
				file := &image.Metadata.Files[0]
				data := image.Contents[file.Name]
				delete(image.Contents, file.Name)
				file.Name = guiReleaseFiles[0]
				if kind == "foreign_replacement" {
					file.Name = "pfsense/unapproved.php"
				}
				file.Mode = 0444
				image.Contents[file.Name] = data
			case "extra_contents":
				image.Contents[guiReleaseFiles[0]] = []byte("extra")
			case "duplicate_entry":
				image.Metadata.Files[0] = image.Metadata.Files[1]
			}
			d.journal, _ = json.Marshal(state)
			if validImage(image) || validInstallation(state) {
				t.Fatal("malformed_namespace_accepted")
			}
			expectNoMutation(t, d.transactionDisk, func() error { return RecoverInstallation(d) })
			expectNoMutation(t, d.transactionDisk, func() error { return ApplyInstallation(d, labBundle(5), "update") })
		})
	}
}

func TestNewReleasesRequireCompleteCurrentNamespace(t *testing.T) {
	files := ReleaseFiles()
	if len(files) != 17 || len(previousInstalledFiles) != 16 || len(legacyInstalledFiles) != 14 {
		t.Fatal("unexpected_release_namespace")
	}
	for _, name := range guiReleaseFiles {
		if files[name] != 0444 {
			t.Fatal("incorrect_gui_release_mode", name)
		}
	}
	image := legacyLabImage(3)
	now := time.Now().UTC().Truncate(time.Second)
	target := Target{Edition: "CE", Version: "2.9.2", Arch: "amd64", KernelABI: 1600018, PHPMajorMinor: "8.5"}
	image.Metadata.Targets = []Target{target}
	image.Metadata.CreatedAt, image.Metadata.ExpiresAt = now, now.Add(time.Hour)
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	data, _ := json.Marshal(image.Metadata)
	if _, err := Verify(data, ed25519.Sign(key, data), pub, target, 0, now); err == nil {
		t.Fatal("new_signed_legacy_release_accepted")
	}
	m := image.Metadata
	m.Files = nil
	if _, _, err := AssembleRelease(m, image.Contents); err == nil {
		t.Fatal("new_legacy_package_assembled")
	}
	d := &scopedDisk{transactionDisk: newDisk(), uuid: labHost}
	b := &Bundle{release: &Verified{metadata: image.Metadata, valid: true}, files: image.Contents}
	expectNoMutation(t, d.transactionDisk, func() error { return ApplyInstallation(d, b, "install") })
}

func TestSixteenFileUpgradeRecoveryAndRollbackGuard(t *testing.T) {
	makeDisk := func() *scopedDisk {
		b := labBundle(4)
		m := b.release.Metadata()
		m.Version = "0.1.3"
		m.Files = nil
		for _, f := range b.release.Metadata().Files {
			if _, ok := previousInstalledFiles[f.Name]; ok {
				m.Files = append(m.Files, f)
			} else {
				delete(b.files, f.Name)
			}
		}
		image := &InstalledImage{Metadata: m, Contents: b.files}
		if !validImage(image) {
			t.Fatal("invalid previous namespace fixture")
		}
		d := &scopedDisk{transactionDisk: newDisk(), uuid: labHost}
		d.journal, _ = json.Marshal(Installation{SchemaVersion: 1, Floor: 4, Active: image})
		for _, f := range m.Files {
			d.files[f.Name] = diskFile{b.files[f.Name], f.Mode}
		}
		return d
	}
	d := makeDisk()
	if ApplyInstallation(d, labBundle(5), "update") != nil {
		t.Fatal("16 to 17 upgrade")
	}
	assertImage(t, d.transactionDisk, 5)
	expectNoMutation(t, d.transactionDisk, func() error { return RollbackInstallation(d) })
	for cut := 1; cut <= len(permitted); cut++ {
		d = makeDisk()
		d.crashAt = cut
		crashApply(d, labBundle(5), "update")
		d.crashAt = 0
		if RecoverInstallation(d) != nil {
			t.Fatal("16-file recovery", cut)
		}
		assertImage(t, d.transactionDisk, 4)
		if _, ok := d.files["pfsense/artex_nginx.inc"]; ok {
			t.Fatal("new callback survived historical recovery")
		}
	}
}
