// SPDX-License-Identifier: AGPL-3.0-only
package update

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"sort"
)

var ErrActivation = errors.New("integration_activation_refused")

// InstallationStorage must hold an exclusive installer AND runtime lock for its
// whole lifetime. Save must durably replace the journal atomically. File names
// are release names, never destination paths supplied by a caller or manifest.
type InstallationStorage interface {
	Load() (Installation, error)
	Save(Installation) error
	Read(name string) ([]byte, uint32, error)
	Write(name string, data []byte, mode uint32) error
	Remove(name string) error
}

// Only native storage supplies the trusted machine identity in production.
// A storage without that capability cannot activate a laboratory release.
type machineIdentityStorage interface {
	MachineUUID() (string, error)
}

func activationAuthorized(store InstallationStorage, m Manifest) bool {
	if m.ProductionReady {
		return m.LabMachineUUID == ""
	}
	if !validMachineUUID(m.LabMachineUUID) {
		return false
	}
	identity, ok := store.(machineIdentityStorage)
	if !ok {
		return false
	}
	uuid, err := identity.MachineUUID()
	return err == nil && validMachineUUID(uuid) && uuid == m.LabMachineUUID
}

func installationAuthorized(store InstallationStorage, state Installation) bool {
	for _, image := range []*InstalledImage{state.Active, state.Previous, state.Pending} {
		if image != nil && !activationAuthorized(store, image.Metadata) {
			return false
		}
	}
	return true
}

type InstalledImage struct {
	Metadata Manifest          `json:"metadata"`
	Contents map[string][]byte `json:"contents"`
}

// Floor survives failed updates and explicit local rollback. Pending is a
// durable recovery gate, written BEFORE the first destination is changed.
// The journal contains only integration files, never firewall configuration,
// credentials, arbitrary paths or commands. Expiry governs download acceptance,
// not recovery of a version previously accepted by this root-owned journal.
type Installation struct {
	SchemaVersion int             `json:"schemaVersion"`
	Floor         uint64          `json:"floor"`
	Active        *InstalledImage `json:"active"`
	Previous      *InstalledImage `json:"previous"`
	Pending       *InstalledImage `json:"pending"`
}

func validImage(image *InstalledImage) bool {
	if image == nil {
		return true
	}
	m := image.Metadata
	if m.SchemaVersion != 1 || m.Product != "artex-pfsense" || !validScopeMetadata(m) ||
		!m.ProductionReady && !validMachineUUID(m.LabMachineUUID) ||
		!versionPattern.MatchString(m.Version) || !commitPattern.MatchString(m.SourceCommit) ||
		m.Sequence == 0 || m.Sequence > 9007199254740991 || len(m.Files) != len(permitted) || len(image.Contents) != len(permitted) {
		return false
	}
	seen := map[string]bool{}
	total := int64(0)
	for _, file := range m.Files {
		mode, known := permitted[file.Name]
		data, present := image.Contents[file.Name]
		digest := sha256.Sum256(data)
		if !known || !present || seen[file.Name] || file.Mode != mode || file.Bytes <= 0 ||
			int64(len(data)) != file.Bytes || hex.EncodeToString(digest[:]) != file.SHA256 {
			return false
		}
		seen[file.Name] = true
		total += file.Bytes
		if total > MaxPayloadBytes {
			return false
		}
	}
	return true
}

func validInstallation(state Installation) bool {
	if state.SchemaVersion != 1 || state.Floor > 9007199254740991 ||
		state.Active == nil && state.Previous != nil {
		return false
	}
	for _, image := range []*InstalledImage{state.Active, state.Previous, state.Pending} {
		if !validImage(image) || image != nil && image.Metadata.Sequence > state.Floor {
			return false
		}
	}
	return true
}

func imageFile(image *InstalledImage, name string) ([]byte, uint32, bool) {
	if image == nil {
		return nil, 0, false
	}
	for _, file := range image.Metadata.Files {
		if file.Name == name {
			return image.Contents[name], file.Mode, true
		}
	}
	return nil, 0, false
}

func fileMatches(data []byte, mode uint32, err error, image *InstalledImage, name string) bool {
	want, permissions, exists := imageFile(image, name)
	if !exists {
		return errors.Is(err, fs.ErrNotExist)
	}
	return err == nil && mode == permissions && bytes.Equal(data, want)
}

func releaseNames() []string {
	names := make([]string, 0, len(permitted))
	for name := range permitted {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// checkFiles refuses to take ownership of preexisting, modified or foreign
// files. During recovery, each file must still be one of the two journaled
// versions; concurrent administrative edits are preserved by refusing recovery.
func checkFiles(store InstallationStorage, active, pending *InstalledImage) error {
	for _, name := range releaseNames() {
		data, mode, err := store.Read(name)
		if !fileMatches(data, mode, err, active, name) &&
			(pending == nil || !fileMatches(data, mode, err, pending, name)) {
			return ErrActivation
		}
	}
	return nil
}

func restore(store InstallationStorage, state Installation) error {
	if state.Pending == nil {
		return nil
	}
	if err := checkFiles(store, state.Active, state.Pending); err != nil {
		return err
	}
	for _, name := range releaseNames() {
		data, mode, err := store.Read(name)
		if fileMatches(data, mode, err, state.Active, name) {
			continue
		}
		old, permissions, existed := imageFile(state.Active, name)
		if existed {
			err = store.Write(name, old, permissions)
		} else {
			err = store.Remove(name)
		}
		if err != nil {
			return ErrActivation
		}
	}
	if err := checkFiles(store, state.Active, nil); err != nil {
		return err
	}
	state.Pending = nil
	return store.Save(state)
}

// RecoverInstallation performs local, idempotent recovery only. A failed
// recovery keeps Pending present, so startup cannot consume a mixed file set.
func RecoverInstallation(store InstallationStorage) error {
	state, err := store.Load()
	if err != nil || !validInstallation(state) || !installationAuthorized(store, state) {
		return ErrActivation
	}
	return restore(store, state)
}

func activate(store InstallationStorage, state Installation, desired *InstalledImage) error {
	if state.Pending != nil || !validImage(desired) || desired == nil || !installationAuthorized(store, state) || !activationAuthorized(store, desired.Metadata) {
		return ErrActivation
	}
	if err := checkFiles(store, state.Active, nil); err != nil {
		return err
	}
	state.Pending = desired
	state.Floor = max(state.Floor, desired.Metadata.Sequence)
	if err := store.Save(state); err != nil {
		return ErrActivation
	}
	for _, name := range releaseNames() {
		data, mode, _ := imageFile(desired, name)
		if err := store.Write(name, data, mode); err != nil {
			return errors.Join(ErrActivation, restore(store, state))
		}
	}
	if err := checkFiles(store, desired, nil); err != nil {
		return errors.Join(ErrActivation, restore(store, state))
	}
	committed := state
	committed.Previous, committed.Active, committed.Pending = state.Active, desired, nil
	// If commit durability is uncertain, leave the gate present and require
	// recovery. Do not blindly restore over a possibly committed newer journal.
	if err := store.Save(committed); err != nil {
		return ErrActivation
	}
	return nil
}

func ApplyInstallation(store InstallationStorage, bundle *Bundle, action string) error {
	state, err := store.Load()
	if err != nil || !validInstallation(state) || bundle == nil || bundle.release == nil || !bundle.release.valid ||
		(action != "install" && action != "update") || (action == "install") != (state.Active == nil) || state.Pending != nil {
		return ErrActivation
	}
	m := bundle.release.Metadata()
	if !installationAuthorized(store, state) || !activationAuthorized(store, m) || m.Sequence <= state.Floor {
		return ErrActivation
	}
	return activate(store, state, &InstalledImage{Metadata: m, Contents: bundle.files})
}

// RollbackInstallation is an explicit local operation; it never lowers Floor
// and never accepts a network-supplied older package.
func RollbackInstallation(store InstallationStorage) error {
	state, err := store.Load()
	if err != nil || !validInstallation(state) || !installationAuthorized(store, state) || state.Previous == nil {
		return ErrActivation
	}
	return activate(store, state, state.Previous)
}

func readyInstallation(store InstallationStorage, state Installation) error {
	if !validInstallation(state) || state.Active == nil || state.Pending != nil || !installationAuthorized(store, state) {
		return ErrActivation
	}
	return checkFiles(store, state.Active, nil)
}
