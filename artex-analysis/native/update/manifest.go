// SPDX-License-Identifier: AGPL-3.0-only
// Package update verifies integration releases independently of pfSense's
// official repositories. Verification alone never installs or executes code.
package update

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"regexp"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
)

var ErrRelease = errors.New("untrusted_or_incompatible_release")

const MaxManifestBytes = 32768
const MaxPayloadBytes = 32 << 20

type Target struct {
	Edition       string `json:"edition"`
	Version       string `json:"version"`
	Arch          string `json:"arch"`
	KernelABI     uint64 `json:"kernelAbi"`
	PHPMajorMinor string `json:"phpMajorMinor"`
}
type File struct {
	Name   string `json:"name"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
	Mode   uint32 `json:"mode"`
}
type Manifest struct {
	SchemaVersion   int       `json:"schemaVersion"`
	Product         string    `json:"product"`
	Version         string    `json:"version"`
	Sequence        uint64    `json:"sequence"`
	SourceCommit    string    `json:"sourceCommit"`
	ProductionReady bool      `json:"productionReady"`
	LabMachineUUID  string    `json:"labMachineUuid,omitempty"`
	CreatedAt       time.Time `json:"createdAt"`
	ExpiresAt       time.Time `json:"expiresAt"`
	Targets         []Target  `json:"targets"`
	Files           []File    `json:"files"`
}

// This namespace contains only integration files. Neither a signed release nor
// a compromised update origin can select base-system files, pkg repositories,
// arbitrary service commands, destination paths or lifecycle hooks. The fixed
// signed artex.sh service is the only integration boot entry.
var permitted = map[string]uint32{
	"artexd": 0555, "pfsense/artex_pf.php": 0444,
	"pfsense/artex_noc.inc": 0444, "pfsense/artex_noc.priv.inc": 0444,
	"pfsense/artex_noc.php": 0444, "pfsense/artex_noc_api.php": 0444,
	"dashboard/connected.html": 0444, "dashboard/connected.js": 0444,
	"dashboard/connected.css": 0444, "LICENSE": 0444, "NOTICE.md": 0444,
	"dashboard/dashboard.css":    0444,
	"pfsense/artex_config.php":   0444,
	"pfsense/artex.sh":           0555,
	"pfsense/artex_ai.inc":       0444,
	"pfsense/services_artex.php": 0444,
	"pfsense/artex_nginx.inc":    0444,
}

// Exact installed namespace before the dedicated nginx hook. Readable for
// upgrade/crash recovery; never a new release or healthy rollback target.
var previousInstalledFiles = func() map[string]uint32 {
	files := map[string]uint32{}
	for name, mode := range permitted {
		if name != "pfsense/artex_nginx.inc" {
			files[name] = mode
		}
	}
	return files
}()

// Only already-installed root-owned journals may use this exact older
// namespace. New signed releases and packages must contain all permitted files.
var legacyInstalledFiles = map[string]uint32{
	"artexd": 0555, "pfsense/artex_pf.php": 0444,
	"pfsense/artex_noc.inc": 0444, "pfsense/artex_noc.priv.inc": 0444,
	"pfsense/artex_noc.php": 0444, "pfsense/artex_noc_api.php": 0444,
	"dashboard/connected.html": 0444, "dashboard/connected.js": 0444,
	"dashboard/connected.css": 0444, "LICENSE": 0444, "NOTICE.md": 0444,
	"dashboard/dashboard.css":  0444,
	"pfsense/artex_config.php": 0444,
	"pfsense/artex.sh":         0555,
}
var versionPattern = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$`)
var commitPattern = regexp.MustCompile(`^(?:[a-f0-9]{40}|[a-f0-9]{64})$`)
var machineUUIDPattern = regexp.MustCompile(`^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)

func validMachineUUID(uuid string) bool {
	return machineUUIDPattern.MatchString(uuid) && uuid != "00000000-0000-0000-0000-000000000000"
}

// Unapproved, unbound metadata remains inspectable, but is never activatable.
// A production attestation and a single-machine laboratory scope cannot coexist.
func validScopeMetadata(m Manifest) bool {
	return m.LabMachineUUID == "" || !m.ProductionReady && validMachineUUID(m.LabMachineUUID)
}

// Verify authenticates the exact received bytes before parsing. The public key
// must be provisioned by the operator, never accepted from the download itself.
// minimumSequence is a durable monotonic floor, not the running version: an
// explicit local rollback must not reopen network downgrade attacks.
func verifyManifest(data, signature []byte, publicKey ed25519.PublicKey, target Target, minimumSequence uint64, now time.Time) (Manifest, error) {
	var m Manifest
	if len(data) == 0 || len(data) > MaxManifestBytes || len(publicKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize || !ed25519.Verify(publicKey, data, signature) {
		return m, ErrRelease
	}
	if safejson.Decode(data, &m, MaxManifestBytes, false) != nil || m.SchemaVersion != 1 || m.Product != "artex-pfsense" || !versionPattern.MatchString(m.Version) || m.Sequence == 0 || m.Sequence <= minimumSequence || m.Sequence > 9007199254740991 {
		return Manifest{}, ErrRelease
	}
	if m.SourceCommit != "" && !commitPattern.MatchString(m.SourceCommit) || (m.ProductionReady || m.LabMachineUUID != "") && m.SourceCommit == "" || !validScopeMetadata(m) {
		return Manifest{}, ErrRelease
	}
	if now.Year() < 2026 || now.Year() > 2100 || m.CreatedAt.After(now.Add(5*time.Minute)) || !m.ExpiresAt.After(now) || !m.ExpiresAt.After(m.CreatedAt) || m.ExpiresAt.Sub(m.CreatedAt) > 90*24*time.Hour {
		return Manifest{}, ErrRelease
	}
	if len(m.Targets) == 0 || len(m.Targets) > 16 || len(m.Files) != len(permitted) {
		return Manifest{}, ErrRelease
	}
	compatible := false
	seenTargets := map[Target]bool{}
	for _, t := range m.Targets {
		if t.Edition != "CE" || t.Arch != "amd64" || !versionPattern.MatchString(t.Version) || t.KernelABI == 0 || !regexp.MustCompile(`^[0-9]{1,2}\.[0-9]{1,2}$`).MatchString(t.PHPMajorMinor) || seenTargets[t] {
			return Manifest{}, ErrRelease
		}
		seenTargets[t] = true
		compatible = compatible || t == target
	}
	if !compatible {
		return Manifest{}, ErrRelease
	}
	seen := map[string]bool{}
	total := int64(0)
	for _, f := range m.Files {
		mode, ok := permitted[f.Name]
		digest, err := hex.DecodeString(f.SHA256)
		if !ok || seen[f.Name] || f.Mode != mode || f.Bytes <= 0 || f.Bytes > MaxPayloadBytes || err != nil || len(digest) != 32 || hex.EncodeToString(digest) != f.SHA256 {
			return Manifest{}, ErrRelease
		}
		seen[f.Name] = true
		total += f.Bytes
		if total > MaxPayloadBytes {
			return Manifest{}, ErrRelease
		}
	}
	return m, nil
}
