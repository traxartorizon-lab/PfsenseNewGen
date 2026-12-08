// SPDX-License-Identifier: AGPL-3.0-only
// Package localinput reads a bounded local batch through a root-owned FreeBSD
// filesystem boundary. It authenticates neither a sensor process nor a sensor
// boot. Its fresh session identity provides no persistent replay protection.
package localinput

import (
	"errors"
	"path"
	"regexp"
	"strings"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/eve"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
)

const DefaultConfigPath = "/usr/local/etc/pfsense-ligth/local-source.json"

const (
	maxConfigBytes   = 64 * 1024
	maxDocumentBytes = 64 * 1024
	maxEVEBytes      = 8 * 1024 * 1024
)

var (
	ErrUnsupportedPlatform = errors.New("local_source_requires_freebsd")
	ErrInvalidConfig       = errors.New("invalid_local_source_config")
	ErrUntrustedSource     = errors.New("untrusted_local_source")
	ErrSourceChanged       = errors.New("local_source_changed")
	ErrSourceTooLarge      = errors.New("local_source_too_large")
	channelIdentifier      = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
)

type Config struct {
	SchemaVersion int    `json:"schemaVersion"`
	Purpose       string `json:"purpose"`
	PolicyPath    string `json:"policyPath"`
	RulesPath     string `json:"rulesPath"`
	EVEPath       string `json:"evePath"`
	CollectorID   string `json:"collectorId"`
	InterfaceID   string `json:"interfaceId"`
}

// Verified refers only to the checked filesystem snapshot and its UNIX access
// controls. A privileged writer remains trusted and can replace all inputs.
type Provenance struct {
	Kind                    string `json:"kind"`
	Verified                bool   `json:"verified"`
	SessionID               string `json:"sessionId"`
	Purpose                 string `json:"purpose"`
	SensorBootAuthenticated bool   `json:"sensorBootAuthenticated"`
}

type Snapshot struct {
	Config     Config
	PolicyJSON []byte
	RulesJSON  []byte
	EVEJSONL   []byte
	Channel    eve.Channel
	Provenance Provenance
}

// Load uses the installation's fixed trust configuration, never environment
// variables or event-supplied paths and identities.
func Load() (Snapshot, error) { return LoadPath(DefaultConfigPath) }

// LoadPath supports controlled installation tests. Production callers use Load.
func LoadPath(configPath string) (Snapshot, error) { return loadPath(configPath) }

func parseConfig(data []byte) (Config, error) {
	var cfg Config
	if safejson.Decode(data, &cfg, maxConfigBytes, false) != nil || cfg.SchemaVersion != 1 ||
		(cfg.Purpose != "synthetic_lab" && cfg.Purpose != "sensor") ||
		!canonicalPath(cfg.PolicyPath) || !canonicalPath(cfg.RulesPath) || !canonicalPath(cfg.EVEPath) ||
		!channelIdentifier.MatchString(cfg.CollectorID) || !channelIdentifier.MatchString(cfg.InterfaceID) {
		return Config{}, ErrInvalidConfig
	}
	return cfg, nil
}

func canonicalPath(value string) bool {
	if len(value) < 2 || len(value) > 1024 || value[0] != '/' || path.Clean(value) != value {
		return false
	}
	for i := range value {
		if value[i] < 0x20 || value[i] > 0x7e {
			return false
		}
	}
	for _, component := range strings.Split(value[1:], "/") {
		if component == "" || component == "." || component == ".." {
			return false
		}
	}
	return true
}
