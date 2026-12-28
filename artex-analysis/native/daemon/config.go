// SPDX-License-Identifier: AGPL-3.0-only
package daemon

import (
	"errors"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/sensor"
	"regexp"
)

var ErrRuntime = errors.New("native_runtime_unavailable")

type Config struct {
	SchemaVersion  int               `json:"schemaVersion"`
	Mode           string            `json:"mode"`
	Enabled        bool              `json:"enabled"`
	Profile        string            `json:"profile"`
	WANMap         map[string]string `json:"wanMap"`
	InterfaceMap   map[string]string `json:"interfaceMap,omitempty"`
	SensorProfiles []sensor.Profile  `json:"sensorProfiles,omitempty"`
	Policy         policy.Config     `json:"policy"`
}

func ParseConfig(data []byte) (Config, error) {
	var cfg Config
	if safejson.Decode(data, &cfg, 65536, false) != nil || cfg.SchemaVersion != 1 || cfg.Mode != "defense" || cfg.Profile != "light" && cfg.Profile != "high" || len(cfg.WANMap) == 0 || len(cfg.WANMap) > 16 || cfg.Policy.MaxActiveBlocks > 128 {
		return Config{}, ErrRuntime
	}
	for real, logical := range cfg.WANMap {
		if !regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.]{0,31}$`).MatchString(real) {
			return Config{}, ErrRuntime
		}
		found := false
		for _, name := range cfg.Policy.WANInterfaces {
			found = found || name == logical
		}
		if !found {
			return Config{}, ErrRuntime
		}
	}
	if len(cfg.InterfaceMap) > 64 || len(cfg.SensorProfiles) > 16 {
		return Config{}, ErrRuntime
	}
	for real, logical := range cfg.InterfaceMap {
		if !regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.]{0,31}$`).MatchString(real) {
			return Config{}, ErrRuntime
		}
		found := false
		for _, v := range append(append([]string{}, cfg.Policy.InternalInterfaces...), cfg.Policy.WANInterfaces...) {
			found = found || v == logical
		}
		if !found {
			return Config{}, ErrRuntime
		}
	}
	if _, err := policy.New(cfg.Policy); err != nil {
		return Config{}, ErrRuntime
	}
	return cfg, nil
}
func Run(check bool) error { return platformRun(check) }
