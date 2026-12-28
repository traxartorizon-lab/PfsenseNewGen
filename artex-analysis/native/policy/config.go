// SPDX-License-Identifier: AGPL-3.0-only
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
)

const MaxSafeInteger uint64 = 9007199254740991
const maxTimestamp int64 = 8640000000000000

var identifier = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
var detectorActions = map[string][]string{
	"external_probe":         {"block_source"},
	"external_attack":        {"block_source", "block_destination"},
	"suspicious_destination": {"block_destination"},
	"lan_compromise":         {"quarantine_host"},
	"lan_network_suspicion":  {"quarantine_host"},
}
var actionAliases = map[string]string{
	"block_source": "AI_SUSPECT_SOURCES", "block_destination": "AI_SUSPECT_DESTS", "quarantine_host": "AI_QUARANTINE",
}

func ParseConfig(data []byte) (Config, error) {
	var cfg Config
	if err := safejson.Decode(data, &cfg, 65536, false); err != nil {
		return Config{}, err
	}
	if _, err := New(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func cloneConfig(c Config) Config {
	c.LANCIDRs = append([]string(nil), c.LANCIDRs...)
	c.InternalInterfaces = append([]string(nil), c.InternalInterfaces...)
	c.WANInterfaces = append([]string(nil), c.WANInterfaces...)
	c.ProtectedIPs = append([]string(nil), c.ProtectedIPs...)
	c.AssetBindings = append([]Binding(nil), c.AssetBindings...)
	c.Recovery.FirewallDNS = append([]string(nil), c.Recovery.FirewallDNS...)
	c.Recovery.RemediationHTTPS = append([]string(nil), c.Recovery.RemediationHTTPS...)
	ttl := make(map[string]int, len(c.TTLSeconds))
	for k, v := range c.TTLSeconds {
		ttl[k] = v
	}
	c.TTLSeconds = ttl
	collectors := make(map[string][]string, len(c.Collectors))
	for k, v := range c.Collectors {
		collectors[k] = append([]string(nil), v...)
	}
	c.Collectors = collectors
	return c
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func New(config Config) (*Engine, error) {
	if config.Mode != "simulate" {
		return nil, errors.New("simulation_only")
	}
	for _, limit := range []struct {
		name       string
		value, cap int
	}{
		{"maxEpisodeSeconds", config.MaxEpisodeSeconds, 604800}, {"maxEventAgeSeconds", config.MaxEventAgeSeconds, 3600},
		{"futureSkewSeconds", config.FutureSkewSeconds, 300}, {"maxEventBytes", config.MaxEventBytes, 65536},
		{"maxActiveBlocks", config.MaxActiveBlocks, 65536}, {"maxNewBlocksPerMinute", config.MaxNewBlocksPerMinute, 4096},
		{"maxRememberedEvents", config.MaxRememberedEvents, 131072}, {"maxAssetBindings", config.MaxAssetBindings, 2048},
	} {
		if limit.value <= 0 || limit.value > limit.cap {
			return nil, fmt.Errorf("invalid_config:%s", limit.name)
		}
	}
	for _, risk := range []string{"suspected", "high", "critical"} {
		if ttl := config.TTLSeconds[risk]; ttl <= 0 || ttl > config.MaxEpisodeSeconds {
			return nil, errors.New("invalid_ttl")
		}
	}
	if len(config.LANCIDRs) == 0 {
		return nil, errors.New("missing_lan_cidrs")
	}
	for _, interfaces := range [][]string{config.InternalInterfaces, config.WANInterfaces} {
		if len(interfaces) == 0 {
			return nil, errors.New("invalid_interfaces")
		}
		for _, iface := range interfaces {
			if !identifier.MatchString(iface) {
				return nil, errors.New("invalid_interfaces")
			}
		}
	}
	for _, iface := range config.InternalInterfaces {
		if contains(config.WANInterfaces, iface) {
			return nil, errors.New("overlapping_interfaces")
		}
	}
	if len(config.Collectors) == 0 {
		return nil, errors.New("missing_collectors")
	}
	for name, allowed := range config.Collectors {
		if !identifier.MatchString(name) {
			return nil, errors.New("invalid_collectors")
		}
		for _, detector := range allowed {
			if _, ok := detectorActions[detector]; !ok {
				return nil, errors.New("invalid_collectors")
			}
		}
	}
	e := &Engine{config: cloneConfig(config), protected: make(map[netip.Addr]bool), state: newState()}
	for _, s := range config.LANCIDRs {
		p, err := parseCIDR(s)
		if err != nil {
			return nil, err
		}
		e.lans = append(e.lans, p)
	}
	for _, s := range config.ProtectedIPs {
		a, err := parseIP(s)
		if err != nil {
			return nil, err
		}
		e.protected[a] = true
	}
	for _, b := range config.AssetBindings {
		if err := e.bindAsset(b); err != nil {
			return nil, err
		}
	}
	// Initial bindings are not policy: only the current relevant bindings belong
	// to an analytical context. Unrelated DHCP updates must leave it usable.
	fingerprintConfig := cloneConfig(e.config)
	fingerprintConfig.AssetBindings = nil
	b, err := json.Marshal(fingerprintConfig)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(b)
	e.configFingerprint = hex.EncodeToString(h[:])
	return e, nil
}
