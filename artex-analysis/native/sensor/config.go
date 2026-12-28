// SPDX-License-Identifier: AGPL-3.0-only
package sensor

import (
	"errors"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/eve"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
	"path"
	"regexp"
	"strings"
	"time"
)

const ConfigPath = "/usr/local/etc/artex/sensor.json"

var ErrDisabled = errors.New("sensor_disabled")
var ErrGate = errors.New("sensor_activation_gate_not_passed")
var hashPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var ifacePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.]{0,31}$`)

type Approval struct {
	Edition              string    `json:"edition"`
	Version              string    `json:"version"`
	ABI                  uint64    `json:"abi"`
	PHP                  string    `json:"php"`
	EngineVersion        string    `json:"engineVersion"`
	GUIPackageVersion    string    `json:"guiPackageVersion"`
	Repository           string    `json:"repository"`
	CatalogueSHA256      string    `json:"catalogueSHA256"`
	SecurityReviewSHA256 string    `json:"securityReviewSHA256"`
	EngineSHA256         string    `json:"engineSHA256"`
	PackageDBSHA256      string    `json:"packageDBSHA256"`
	ReviewedAt           time.Time `json:"reviewedAt"`
	ValidUntil           time.Time `json:"validUntil"`
	MinPhysicalMiB       uint64    `json:"minPhysicalMiB"`
	MinAvailableMiB      uint64    `json:"minAvailableMiB"`
	MinDiskMiB           uint64    `json:"minDiskMiB"`
}
type Source struct {
	UUID          uint16            `json:"uuid"`
	Interface     string            `json:"interface"`
	RealInterface string            `json:"realInterface"`
	YAMLHash      string            `json:"yamlSHA256"`
	SettingsHash  string            `json:"settingsSHA256"`
	Rules         []eve.Rule        `json:"rules"`
	RuleFiles     map[string]string `json:"ruleFiles"`
}
type BindingSource struct {
	Kind         string `json:"kind"`
	Path         string `json:"path"`
	PIDPath      string `json:"pidPath"`
	Binary       string `json:"binary"`
	BinarySHA256 string `json:"binarySHA256"`
	ArgsSHA256   string `json:"argsSHA256"`
}
type Settings struct {
	SchemaVersion int           `json:"schemaVersion"`
	Enabled       bool          `json:"enabled"`
	Approval      Approval      `json:"approval"`
	Sources       []Source      `json:"sources"`
	Bindings      BindingSource `json:"bindings"`
}
type Profile struct {
	UUID          uint16 `json:"uuid"`
	Interface     string `json:"interface"`
	RealInterface string `json:"realInterface"`
	Passive       bool   `json:"passive"`
	MetadataOnly  bool   `json:"metadataOnly"`
	SettingsHash  string `json:"settingsSHA256"`
}

func cleanPath(v string) bool {
	return strings.HasPrefix(v, "/") && path.Clean(v) == v && !strings.ContainsAny(v, "\x00\r\n\t ")
}
func ParseSettings(data []byte, now time.Time) (Settings, error) {
	var s Settings
	if safejson.Decode(data, &s, 128*1024, false) != nil || s.SchemaVersion != 1 {
		return s, ErrGate
	}
	if !s.Enabled {
		return s, ErrDisabled
	}
	a := s.Approval
	if !hashPattern.MatchString(a.PackageDBSHA256) {
		return s, ErrGate
	}
	// The last reviewed vendor offering8.0.7 is unconditionally refused. A
	// future backport below this floor requires a new explicit security review.
	if a.Edition != "CE" || a.Version != "2.9.2" || a.ABI != 1600018 || a.PHP != "8.5" || !safeVersion(a.EngineVersion) || a.GUIPackageVersion == "" || a.Repository != "pfSense_v2_9_2_amd64-pfSense_v2_9_2" || !hashPattern.MatchString(a.CatalogueSHA256) || !hashPattern.MatchString(a.SecurityReviewSHA256) || !hashPattern.MatchString(a.EngineSHA256) || a.ReviewedAt.After(now) || a.ReviewedAt.Before(now.Add(-7*24*time.Hour)) || !a.ValidUntil.After(now) || a.ValidUntil.After(a.ReviewedAt.Add(7*24*time.Hour)) || a.MinPhysicalMiB < 4096 || a.MinAvailableMiB < 2048 || a.MinDiskMiB < 1024 {
		return s, ErrGate
	}
	if len(s.Sources) < 1 || len(s.Sources) > 16 {
		return s, ErrGate
	}
	seen := map[string]bool{}
	for _, src := range s.Sources {
		if len(src.RuleFiles) < 1 || len(src.RuleFiles) > 64 {
			return s, ErrGate
		}
		for file, hash := range src.RuleFiles {
			if !cleanPath(file) || !strings.HasPrefix(file, "/usr/local/etc/suricata/") || !hashPattern.MatchString(hash) {
				return s, ErrGate
			}
		}
		if src.UUID == 0 || !ifacePattern.MatchString(src.Interface) || !ifacePattern.MatchString(src.RealInterface) || !hashPattern.MatchString(src.YAMLHash) || !hashPattern.MatchString(src.SettingsHash) || src.Rules == nil || len(src.Rules) > 256 || seen[src.RealInterface] {
			return s, ErrGate
		}
		seen[src.RealInterface] = true
	}
	b := s.Bindings
	if (b.Kind != "isc" && b.Kind != "kea") || !cleanPath(b.Path) || !cleanPath(b.PIDPath) || !hashPattern.MatchString(b.BinarySHA256) || !hashPattern.MatchString(b.ArgsSHA256) || (b.Kind == "isc" && b.Binary != "/usr/local/sbin/dhcpd") || (b.Kind == "kea" && b.Binary != "/usr/local/sbin/kea-dhcp4") {
		return s, ErrGate
	}
	return s, nil
}
func safeVersion(v string) bool {
	// Only an exact reviewed8.0.x package is supported; future major/minor/ABI
	// changes cannot silently activate this integration.
	return regexp.MustCompile(`^8\.0\.(8|9|[1-9][0-9]+)(_[1-9][0-9]*)?$`).MatchString(v)
}
func SourceConfig(s Settings, policy policy.Config, ifMap map[string]string, profiles []Profile) (eve.Config, error) {
	out := eve.Config{LANCIDRs: append([]string(nil), policy.LANCIDRs...), WANInterfaces: append([]string(nil), policy.WANInterfaces...), InternalInterfaces: append([]string(nil), policy.InternalInterfaces...), Collectors: map[string]eve.Collector{}, Rules: []eve.Rule{}}
	interfaces := []string{}
	for _, src := range s.Sources {
		if ifMap[src.RealInterface] != src.Interface {
			return out, ErrGate
		}
		matched := false
		for _, p := range profiles {
			if p.UUID == src.UUID && p.Interface == src.Interface && p.RealInterface == src.RealInterface && p.Passive && p.MetadataOnly && p.SettingsHash == src.SettingsHash {
				matched = true
			}
		}
		if !matched {
			return out, ErrGate
		}
		interfaces = append(interfaces, src.Interface)
		for _, r := range src.Rules {
			r.Interfaces = []string{src.Interface}
			out.Rules = append(out.Rules, r)
		}
	}
	out.Collectors[CollectorID] = eve.Collector{Interfaces: interfaces}
	if _, err := eve.New(out); err != nil {
		return out, ErrGate
	}
	return out, nil
}
