// SPDX-License-Identifier: AGPL-3.0-only
// Simulation policy ported from the local JavaScript prototype.
package policy

type Profile struct {
	CPUClass                    string `json:"cpuClass"`
	RAMGiB                      int    `json:"ramGiB"`
	WANMbps                     int    `json:"wanMbps"`
	LocalLLM                    bool   `json:"localLlm"`
	RemoteAIRequiredForBlocking bool   `json:"remoteAiRequiredForBlocking"`
}

type Recovery struct {
	FirewallDNS      []string `json:"firewallDns"`
	RemediationHTTPS []string `json:"remediationHttps"`
}

type Config struct {
	Mode                  string              `json:"mode"`
	Profile               Profile             `json:"profile"`
	LANCIDRs              []string            `json:"lanCidrs"`
	InternalInterfaces    []string            `json:"internalInterfaces"`
	WANInterfaces         []string            `json:"wanInterfaces"`
	ProtectedIPs          []string            `json:"protectedIps"`
	TTLSeconds            map[string]int      `json:"ttlSeconds"`
	MaxEpisodeSeconds     int                 `json:"maxEpisodeSeconds"`
	MaxEventAgeSeconds    int                 `json:"maxEventAgeSeconds"`
	FutureSkewSeconds     int                 `json:"futureSkewSeconds"`
	MaxEventBytes         int                 `json:"maxEventBytes"`
	MaxActiveBlocks       int                 `json:"maxActiveBlocks"`
	MaxNewBlocksPerMinute int                 `json:"maxNewBlocksPerMinute"`
	MaxRememberedEvents   int                 `json:"maxRememberedEvents"`
	MaxAssetBindings      int                 `json:"maxAssetBindings"`
	Collectors            map[string][]string `json:"collectors"`
	AssetBindings         []Binding           `json:"assetBindings"`
	Recovery              Recovery            `json:"recovery"`
}

type Event struct {
	ID          string `json:"id"`
	EvidenceID  string `json:"evidenceId"`
	ObservedAt  string `json:"observedAt"`
	Detector    string `json:"detector"`
	Risk        string `json:"risk"`
	SubjectIP   string `json:"subjectIp"`
	PeerIP      string `json:"peerIp,omitempty"`
	Interface   string `json:"interface"`
	Attribution string `json:"attribution"`
	AssetID     string `json:"assetId,omitempty"`
	BindingID   string `json:"bindingId,omitempty"`
}

// Channel identity must come from a trusted local adapter, never the event JSON.
type Channel struct {
	CollectorID string `json:"collectorId"`
}
type Options struct {
	OnlyActions []string `json:"onlyActions,omitempty"`
}
type Admission struct {
	Event   Event   `json:"event"`
	Channel Channel `json:"channel"`
	Options Options `json:"options"`
}
type Binding struct {
	IP         string `json:"ip"`
	AssetID    string `json:"assetId"`
	BindingID  string `json:"bindingId"`
	ValidUntil string `json:"validUntil"`
	ValidFrom  string `json:"validFrom,omitempty"`
	Generation uint64 `json:"generation"`
}
type StateInvalidation struct {
	Intent string `json:"intent"`
	Host   string `json:"host,omitempty"`
	Remote string `json:"remote,omitempty"`
}
type Block struct {
	Action            string            `json:"action"`
	Alias             string            `json:"alias"`
	IP                string            `json:"ip"`
	Family            int               `json:"family"`
	ExpiresAt         string            `json:"expiresAt"`
	Revision          uint64            `json:"revision"`
	EventID           string            `json:"eventId"`
	EvidenceID        string            `json:"evidenceId"`
	StateInvalidation StateInvalidation `json:"stateInvalidation"`
	ApplicationStatus string            `json:"applicationStatus"`
}
type Result struct {
	Status  string  `json:"status"`
	Reason  string  `json:"reason,omitempty"`
	EventID string  `json:"eventId"`
	Actions []Block `json:"actions"`
}
type Snapshot struct {
	Mode           string  `json:"mode"`
	ActiveBlocks   []Block `json:"activeBlocks"`
	RememberedKeys int     `json:"rememberedKeys"`
}
