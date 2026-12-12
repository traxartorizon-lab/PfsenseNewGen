// SPDX-License-Identifier: AGPL-3.0-only
package labpf

import (
	"encoding/hex"
	"sort"
)

// ExtendedRootDrift exposes fixed labels, never interpreter output or rules.
type ExtendedRootDrift string

const (
	ExtendedRootNotChecked     ExtendedRootDrift = "not_checked"
	ExtendedRootUnchanged      ExtendedRootDrift = "unchanged"
	ExtendedRootNativeMetadata ExtendedRootDrift = "native_default_deny_digest_only"
	ExtendedRootSemanticChange ExtendedRootDrift = "semantic_or_other_metadata_change"
	ExtendedRootUnavailable    ExtendedRootDrift = "read_unavailable"
)

type ExtendedTAPIdentity struct {
	Name  string `json:"name"`
	Index int    `json:"index"`
	MAC   string `json:"mac"`
}

// ExtendedAudit is public diagnostic provenance, not permission to clean up
// from a different process. Hashes cover canonical PF output, trimming only
// blank lines/outer whitespace, except the explicitly named semantics hash.
// No raw rules, credentials or arbitrary paths occur.
type ExtendedAudit struct {
	TAPs                      [2]ExtendedTAPIdentity `json:"taps"`
	FilterAnchor              string                 `json:"filterAnchor"`
	NATAnchor                 string                 `json:"natAnchor"`
	FilterRootOriginalSHA256  string                 `json:"filterRootOriginalSha256"`
	FilterRootObservedSHA256  string                 `json:"filterRootObservedSha256"`
	FilterRootSemanticsSHA256 string                 `json:"filterRootSemanticsSha256"`
	NATRootOriginalSHA256     string                 `json:"natRootOriginalSha256"`
	NATRootObservedSHA256     string                 `json:"natRootObservedSha256"`
	FilterRootDrift           ExtendedRootDrift      `json:"filterRootDrift"`
	NATRootDrift              ExtendedRootDrift      `json:"natRootDrift"`
	ExpectedFilterRulesSHA256 []string               `json:"expectedFilterRulesSha256"`
	ExpectedNATRulesSHA256    []string               `json:"expectedNatRulesSha256"`
	RuleProofsComplete        bool                   `json:"ruleProofsComplete"`
	FilterTouched             bool                   `json:"filterTouched"`
	NATTouched                bool                   `json:"natTouched"`
	Closed                    bool                   `json:"closed"`
}

func extendedAuditHashes(proofs map[[32]byte]bool, limit int) ([]string, bool) {
	if len(proofs) > limit {
		return nil, false
	}
	result := make([]string, 0, len(proofs))
	for hash, verified := range proofs {
		if !verified {
			return nil, false
		}
		result = append(result, hex.EncodeToString(hash[:]))
	}
	sort.Strings(result)
	return result, true
}

func (a *Extended) Audit() ExtendedAudit {
	if a == nil {
		return ExtendedAudit{}
	}
	filter, filterComplete := extendedAuditHashes(a.filterProofs, 2)
	nat, natComplete := extendedAuditHashes(a.natProofs, 1)
	taps := a.tapIdentities
	// Native construction fills index and MAC. Names still identify setup
	// progress in platform-independent unit tests and partial constructor paths.
	taps[0].Name, taps[1].Name = a.lan, a.wan
	return ExtendedAudit{
		TAPs: taps, FilterAnchor: a.filterAnchor, NATAnchor: a.natAnchor,
		FilterRootOriginalSHA256:  hex.EncodeToString(a.mainRaw[:]),
		FilterRootObservedSHA256:  hex.EncodeToString(a.observedMain[:]),
		FilterRootSemanticsSHA256: hex.EncodeToString(a.main[:]),
		NATRootOriginalSHA256:     hex.EncodeToString(a.nat[:]),
		NATRootObservedSHA256:     hex.EncodeToString(a.observedNAT[:]),
		FilterRootDrift:           a.filterDrift, NATRootDrift: a.natDrift,
		ExpectedFilterRulesSHA256: filter, ExpectedNATRulesSHA256: nat,
		RuleProofsComplete: filterComplete && natComplete,
		FilterTouched:      a.filterTouched, NATTouched: a.natTouched, Closed: a.closed,
	}
}
