// SPDX-License-Identifier: AGPL-3.0-only
package imageidentity

import (
	"encoding/json"
	"regexp"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
)

type initializationState uint8

const (
	initializationNew initializationState = iota
	initializationRecover
	initializationReady
)

// The journal contains expectations, never a password or a private key. It is
// committed before the adapter may remove the XML marker. A ready proof keeps
// the original schema so already initialized installations remain compatible.
type initializationJournal struct {
	BuildID          string `json:"buildId"`
	Profile          string `json:"profile"`
	WAN              string `json:"wan"`
	LAN              string `json:"lan"`
	IdentityReady    bool   `json:"identityReady"`
	PasswordVerified bool   `json:"passwordVerified"`
	Fingerprint      string `json:"certificateSha256"`
	LabOnly          bool   `json:"labOnly"`
}

func parseInitializationJournal(data []byte, buildID, profile string) (initializationJournal, error) {
	var journal initializationJournal
	var fields map[string]json.RawMessage
	iface := regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.]{0,31}$`)
	if safejson.Decode(data, &journal, 4096, false) != nil || json.Unmarshal(data, &fields) != nil || len(fields) != 8 ||
		!regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(buildID) || journal.BuildID != buildID ||
		(profile != "light" && profile != "high") || journal.Profile != profile ||
		journal.IdentityReady || journal.PasswordVerified || !journal.LabOnly ||
		!regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(journal.Fingerprint) ||
		!iface.MatchString(journal.WAN) || !iface.MatchString(journal.LAN) || journal.WAN == journal.LAN {
		return initializationJournal{}, ErrIdentity
	}
	return journal, nil
}

// An XML marker permits a fresh attempt only while the XML is still pending.
// Once removed, only the matching private journal permits read-only recovery.
func planInitialization(configuration, proof []byte, proofExists bool, buildID, profile string) (initializationState, initializationJournal, error) {
	pending, err := PendingConfiguration(configuration, buildID)
	if err != nil || profile != "light" && profile != "high" {
		return initializationNew, initializationJournal{}, ErrIdentity
	}
	if !proofExists {
		if pending {
			return initializationNew, initializationJournal{}, nil
		}
		return initializationNew, initializationJournal{}, ErrIdentity
	}
	if initializationComplete(proof, buildID) {
		if pending {
			return initializationNew, initializationJournal{}, nil // Factory reset.
		}
		return initializationReady, initializationJournal{}, nil
	}
	journal, err := parseInitializationJournal(proof, buildID, profile)
	if err != nil {
		return initializationNew, initializationJournal{}, ErrIdentity
	}
	if pending {
		return initializationNew, initializationJournal{}, nil
	}
	return initializationRecover, journal, nil
}

func recoveryPassword(data []byte) (string, error) {
	var credential struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if safejson.Decode(data, &credential, 4096, false) != nil || credential.Username != "admin" || !ValidPassword(credential.Password) {
		return "", ErrIdentity
	}
	return credential.Password, nil
}
