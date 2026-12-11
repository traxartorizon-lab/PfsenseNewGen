// SPDX-License-Identifier: AGPL-3.0-only
package imageidentity

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"strings"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
)

type stageFailure struct{ code string }

const maxConfigurationBytes = 16 << 20

// A removed XML marker alone cannot prove that initialization committed.
func initializationComplete(data []byte, buildID string) bool {
	var proof struct {
		BuildID          string `json:"buildId"`
		IdentityReady    bool   `json:"identityReady"`
		PasswordVerified bool   `json:"passwordVerified"`
		Fingerprint      string `json:"certificateSha256"`
		LabOnly          bool   `json:"labOnly"`
	}
	return safejson.Decode(data, &proof, 4096, false) == nil &&
		regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(buildID) && proof.BuildID == buildID &&
		proof.IdentityReady && proof.PasswordVerified && proof.LabOnly &&
		regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(proof.Fingerprint)
}

func (e stageFailure) Error() string { return "image_identity_stage_" + e.code }
func (e stageFailure) Unwrap() error { return ErrIdentity }

// FailureCode exposes only a fixed stage label, never private command output.
func FailureCode(err error) string {
	var failure stageFailure
	if errors.As(err, &failure) && regexp.MustCompile(`^[a-z_]{1,48}$`).MatchString(failure.code) {
		return failure.Error()
	}
	return "image_identity_not_ready"
}

// PendingConfiguration reads the complete bounded XML document. Comments,
// unrelated tags and duplicate markers cannot authorize initialization.
func PendingConfiguration(data []byte, buildID string) (bool, error) {
	if len(data) == 0 || len(data) > maxConfigurationBytes || !regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(buildID) {
		return false, ErrIdentity
	}
	decoder := xml.NewDecoder(bytes.NewReader(data))
	stack := []string{}
	markers, ids, roots := 0, 0, 0
	value := ""
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return false, ErrIdentity
		}
		switch token := token.(type) {
		case xml.Directive:
			return false, ErrIdentity
		case xml.StartElement:
			if token.Name.Space != "" || len(stack) >= 64 {
				return false, ErrIdentity
			}
			if len(stack) == 0 {
				roots++
				if roots != 1 || token.Name.Local != "pfsense" {
					return false, ErrIdentity
				}
			}
			stack = append(stack, token.Name.Local)
			switch strings.Join(stack, "/") {
			case "pfsense/installedpackages/arteximage":
				markers++
			case "pfsense/installedpackages/arteximage/buildid":
				ids++
			}
		case xml.EndElement:
			if len(stack) == 0 {
				return false, ErrIdentity
			}
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) == 0 && strings.TrimSpace(string(token)) != "" {
				return false, ErrIdentity
			}
			if strings.Join(stack, "/") == "pfsense/installedpackages/arteximage/buildid" {
				value += string(token)
				if len(value) > 128 {
					return false, ErrIdentity
				}
			}
		}
	}
	if roots != 1 || len(stack) != 0 {
		return false, ErrIdentity
	}
	if markers == 0 {
		return false, nil
	}
	if markers != 1 || ids != 1 || strings.TrimSpace(value) != buildID {
		return false, ErrIdentity
	}
	return true, nil
}
