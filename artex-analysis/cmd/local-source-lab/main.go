// SPDX-License-Identifier: AGPL-3.0-only
// A fixed, offline FreeBSD LAB check. It never invokes PF or a network client.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"
)

const outputLimit = 64 * 1024

type proof struct {
	Status                   string `json:"status"`
	Purpose                  string `json:"purpose,omitempty"`
	Checks                   int    `json:"checks,omitempty"`
	Records                  int    `json:"records,omitempty"`
	Rejected                 int    `json:"rejected"`
	ActiveBlocks             int    `json:"activeBlocks,omitempty"`
	EffectiveUID             int    `json:"effectiveUid,omitempty"`
	TrustedLocalReadAccepted bool   `json:"trustedLocalReadAccepted"`
	WritableLogRejected      bool   `json:"writableLogRejected"`
	SymlinkLogRejected       bool   `json:"symlinkLogRejected"`
	CLIIdentityFlagsRejected int    `json:"cliIdentityFlagsRejected"`
	ProvenanceVerified       bool   `json:"provenanceVerified"`
	ProvenanceKind           string `json:"provenanceKind,omitempty"`
	SensorBootAuthenticated  bool   `json:"sensorBootAuthenticated"`
	AnalysisStatus           string `json:"analysisStatus,omitempty"`
	Reason                   string `json:"reason,omitempty"`
}

type agentSummary struct {
	Type                               string `json:"type"`
	ApplicationStatus                  string `json:"applicationStatus"`
	EffectiveUID                       int    `json:"effectiveUid"`
	CollectorAuthenticationImplemented *bool  `json:"collectorAuthenticationImplemented"`
	LocalSource                        bool   `json:"localSource"`
	LabEnvelopeIdentity                *bool  `json:"labEnvelopeIdentity"`
	SyntheticRetiming                  *bool  `json:"syntheticRetiming"`
	Records                            int    `json:"records"`
	Rejected                           *int   `json:"rejected"`
	ActiveBlocks                       int    `json:"activeBlocks"`
	AnalysisBackend                    string `json:"analysisBackend"`
	AnalysisStatus                     string `json:"analysisStatus"`
	Provenance                         struct {
		Kind                    string `json:"kind"`
		Verified                bool   `json:"verified"`
		Purpose                 string `json:"purpose"`
		SensorBootAuthenticated *bool  `json:"sensorBootAuthenticated"`
	} `json:"provenance"`
}

func validateSummary(data []byte) error {
	var s agentSummary
	dec := json.NewDecoder(bytes.NewReader(data))
	if dec.Decode(&s) != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("invalid_agent_summary")
	}
	if s.Type != "summary" || s.ApplicationStatus != "simulation_only" || s.EffectiveUID != 65534 ||
		!explicitFalse(s.CollectorAuthenticationImplemented) || !s.LocalSource || !explicitFalse(s.LabEnvelopeIdentity) || !explicitFalse(s.SyntheticRetiming) ||
		s.Records != 1 || s.Rejected == nil || *s.Rejected != 0 || s.ActiveBlocks != 2 || s.AnalysisBackend != "none" || s.AnalysisStatus != "disabled" ||
		s.Provenance.Kind != "local_unix_mode_snapshot" || !s.Provenance.Verified || s.Provenance.Purpose != "synthetic_lab" || !explicitFalse(s.Provenance.SensorBootAuthenticated) {
		return errors.New("unexpected_agent_summary")
	}
	return nil
}

func explicitFalse(value *bool) bool { return value != nil && !*value }

// Keep the first fixture record's JSON number spellings and replace only its
// observation time. No sensor identities are taken from the envelope.
func freshRecord(firstLine []byte, now time.Time) ([]byte, error) {
	var env struct {
		Channel struct {
			CollectorID string `json:"collectorId"`
			InterfaceID string `json:"interfaceId"`
		} `json:"channel"`
		Record json.RawMessage `json:"record"`
	}
	if len(firstLine) > 32768 || json.Unmarshal(firstLine, &env) != nil || env.Channel.CollectorID != "suricata-lab" || env.Channel.InterfaceID != "wan" {
		return nil, errors.New("invalid_lab_fixture")
	}
	var record map[string]json.RawMessage
	if json.Unmarshal(env.Record, &record) != nil || record == nil || string(record["event_type"]) != `"alert"` {
		return nil, errors.New("invalid_lab_fixture")
	}
	record["timestamp"], _ = json.Marshal(now.UTC().Format(time.RFC3339Nano))
	data, err := json.Marshal(record)
	if err != nil || len(data) > 32768 {
		return nil, errors.New("invalid_lab_fixture")
	}
	return append(data, '\n'), nil
}

type boundedBuffer struct {
	data     bytes.Buffer
	overflow bool
}

func (b *boundedBuffer) Len() int      { return b.data.Len() }
func (b *boundedBuffer) Bytes() []byte { return b.data.Bytes() }

func (b *boundedBuffer) Write(data []byte) (int, error) {
	if len(data) > outputLimit-b.Len() {
		b.overflow = true
		return 0, errors.New("agent_output_limit")
	}
	return b.data.Write(data)
}

func main() {
	p := proof{Status: "failed"}
	if len(os.Args) != 1 {
		p.Reason = "arguments_forbidden"
	} else {
		var err error
		p, err = runLab()
		if err != nil {
			p = proof{Status: "failed", Reason: err.Error()}
		}
	}
	if json.NewEncoder(os.Stdout).Encode(p) != nil || p.Status != "passed" {
		os.Exit(1)
	}
}
