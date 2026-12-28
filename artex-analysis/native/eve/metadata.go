// SPDX-License-Identifier: AGPL-3.0-only
package eve

import (
	"encoding/json"
	"errors"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
	"time"
)

// Flow retains only network counters and the sensor's original client/server
// tuple. It never asserts NAT translation, file content or exfiltration.
type Flow struct {
	ID              string    `json:"id"`
	ObservedAt      time.Time `json:"observedAt"`
	SourceIP        string    `json:"sourceIp"`
	DestinationIP   string    `json:"destinationIp"`
	SourcePort      *uint16   `json:"sourcePort,omitempty"`
	DestinationPort *uint16   `json:"destinationPort,omitempty"`
	Protocol        string    `json:"protocol"`
	BytesToServer   uint64    `json:"bytesToServer"`
	BytesToClient   uint64    `json:"bytesToClient"`
	PacketsToServer uint64    `json:"packetsToServer"`
	PacketsToClient uint64    `json:"packetsToClient"`
}
type Metadata struct {
	Kind         string
	Flow         *Flow
	ObservedAt   time.Time
	CaptureDrops uint64
}

func count(raw json.RawMessage) (uint64, error) {
	value, err := decimalID(raw)
	if err != nil {
		return 0, err
	}
	var out uint64
	for _, c := range value {
		out = out*10 + uint64(c-'0')
	}
	if out > 9007199254740991 {
		return 0, errors.New("counter_out_of_bounds")
	}
	return out, nil
}
func ParseMetadata(data []byte, now time.Time) (Metadata, error) {
	var r struct {
		recordDTO
		Stats struct {
			Capture struct {
				Drops json.RawMessage `json:"kernel_drops"`
			} `json:"capture"`
		} `json:"stats"`
	}
	if safejson.Decode(data, &r, MaxRecordBytes, true) != nil {
		return Metadata{}, errors.New("invalid_metadata")
	}
	at, _, err := timestamp(r.Timestamp)
	observed, e := time.Parse(time.RFC3339Nano, at)
	if err != nil || e != nil || observed.Before(now.Add(-120*time.Second)) || observed.After(now.Add(10*time.Second)) {
		return Metadata{}, errors.New("stale_metadata")
	}
	m := Metadata{Kind: r.EventType, ObservedAt: observed}
	if r.EventType == "stats" {
		if len(r.Stats.Capture.Drops) > 0 {
			m.CaptureDrops, err = count(r.Stats.Capture.Drops)
		}
		return m, err
	}
	if r.EventType != "flow" {
		return m, nil
	}
	id, err := decimalID(r.FlowID)
	if err != nil {
		return Metadata{}, err
	}
	tuple, err := parseTuple(r.SourceIP, r.DestinationIP, r.SourcePort, r.DestinationPort)
	if err != nil {
		return Metadata{}, err
	}
	proto, err := canonicalProtocol(r.Protocol)
	if err != nil {
		return Metadata{}, err
	}
	var counters struct {
		BS json.RawMessage `json:"bytes_toserver"`
		BC json.RawMessage `json:"bytes_toclient"`
		PS json.RawMessage `json:"pkts_toserver"`
		PC json.RawMessage `json:"pkts_toclient"`
	}
	if safejson.Decode(r.Flow, &counters, MaxRecordBytes, true) != nil {
		return Metadata{}, errors.New("invalid_flow")
	}
	f := &Flow{ID: id, ObservedAt: observed, SourceIP: canonicalIP(tuple.source), DestinationIP: canonicalIP(tuple.destination), SourcePort: tuple.sourcePort, DestinationPort: tuple.destinationPort, Protocol: proto}
	targets := []*uint64{&f.BytesToServer, &f.BytesToClient, &f.PacketsToServer, &f.PacketsToClient}
	for i, raw := range []json.RawMessage{counters.BS, counters.BC, counters.PS, counters.PC} {
		*targets[i], err = count(raw)
		if err != nil {
			return Metadata{}, err
		}
	}
	m.Flow = f
	return m, nil
}

// NormalizeWithFlow joins only a fresh same-ID, same-protocol, equal/reversed
// wire tuple from the same authenticated channel's private cache. Raw free-form
// fields are discarded. A flow alone never creates an alert or policy event.
func (n *Normalizer) NormalizeWithFlow(data []byte, channel Channel, f Flow, now time.Time) Result {
	var r recordDTO
	if safejson.Decode(data, &r, MaxRecordBytes, true) != nil {
		return rejected("invalid_record")
	}
	id, err := decimalID(r.FlowID)
	proto, e := canonicalProtocol(r.Protocol)
	wire, x := parseTuple(r.SourceIP, r.DestinationIP, r.SourcePort, r.DestinationPort)
	flow, y := parseTuple(f.SourceIP, f.DestinationIP, mustRaw(f.SourcePort), mustRaw(f.DestinationPort))
	if err != nil || e != nil || x != nil || y != nil || id != f.ID || proto != f.Protocol || !tuplesMatch(wire, flow) || f.ObservedAt.Before(now.Add(-120*time.Second)) || f.ObservedAt.After(now.Add(10*time.Second)) {
		return rejected("flow_context_mismatch")
	}
	joined := map[string]any{"src_ip": f.SourceIP, "dest_ip": f.DestinationIP, "pkts_toserver": f.PacketsToServer, "pkts_toclient": f.PacketsToClient}
	if f.SourcePort != nil {
		joined["src_port"] = *f.SourcePort
	}
	if f.DestinationPort != nil {
		joined["dest_port"] = *f.DestinationPort
	}
	r.Flow, _ = json.Marshal(joined)
	normalized, _ := json.Marshal(r)
	return n.Normalize(normalized, channel)
}
func mustRaw(v *uint16) json.RawMessage {
	if v == nil {
		return nil
	}
	b, _ := json.Marshal(*v)
	return b
}

// SanitizeAlert discards signature prose, headers, metadata and payload before
// the bounded pending-flow join retains any record bytes.
func SanitizeAlert(data []byte) ([]byte, string, error) {
	var r recordDTO
	var a alertDTO
	if safejson.Decode(data, &r, MaxRecordBytes, true) != nil || r.EventType != "alert" || safejson.Decode(r.Alert, &a, MaxRecordBytes, true) != nil {
		return nil, "", errors.New("invalid_alert")
	}
	id, err := decimalID(r.FlowID)
	if err != nil {
		return nil, "", err
	}
	r.Alert, _ = json.Marshal(a)
	r.FlowID, _ = json.Marshal(id)
	r.Flow = nil // The only flow context admitted is the separately observed flow.
	out, err := json.Marshal(r)
	return out, id, err
}
