// SPDX-License-Identifier: AGPL-3.0-only
package policy

import (
	"testing"
	"time"
)

func TestOneWayProbeHasSourceOnlyShortContainment(t *testing.T) {
	cfg := labConfig(t)
	cfg.Collectors["pf-local"] = []string{"external_probe"}
	e := engineFor(t, cfg)
	event := testExternal()
	event.Detector = "external_probe"
	event.PeerIP = ""
	event.Attribution = "observed_packet"
	result := e.Ingest(event, Channel{CollectorID: "pf-local"}, testNow, Options{})
	if len(result.Actions) != 1 || result.Actions[0].Action != "block_source" {
		t.Fatal(result)
	}
	expires, _ := time.Parse(time.RFC3339Nano, result.Actions[0].ExpiresAt)
	if expires.After(testNow.Add(time.Minute)) {
		t.Fatal("one-way evidence created a long block")
	}
	if e.ValidateCandidate(event, Channel{CollectorID: "pf-local"}, "block_destination", testNow) == nil {
		t.Fatal("unilateral evidence widened to uploads")
	}
	event.PeerIP = "192.168.10.20"
	if e.ValidateCandidate(event, Channel{CollectorID: "pf-local"}, "block_source", testNow) == nil {
		t.Fatal("false bidirectional attribution")
	}
	event = testExternal()
	event.Detector = "external_probe"
	event.PeerIP = ""
	event.Attribution = "observed_packet"
	if e.ValidateCandidate(event, testChannel, "block_source", testNow) == nil {
		t.Fatal("collector authority widened")
	}
}
