// SPDX-License-Identifier: AGPL-3.0-only
package sensor

import (
	"encoding/json"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/eve"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
	"testing"
)

func TestPerInterfaceApprovalsStayScopedAndDuplicatesAcrossInterfacesCompile(t *testing.T) {
	rule := eve.Rule{SignatureID: json.RawMessage("9000010"), GID: json.RawMessage("1"), Rev: json.RawMessage("1"), Direction: "to_server", Actor: "flow_client", Detector: "lan_network_suspicion", Risk: "high", Protocol: "TCP"}
	cfg := policy.Config{LANCIDRs: []string{"192.168.10.0/24"}, WANInterfaces: []string{"wan"}, InternalInterfaces: []string{"lan", "opt1"}}
	sources := []Source{{UUID: 1, Interface: "lan", RealInterface: "hn1", SettingsHash: "a", Rules: []eve.Rule{rule}}, {UUID: 2, Interface: "opt1", RealInterface: "hn2", SettingsHash: "b", Rules: []eve.Rule{rule}}}
	profiles := []Profile{{UUID: 1, Interface: "lan", RealInterface: "hn1", SettingsHash: "a", Passive: true, MetadataOnly: true}, {UUID: 2, Interface: "opt1", RealInterface: "hn2", SettingsHash: "b", Passive: true, MetadataOnly: true}}
	compiled, e := SourceConfig(Settings{Sources: sources}, cfg, map[string]string{"hn1": "lan", "hn2": "opt1"}, profiles)
	if e != nil {
		t.Fatal("same exact rule on two sources rejected", e)
	}
	sources[1].Rules = []eve.Rule{}
	compiled, e = SourceConfig(Settings{Sources: sources}, cfg, map[string]string{"hn1": "lan", "hn2": "opt1"}, profiles)
	if e != nil {
		t.Fatal(e)
	}
	n, e := eve.New(compiled)
	if e != nil {
		t.Fatal(e)
	}
	f := eve.Flow{ID: "1", ObservedAt: testNow, SourceIP: "192.168.10.20", DestinationIP: "203.0.113.40", Protocol: "TCP", PacketsToServer: 2, PacketsToClient: 2}
	sp, dp := uint16(44000), uint16(443)
	f.SourcePort = &sp
	f.DestinationPort = &dp
	raw := wire("alert", 1, 9000010, f.SourceIP, f.DestinationIP, testNow)
	allowed := n.NormalizeWithFlow(raw, testChannel, f, testNow)
	ch := testChannel
	ch.InterfaceID = "opt1"
	denied := n.NormalizeWithFlow(raw, ch, f, testNow)
	if allowed.NetworkSuspect == nil || denied.NetworkSuspect != nil {
		t.Fatal("rule approval widened across internal interfaces", allowed.Reason, denied.Reason)
	}
}
