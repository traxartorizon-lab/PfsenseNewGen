// SPDX-License-Identifier: AGPL-3.0-only
package eve

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
)

type fixture struct {
	Channel Channel         `json:"channel"`
	Record  json.RawMessage `json:"record"`
}

func fixtures(t testing.TB) (Config, []fixture) {
	t.Helper()
	data, err := os.ReadFile("../../../config/suricata-lab.json")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfig(data)
	if err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile("../../../fixtures/eve.synthetic.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var rows []fixture
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		var row fixture
		if json.Unmarshal(line, &row) != nil {
			t.Fatal("fixture decode")
		}
		rows = append(rows, row)
	}
	return cfg, rows
}
func normalizer(t testing.TB, cfg Config) *Normalizer {
	t.Helper()
	n, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return n
}
func mutate(t testing.TB, data []byte, change func(map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	change(m)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func normalized(t testing.TB, n *Normalizer, row fixture, change func(map[string]any)) Result {
	t.Helper()
	data := row.Record
	if change != nil {
		data = mutate(t, data, change)
	}
	return n.Normalize(data, row.Channel)
}

func TestFixturesMatchJavaScriptIdentityAndScope(t *testing.T) {
	cfg, rows := fixtures(t)
	n := normalizer(t, cfg)
	ids := []string{"b2ec2af95969277647b4dbc24ca94545170bd9e015fa9f263b18ec08045a16d8", "34ef5438630837fa14e6d63cd89aa69335a6b28bd16912a169fbce1f94d1988d", "9ebbf73efa75f2376f18edc53f8028bbbe0e2884a0eaebc039f103357140dab7", "4074bc668654eb89035049bc263ae3ad60d48e48a51afa67fbd2631ef490eb52"}
	statuses := []string{"eligible", "eligible", "evidence_only", "evidence_only"}
	counts := []int{2, 1, 2, 0}
	for i, row := range rows {
		r := n.Normalize(row.Record, row.Channel)
		if r.Status != statuses[i] || r.Evidence == nil || r.Evidence.ID != "eve-"+ids[i] || r.Evidence.EvidenceID != r.Evidence.ID || len(r.AnalysisCandidates) != counts[i] {
			t.Fatalf("fixture %d: %+v", i, r)
		}
		for _, candidate := range r.AnalysisCandidates {
			if candidate.Action == "quarantine_host" || candidate.PolicyEvent.SubjectIP == "192.168.10.20" || candidate.PolicyEvent.Attribution != "bidirectional_session" {
				t.Fatalf("scope widened: %+v", candidate)
			}
		}
	}
	inbound := n.Normalize(rows[0].Record, rows[0].Channel)
	if inbound.Evidence.FlowID != "18446744073709551000" || inbound.Evidence.ObservedAt != "2026-12-06T15:00:00.000Z" || inbound.PolicyEvent.SubjectIP != "203.0.113.9" || !reflect.DeepEqual(inbound.AnalysisCandidates[0].AllowedRisks, []string{"suspected"}) {
		t.Fatal("inbound contract")
	}
	response := n.Normalize(rows[1].Record, rows[1].Channel)
	if response.PolicyEvent.SubjectIP != "198.51.100.12" || response.PolicyEvent.PeerIP != "192.168.10.20" || response.PolicyEvent.Detector != "suspicious_destination" || response.PolicyEvent.Interface != "lan" || *response.Evidence.SourcePort != 443 || *response.Evidence.DestinationPort != 55000 {
		t.Fatal("reverse response changed original client/server roles")
	}
	unknown := n.Normalize(rows[2].Record, rows[2].Channel)
	if unknown.Reason != "rule_not_approved" || unknown.PolicyEvent != nil || !reflect.DeepEqual(unknown.AnalysisCandidates[0].AllowedRisks, []string{"suspected", "high"}) {
		t.Fatal("unknown signature authorization")
	}
	if n.Normalize(rows[3].Record, rows[3].Channel).Reason != "two_way_evidence_missing" {
		t.Fatal("unilateral flow")
	}
}

func TestExactIdentifiersAndBoundedNumericParsing(t *testing.T) {
	cfg, rows := fixtures(t)
	n := normalizer(t, cfg)
	for _, field := range []string{"flow_id", "tx_id", "pcap_cnt"} {
		for _, raw := range []string{`9007199254740992`, `18446744073709551615`, `"18446744073709551616"`, `"-1"`, `"1e3"`, `-1`, `1.5`, `null`, `true`, `1e999999999`, `1e-999999999`} {
			data := mutate(t, rows[0].Record, func(m map[string]any) { m[field] = json.RawMessage(raw) })
			r := n.Normalize(data, rows[0].Channel)
			if r.Status != "rejected" || r.Reason != "invalid_numeric_id" {
				t.Fatalf("%s=%s: %+v", field, raw, r)
			}
		}
		for _, raw := range []string{`9007199254740991`, `"18446744073709551615"`, `"9007199254740992"`, `"0001"`, `1e3`, `0`, `-0`} {
			r := normalized(t, n, rows[0], func(m map[string]any) { m[field] = json.RawMessage(raw) })
			if r.Status == "rejected" {
				t.Fatalf("valid %s=%s: %+v", field, raw, r)
			}
		}
	}
	for _, value := range []any{uint64(4294967296), "4294967296", "18446744073709551615"} {
		r := normalized(t, n, rows[0], func(m map[string]any) { m["alert"].(map[string]any)["signature_id"] = value })
		if r.Status != "rejected" {
			t.Fatal("uint32 signature overflow accepted")
		}
	}
	a := normalized(t, n, rows[0], func(m map[string]any) { m["tx_id"] = "18446744073709551614" })
	b := normalized(t, n, rows[0], func(m map[string]any) { m["tx_id"] = "18446744073709551615" })
	if a.Evidence.ID == b.Evidence.ID {
		t.Fatal("exact transaction IDs collapsed")
	}
	a = normalized(t, n, rows[0], func(m map[string]any) { m["pcap_cnt"] = "18446744073709551614" })
	b = normalized(t, n, rows[0], func(m map[string]any) { m["pcap_cnt"] = "18446744073709551615" })
	if a.Evidence.ID == b.Evidence.ID {
		t.Fatal("exact packet IDs collapsed")
	}
}

func TestTimestampPrecisionOffsetAndReplaySanitization(t *testing.T) {
	cfg, rows := fixtures(t)
	n := normalizer(t, cfg)
	get := func(clock string) Result {
		return normalized(t, n, rows[0], func(m map[string]any) { m["timestamp"] = clock })
	}
	a, b, c := get("2026-12-06T15:00:00.000123+0000"), get("2026-12-06T15:00:00.000124Z"), get("2026-12-06T12:00:00.000123-03:00")
	if a.Evidence.ID == b.Evidence.ID || a.Evidence.ID != c.Evidence.ID || a.Evidence.ObservedAt != b.Evidence.ObservedAt {
		t.Fatal("timestamp canonicalization lost precision")
	}
	for _, clock := range []string{"2026-12-06T15:00:00", "2026-02-30T15:00:00Z", "2026-12-06T24:00:00Z", "2026-12-06T15:00:00+2500", "2026-12-06T15:00:00+00:60", "2026-12-06T15:00:60Z", "2026-12-06T15:00:00.1234567890Z", "not-a-date"} {
		if r := get(clock); r.Reason != "invalid_timestamp" {
			t.Fatalf("%s: %+v", clock, r)
		}
	}
	base := n.Normalize(rows[0].Record, rows[0].Channel)
	changed := normalized(t, n, rows[0], func(m map[string]any) {
		m["alert"].(map[string]any)["signature"] = "Authorization: Bearer SECRET_CANARY"
		m["alert"].(map[string]any)["action"] = "blocked"
		m["http"] = map[string]any{"headers": "SECRET_CANARY", "payload": nil}
		m["payload"] = "SECRET_CANARY"
		m["detector"] = "lan_compromise"
		m["assetId"] = "SECRET_CANARY"
		m["bindingId"] = "SECRET_CANARY"
		m["attribution"] = "forged"
	})
	encoded, _ := json.Marshal(changed)
	if changed.Evidence.ID != base.Evidence.ID || bytes.Contains(encoded, []byte("SECRET_CANARY")) || len(changed.Evidence.Note) > 256 || changed.PolicyEvent.Detector != "external_attack" {
		t.Fatal("metadata changed identity or escaped sanitization")
	}
	for _, candidate := range changed.AnalysisCandidates {
		if candidate.Action == "quarantine_host" || candidate.PolicyEvent.AssetID != "" || candidate.PolicyEvent.BindingID != "" {
			t.Fatal("invented LAN authority")
		}
	}
}

func TestOriginalTupleAndOnlyObservedTwoWayCountersAuthorize(t *testing.T) {
	cfg, rows := fixtures(t)
	n := normalizer(t, cfg)
	for _, change := range []func(map[string]any){
		func(m map[string]any) { delete(m, "flow"); m["attribution"] = "bidirectional_session" },
		func(m map[string]any) {
			f := m["flow"].(map[string]any)
			delete(f, "pkts_toclient")
			f["state"] = "established"
		},
		func(m map[string]any) { m["flow"].(map[string]any)["pkts_toclient"] = 0 },
		func(m map[string]any) { m["flow"].(map[string]any)["pkts_toserver"] = -1 },
		func(m map[string]any) {
			m["flow"].(map[string]any)["pkts_toclient"] = json.RawMessage(`9007199254740992`)
		},
		func(m map[string]any) { m["flow"].(map[string]any)["pkts_toclient"] = "1e3" },
		func(m map[string]any) { f := m["flow"].(map[string]any); delete(f, "src_ip"); delete(f, "dest_ip") },
		func(m map[string]any) { m["flow"].(map[string]any)["src_ip"] = "203.0.113.99" },
		func(m map[string]any) { m["flow"].(map[string]any)["dest_port"] = 444 },
	} {
		r := normalized(t, n, rows[0], change)
		if r.Status != "evidence_only" || r.PolicyEvent != nil || len(r.AnalysisCandidates) != 0 {
			t.Fatalf("unverified tuple authorized: %+v", r)
		}
	}
	request := normalized(t, n, rows[1], func(m map[string]any) {
		m["src_ip"] = "192.168.10.20"
		m["src_port"] = 55000
		m["dest_ip"] = "198.51.100.12"
		m["dest_port"] = 443
		m["direction"] = "to_server"
	})
	if request.Status != "evidence_only" || len(request.AnalysisCandidates) != 1 || request.AnalysisCandidates[0].PolicyEvent.SubjectIP != "198.51.100.12" {
		t.Fatal("request direction lost remote server")
	}
	cfg.Rules[0].Risk = "critical"
	critical := normalizer(t, cfg).Normalize(rows[0].Record, rows[0].Channel)
	if !reflect.DeepEqual(critical.AnalysisCandidates[0].AllowedRisks, risks) {
		t.Fatal("approved critical scope missing")
	}
	for _, field := range []string{"gid", "rev", "signature_id"} {
		r := normalized(t, n, rows[0], func(m map[string]any) { m["alert"].(map[string]any)[field] = 2 })
		if r.PolicyEvent != nil || r.Reason != "rule_not_approved" {
			t.Fatal("unapproved signature tuple")
		}
	}
	for _, field := range []string{"direction", "proto"} {
		r := normalized(t, n, rows[0], func(m map[string]any) {
			if field == "direction" {
				m[field] = "to_client"
			} else {
				m[field] = "UDP"
			}
		})
		if r.PolicyEvent != nil {
			t.Fatal("unapproved direction/protocol")
		}
	}
}

func TestIPv6CanonicalIdentityAndUnsafeAddresses(t *testing.T) {
	cfg, rows := fixtures(t)
	n := normalizer(t, cfg)
	get := func(src, dst string) Result {
		return normalized(t, n, rows[0], func(m map[string]any) {
			m["src_ip"] = src
			m["dest_ip"] = dst
			f := m["flow"].(map[string]any)
			f["src_ip"] = src
			f["dest_ip"] = dst
		})
	}
	a, b := get("2001:0DB8:0:0:0:0:0:9", "fd42:0010::20"), get("2001:db8::9", "fd42:10:0:0:0:0:0:20")
	if a.Status != "eligible" || a.Evidence.ID != b.Evidence.ID || a.PolicyEvent.SubjectIP != "2001:db8:0:0:0:0:0:9" || a.PolicyEvent.PeerIP != "fd42:10:0:0:0:0:0:20" {
		t.Fatalf("IPv6: %+v", a)
	}
	for _, src := range []string{"attacker.example", "203.0.113.9;command", "203.0.113.9/32", "203.0.113.9 ", "::ffff:203.0.113.9", "::ffff:cb00:7109", "fe80::1%wan", "203.000.113.9"} {
		if get(src, "192.168.10.20").Status != "rejected" {
			t.Fatalf("unsafe IP %s", src)
		}
	}
	for _, src := range []string{"192.168.10.30", "127.0.0.1", "10.0.0.1", "0.1.2.3", "224.0.0.1"} {
		r := get(src, "192.168.10.20")
		if r.Status != "evidence_only" || r.PolicyEvent != nil || len(r.AnalysisCandidates) != 0 {
			t.Fatal("non-external source authorized")
		}
	}
	for _, proto := range []string{"IPv6-ICMP", "ICMPV6", "ICMPv6", "SCTP", "tcp", "UDP", "ICMP"} {
		r := normalized(t, n, rows[2], func(m map[string]any) { m["proto"] = proto })
		if r.Status == "rejected" {
			t.Fatalf("protocol %s", proto)
		}
		if strings.Contains(strings.ToUpper(proto), "ICMP") && proto != "ICMP" && r.Evidence.Protocol != "ICMPv6" {
			t.Fatal("ICMPv6 alias")
		}
	}
}

func TestStrictDecodingLimitsAndChannelAuthority(t *testing.T) {
	cfg, rows := fixtures(t)
	n := normalizer(t, cfg)
	row := rows[0]
	for _, data := range [][]byte{[]byte(`null`), []byte(`[]`), []byte(`{}`), []byte(`{"event_type":"alert","event_type":"alert"}`), []byte(`{"event_type":"alert","Event_Type":"alert"}`), []byte(`{"event_type":"alert","alert":{"signature_id":1,"Signature_ID":1}}`), []byte(`{"event_type":"alert","flow":{"pkts_toserver":1,"pkts_toserver":2}}`), append([]byte(`{"payload":"`), 0xff, '"', '}')} {
		if n.Normalize(data, row.Channel).Status != "rejected" {
			t.Fatalf("malformed JSON %q", data)
		}
	}
	for _, size := range []int{MaxRecordBytes, MaxRecordBytes + 1} {
		data := append(append([]byte{}, row.Record...), bytes.Repeat([]byte(" "), size-len(row.Record))...)
		if r := n.Normalize(data, row.Channel); r.Reason != "record_too_large" {
			t.Fatalf("limit %d: %+v", size, r)
		}
	}
	for _, patch := range []struct {
		key    string
		value  any
		reason string
	}{{"event_type", "http", "unsupported_event_type"}, {"src_port", 65536, "invalid_port"}, {"dest_port", -1, "invalid_port"}, {"src_port", "443", "invalid_port"}, {"proto", "TCP;command", "unsupported_protocol"}, {"src_ip", "2001:db8::9", "address_family_mismatch"}, {"alert", nil, "invalid_alert"}, {"flow", "invalid", "invalid_flow"}} {
		r := normalized(t, n, row, func(m map[string]any) { m[patch.key] = patch.value })
		if r.Status != "rejected" || r.Reason != patch.reason {
			t.Fatalf("%s: %+v", patch.key, r)
		}
	}
	for _, severity := range []any{0, 256, -1, 1.5, "1", nil} {
		r := normalized(t, n, row, func(m map[string]any) { m["alert"].(map[string]any)["severity"] = severity })
		if r.Reason != "invalid_severity" {
			t.Fatalf("severity %v: %+v", severity, r)
		}
	}
	for _, channel := range []Channel{{}, {"unknown", row.Channel.SensorBootID, "wan"}, {row.Channel.CollectorID, "boot;command", "wan"}, {row.Channel.CollectorID, row.Channel.SensorBootID, "management"}} {
		if n.Normalize(row.Record, channel).Reason != "channel_not_authorized" {
			t.Fatal("untrusted channel accepted")
		}
	}
	spoofed := normalized(t, n, row, func(m map[string]any) { m["collectorId"] = "evil"; m["sensorBootId"] = "evil"; m["in_iface"] = "lan" })
	if spoofed.PolicyEvent.Interface != "wan" {
		t.Fatal("body changed channel")
	}
	other := row.Channel
	other.SensorBootID = "boot-v2"
	if n.Normalize(row.Record, other).Evidence.ID == spoofed.Evidence.ID {
		t.Fatal("sensor boot namespace lost")
	}
	cfg.Collectors["a:b"] = Collector{[]string{"wan"}}
	cfg.Collectors["a"] = Collector{[]string{"wan"}}
	otherN := normalizer(t, cfg)
	if otherN.Normalize(row.Record, Channel{"a:b", "c", "wan"}).Evidence.ID == otherN.Normalize(row.Record, Channel{"a", "b:c", "wan"}).Evidence.ID {
		t.Fatal("channel tuple boundary collision")
	}
}

func TestConfigurationValidationAndImmutableCompilation(t *testing.T) {
	cfg, rows := fixtures(t)
	n := normalizer(t, cfg)
	before := n.Normalize(rows[0].Record, rows[0].Channel)
	cfg.LANCIDRs[0] = "203.0.113.0/24"
	cfg.WANInterfaces[0] = "evil"
	cfg.Collectors["suricata-lab"].Interfaces[0] = "evil"
	cfg.Rules[0].SignatureID[0] = '1'
	cfg.Rules[0].Risk = "critical"
	if after := n.Normalize(rows[0].Record, rows[0].Channel); !reflect.DeepEqual(before, after) {
		t.Fatal("caller mutation changed compiled normalizer")
	}
	for _, change := range []func(*Config){func(c *Config) { c.Rules = append(c.Rules, c.Rules[0]) }, func(c *Config) { c.Rules[0].Detector = "lan_compromise" }, func(c *Config) { c.Rules[0].Protocol = "" }, func(c *Config) { c.InternalInterfaces = append(c.InternalInterfaces, "wan") }, func(c *Config) { c.Collectors["bad;"] = Collector{[]string{"wan"}} }, func(c *Config) { c.LANCIDRs = []string{"::ffff:192.0.2.1/128"} }, func(c *Config) { c.Rules[0].SignatureID = json.RawMessage(`4294967296`) }} {
		fresh, _ := fixtures(t)
		change(&fresh)
		if _, err := New(fresh); err == nil {
			t.Fatal("invalid config accepted")
		}
	}
	for _, data := range []string{`{"lanCidrs":[],"extra":true}`, `{"lanCidrs":[],"LANCIDRS":[]}`, `{"rules":null}`, `null`, `{"rules":[],"rules":[]}`} {
		if _, err := ParseConfig([]byte(data)); err == nil {
			t.Fatal("unsafe config JSON accepted")
		}
	}
	// One immutable normalizer may safely be reused by independent collectors.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got := n.Normalize(rows[0].Record, rows[0].Channel); !reflect.DeepEqual(before, got) {
				t.Error("concurrent normalization changed result")
			}
		}()
	}
	wg.Wait()
}

func FuzzNormalize(f *testing.F) {
	cfg, rows := fixtures(f)
	n := normalizer(f, cfg)
	for _, row := range rows {
		f.Add([]byte(row.Record))
	}
	f.Add([]byte(`null`))
	f.Add([]byte(`{"flow_id":1e999999999}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r := n.Normalize(data, rows[0].Channel)
		if r.AnalysisCandidates == nil {
			t.Fatal("nil candidates")
		}
		if r.Status == "rejected" && (r.Evidence != nil || r.PolicyEvent != nil || len(r.AnalysisCandidates) != 0) {
			t.Fatal("rejected record retained authority")
		}
	})
}
