// SPDX-License-Identifier: AGPL-3.0-only
// Offline Suricata EVE normalization. This package never observes packets or
// authenticates a collector; the caller supplies its trusted channel identity.
package eve

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/policy"
	"github.com/traxartorizon-lab/PfsenseNewGen/artex-analysis/native/safejson"
)

const MaxRecordBytes = 32768

var (
	identifier   = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,128}$`)
	decimal      = regexp.MustCompile(`^[0-9]{1,20}$`)
	numeric      = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)
	prefixDigits = regexp.MustCompile(`^[0-9]+$`)
	clockPattern = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?(Z|[+-][0-9]{2}:?[0-9]{2})$`)
	risks        = []string{"suspected", "high", "critical"}
	forbidden    = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("::/96"),
		netip.MustParsePrefix("::1/128"), netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff00::/8"),
	}
)

type Channel struct {
	CollectorID  string `json:"collectorId"`
	SensorBootID string `json:"sensorBootId"`
	InterfaceID  string `json:"interfaceId"`
}

type Evidence struct {
	ID              string  `json:"id"`
	EvidenceID      string  `json:"evidenceId"`
	ObservedAt      string  `json:"observedAt"`
	Kind            string  `json:"kind"`
	SourceIP        string  `json:"sourceIp"`
	DestinationIP   string  `json:"destinationIp"`
	FlowID          string  `json:"flowId"`
	SignatureID     string  `json:"signatureId"`
	Severity        int     `json:"severity"`
	Protocol        string  `json:"protocol"`
	SourcePort      *uint16 `json:"sourcePort,omitempty"`
	DestinationPort *uint16 `json:"destinationPort,omitempty"`
	Note            string  `json:"note"`
}

type Candidate struct {
	Action       string       `json:"action"`
	AllowedRisks []string     `json:"allowedRisks"`
	PolicyEvent  policy.Event `json:"policyEvent"`
}

type Result struct {
	Status             string        `json:"status"`
	Reason             string        `json:"reason,omitempty"`
	Evidence           *Evidence     `json:"evidence,omitempty"`
	PolicyEvent        *policy.Event `json:"policyEvent,omitempty"`
	AnalysisCandidates []Candidate   `json:"analysisCandidates"`
	// A network suspicion still needs independent correlation and a current
	// DHCP binding in the runtime; it is never an endpoint-compromise claim.
	NetworkSuspect *policy.Event `json:"networkSuspect,omitempty"`
}

type Collector struct {
	Interfaces []string `json:"interfaces"`
}

// RawMessage preserves decimal identifiers during configuration decoding.
type Rule struct {
	Interfaces  []string        `json:"interfaces,omitempty"`
	SignatureID json.RawMessage `json:"signatureId"`
	GID         json.RawMessage `json:"gid"`
	Rev         json.RawMessage `json:"rev"`
	Direction   string          `json:"direction"`
	Actor       string          `json:"actor"`
	Detector    string          `json:"detector"`
	Risk        string          `json:"risk"`
	Protocol    string          `json:"protocol,omitempty"`
}

type Config struct {
	LANCIDRs           []string             `json:"lanCidrs"`
	WANInterfaces      []string             `json:"wanInterfaces"`
	InternalInterfaces []string             `json:"internalInterfaces"`
	Collectors         map[string]Collector `json:"collectors"`
	Rules              []Rule               `json:"rules"`
}

type compiledRule struct {
	signatureID, gid, rev, direction, actor, detector, risk, protocol string
	interfaces                                                        map[string]bool
}
type Normalizer struct {
	lans          []netip.Prefix
	wan, internal map[string]bool
	collectors    map[string]map[string]bool
	rules         []compiledRule
}

func ParseConfig(data []byte) (Config, error) {
	var cfg Config
	if err := safejson.Decode(data, &cfg, 128*1024, false); err != nil {
		return Config{}, errors.New("invalid_config")
	}
	if _, err := New(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// New compiles and copies every retained configuration value. Later caller
// mutations cannot change the approved scope or redirect a normalized event.
func New(cfg Config) (*Normalizer, error) {
	bad := func() (*Normalizer, error) { return nil, errors.New("invalid_config") }
	if len(cfg.LANCIDRs) == 0 || len(cfg.LANCIDRs) > 64 || len(cfg.Collectors) == 0 || len(cfg.Collectors) > 64 || cfg.Rules == nil || len(cfg.Rules) > 256 {
		return bad()
	}
	n := &Normalizer{wan: map[string]bool{}, internal: map[string]bool{}, collectors: map[string]map[string]bool{}}
	for _, pair := range []struct {
		values []string
		target map[string]bool
	}{{cfg.WANInterfaces, n.wan}, {cfg.InternalInterfaces, n.internal}} {
		if len(pair.values) == 0 || len(pair.values) > 32 {
			return bad()
		}
		for _, value := range pair.values {
			if !identifier.MatchString(value) {
				return bad()
			}
			pair.target[value] = true
		}
	}
	for value := range n.wan {
		if n.internal[value] {
			return bad()
		}
	}
	for id, collector := range cfg.Collectors {
		if !identifier.MatchString(id) || len(collector.Interfaces) == 0 || len(collector.Interfaces) > 32 {
			return bad()
		}
		allowed := map[string]bool{}
		for _, iface := range collector.Interfaces {
			if !identifier.MatchString(iface) || (!n.wan[iface] && !n.internal[iface]) {
				return bad()
			}
			allowed[iface] = true
		}
		n.collectors[id] = allowed
	}
	for _, cidr := range cfg.LANCIDRs {
		p, err := parseCIDR(cidr)
		if err != nil {
			return bad()
		}
		n.lans = append(n.lans, p)
	}
	keys := map[string]bool{}
	for _, rule := range cfg.Rules {
		if !directionValid(rule.Direction) || !oneOf(rule.Actor, "source", "destination", "flow_client", "flow_server") || !oneOf(rule.Detector, "external_attack", "suspicious_destination", "lan_network_suspicion") || !oneOf(rule.Risk, risks...) {
			return bad()
		}
		if rule.Detector == "lan_network_suspicion" && rule.Actor != "flow_client" {
			return bad()
		}
		sid, err1 := decimalID(rule.SignatureID)
		gid, err2 := decimalID(rule.GID)
		rev, err3 := decimalID(rule.Rev)
		if err1 != nil || err2 != nil || err3 != nil || !signatureValid(sid) {
			return bad()
		}
		proto, err := canonicalProtocol(rule.Protocol)
		if err != nil {
			return bad()
		}
		interfaces := map[string]bool{}
		for _, v := range rule.Interfaces {
			if (!n.wan[v] && !n.internal[v]) || interfaces[v] {
				return bad()
			}
			interfaces[v] = true
		}
		keyBytes, _ := json.Marshal([]any{gid, sid, rev, rule.Direction, rule.Interfaces})
		key := string(keyBytes)
		if keys[key] {
			return bad()
		}
		keys[key] = true
		n.rules = append(n.rules, compiledRule{sid, gid, rev, rule.Direction, rule.Actor, rule.Detector, rule.Risk, proto, interfaces})
	}
	return n, nil
}

// Only these fields are decoded. Free-form signature text, headers, credentials
// and payloads never enter retained evidence or an analytical candidate.
type recordDTO struct {
	Timestamp       string          `json:"timestamp"`
	EventType       string          `json:"event_type"`
	FlowID          json.RawMessage `json:"flow_id"`
	SourceIP        string          `json:"src_ip"`
	SourcePort      json.RawMessage `json:"src_port,omitempty"`
	DestinationIP   string          `json:"dest_ip"`
	DestinationPort json.RawMessage `json:"dest_port,omitempty"`
	Protocol        string          `json:"proto"`
	Direction       string          `json:"direction"`
	Alert           json.RawMessage `json:"alert,omitempty"`
	Flow            json.RawMessage `json:"flow,omitempty"`
	TxID            json.RawMessage `json:"tx_id,omitempty"`
	PcapCount       json.RawMessage `json:"pcap_cnt,omitempty"`
}
type alertDTO struct {
	SignatureID json.RawMessage `json:"signature_id"`
	GID         json.RawMessage `json:"gid"`
	Rev         json.RawMessage `json:"rev"`
	Severity    json.RawMessage `json:"severity"`
}
type flowDTO struct {
	SourceIP        *string         `json:"src_ip"`
	SourcePort      json.RawMessage `json:"src_port"`
	DestinationIP   *string         `json:"dest_ip"`
	DestinationPort json.RawMessage `json:"dest_port"`
	PacketsToServer json.RawMessage `json:"pkts_toserver"`
	PacketsToClient json.RawMessage `json:"pkts_toclient"`
}
type tuple struct {
	source, destination         netip.Addr
	sourcePort, destinationPort *uint16
}

func rejected(reason string) Result {
	return Result{Status: "rejected", Reason: reason, AnalysisCandidates: []Candidate{}}
}

func (n *Normalizer) Normalize(data []byte, channel Channel) Result {
	if n == nil {
		return rejected("invalid_config")
	}
	if !identifier.MatchString(channel.CollectorID) || !identifier.MatchString(channel.SensorBootID) || !identifier.MatchString(channel.InterfaceID) || !n.collectors[channel.CollectorID][channel.InterfaceID] {
		return rejected("channel_not_authorized")
	}
	if len(data) >= MaxRecordBytes {
		return rejected("record_too_large")
	}
	var record recordDTO
	if err := safejson.Decode(data, &record, MaxRecordBytes, true); err != nil {
		return rejected("invalid_record")
	}
	if record.EventType != "alert" {
		return rejected("unsupported_event_type")
	}
	var alert alertDTO
	if len(record.Alert) == 0 || safejson.Decode(record.Alert, &alert, MaxRecordBytes, true) != nil {
		return rejected("invalid_alert")
	}
	severity, err := integer(alert.Severity, 255)
	if err != nil || severity == 0 {
		return rejected("invalid_severity")
	}
	observedAt, precise, err := timestamp(record.Timestamp)
	if err != nil {
		return rejected("invalid_timestamp")
	}
	flowID, err := decimalID(record.FlowID)
	if err != nil {
		return rejected("invalid_numeric_id")
	}
	sid, err := decimalID(alert.SignatureID)
	if err != nil || !signatureValid(sid) {
		return rejected("invalid_numeric_id")
	}
	gid, err := optionalID(alert.GID)
	if err != nil {
		return rejected("invalid_numeric_id")
	}
	rev, err := optionalID(alert.Rev)
	if err != nil {
		return rejected("invalid_numeric_id")
	}
	txID, err := optionalID(record.TxID)
	if err != nil {
		return rejected("invalid_numeric_id")
	}
	pcap, err := optionalID(record.PcapCount)
	if err != nil {
		return rejected("invalid_numeric_id")
	}
	proto, err := canonicalProtocol(record.Protocol)
	if err != nil {
		return rejected("unsupported_protocol")
	}
	wire, err := parseTuple(record.SourceIP, record.DestinationIP, record.SourcePort, record.DestinationPort)
	if err != nil {
		return rejected(err.Error())
	}
	var flow *tuple
	var flowRecord flowDTO
	if len(record.Flow) != 0 {
		if safejson.Decode(record.Flow, &flowRecord, MaxRecordBytes, true) != nil {
			return rejected("invalid_flow")
		}
		if flowRecord.SourceIP != nil || flowRecord.DestinationIP != nil {
			src, dst := "", ""
			if flowRecord.SourceIP != nil {
				src = *flowRecord.SourceIP
			}
			if flowRecord.DestinationIP != nil {
				dst = *flowRecord.DestinationIP
			}
			parsed, err := parseTuple(src, dst, flowRecord.SourcePort, flowRecord.DestinationPort)
			if err != nil {
				return rejected(err.Error())
			}
			flow = &parsed
		}
	}
	var direction any
	if directionValid(record.Direction) {
		direction = record.Direction
	}
	var flowIdentity any
	if flow != nil {
		flowIdentity = []any{canonicalIP(flow.source), canonicalIP(flow.destination), flow.sourcePort, flow.destinationPort}
	}
	identity := []any{"suricata.eve.alert.v1", []string{channel.CollectorID, channel.SensorBootID, channel.InterfaceID}, precise, flowID,
		[]any{canonicalIP(wire.source), canonicalIP(wire.destination), wire.sourcePort, wire.destinationPort, proto}, flowIdentity, []any{gid, sid, rev}, direction, txID, pcap}
	encoded, _ := json.Marshal(identity)
	sum := sha256.Sum256(encoded)
	hash := hex.EncodeToString(sum[:])
	evidenceID := "eve-" + hash
	display := func(value *string) string {
		if value == nil {
			return "?"
		}
		return *value
	}
	evidence := &Evidence{ID: evidenceID, EvidenceID: evidenceID, ObservedAt: observedAt, Kind: "network.alert", SourceIP: canonicalIP(wire.source), DestinationIP: canonicalIP(wire.destination), FlowID: flowID, SignatureID: sid, Severity: int(severity), Protocol: proto, SourcePort: wire.sourcePort, DestinationPort: wire.destinationPort,
		Note: "Alerta Suricata de assinatura " + display(gid) + ":" + sid + ":" + display(rev) + ". Texto bruto, credenciais, cabeçalhos e payload omitidos."}
	result := Result{Status: "evidence_only", Evidence: evidence, AnalysisCandidates: []Candidate{}}
	twoWay := positiveCounter(flowRecord.PacketsToServer) && positiveCounter(flowRecord.PacketsToClient)
	tupleValid := flow == nil || tuplesMatch(wire, *flow)
	makeEvent := func(detector, risk string, subject, peer netip.Addr, action string) policy.Event {
		id := "event-" + hash
		if action != "" {
			id += "-" + action
		}
		return policy.Event{ID: id, EvidenceID: evidenceID, ObservedAt: observedAt, Detector: detector, Risk: risk, SubjectIP: canonicalIP(subject), PeerIP: canonicalIP(peer), Interface: channel.InterfaceID, Attribution: "bidirectional_session"}
	}
	var approved *compiledRule
	for i := range n.rules {
		r := &n.rules[i]
		if r.signatureID == sid && gid != nil && r.gid == *gid && rev != nil && r.rev == *rev && r.direction == record.Direction && r.protocol == proto && (len(r.interfaces) == 0 || r.interfaces[channel.InterfaceID]) {
			approved = r
			break
		}
	}
	if approved != nil && twoWay && tupleValid {
		var subject, peer netip.Addr
		switch approved.actor {
		case "source":
			subject, peer = wire.source, wire.destination
		case "destination":
			subject, peer = wire.destination, wire.source
		case "flow_client":
			if flow != nil {
				subject, peer = flow.source, flow.destination
			}
		case "flow_server":
			if flow != nil {
				subject, peer = flow.destination, flow.source
			}
		}
		ifaceValid := (approved.detector == "external_attack" && n.wan[channel.InterfaceID]) || (approved.detector == "suspicious_destination" && n.internal[channel.InterfaceID])
		if approved.detector == "lan_network_suspicion" && flow != nil && n.internal[channel.InterfaceID] && n.roleValid(peer, subject) {
			event := makeEvent(approved.detector, approved.risk, subject, peer, "")
			result.NetworkSuspect = &event
		}
		if subject.IsValid() && n.roleValid(subject, peer) && ifaceValid {
			event := makeEvent(approved.detector, approved.risk, subject, peer, "")
			result.PolicyEvent = &event
			result.Status = "eligible"
		}
	}
	if flow != nil && twoWay && tupleValid {
		var detector string
		var subject, peer netip.Addr
		var actions []string
		if n.wan[channel.InterfaceID] && n.roleValid(flow.source, flow.destination) {
			detector, subject, peer, actions = "external_attack", flow.source, flow.destination, []string{"block_source", "block_destination"}
		} else if n.internal[channel.InterfaceID] && n.roleValid(flow.destination, flow.source) {
			detector, subject, peer, actions = "suspicious_destination", flow.destination, flow.source, []string{"block_destination"}
		}
		for _, action := range actions {
			maximum := 1
			if p := result.PolicyEvent; p != nil && p.Detector == detector && p.SubjectIP == canonicalIP(subject) && p.PeerIP == canonicalIP(peer) {
				for i, risk := range risks {
					if p.Risk == risk {
						maximum = i
					}
				}
			}
			allowed := append([]string(nil), risks[:maximum+1]...)
			result.AnalysisCandidates = append(result.AnalysisCandidates, Candidate{Action: action, AllowedRisks: allowed, PolicyEvent: makeEvent(detector, "suspected", subject, peer, action)})
		}
	}
	if result.PolicyEvent == nil {
		switch {
		case approved == nil:
			result.Reason = "rule_not_approved"
		case !twoWay:
			result.Reason = "two_way_evidence_missing"
		case !tupleValid:
			result.Reason = "flow_tuple_mismatch"
		default:
			result.Reason = "rule_scope_mismatch"
		}
	}
	return result
}

func oneOf(value string, choices ...string) bool {
	for _, choice := range choices {
		if value == choice {
			return true
		}
	}
	return false
}
func directionValid(value string) bool { return value == "to_server" || value == "to_client" }
func canonicalProtocol(value string) (string, error) {
	if strings.TrimSpace(value) != value {
		return "", errors.New("unsupported_protocol")
	}
	upper := strings.ToUpper(value)
	if upper == "IPV6-ICMP" || upper == "ICMPV6" {
		return "ICMPv6", nil
	}
	if oneOf(upper, "TCP", "UDP", "ICMP", "SCTP") {
		return upper, nil
	}
	return "", errors.New("unsupported_protocol")
}
func decimalID(raw json.RawMessage) (string, error) {
	bad := errors.New("invalid_numeric_id")
	if len(raw) == 0 {
		return "", bad
	}
	if raw[0] == '"' {
		var value string
		if json.Unmarshal(raw, &value) != nil || !decimal.MatchString(value) {
			return "", bad
		}
		n, err := strconv.ParseUint(value, 10, 64)
		if err != nil {
			return "", bad
		}
		return strconv.FormatUint(n, 10), nil
	}
	// A JSON number has the same safe-integer ceiling as the JS implementation.
	// Rational parsing avoids rounding a hostile non-integral number into an ID.
	if len(raw) > 128 || !numeric.Match(raw) {
		return "", bad
	}
	if i := strings.IndexAny(string(raw), "eE"); i >= 0 {
		exponent, err := strconv.Atoi(string(raw[i+1:]))
		if err != nil || exponent < -400 || exponent > 400 {
			return "", bad
		}
	}
	r, ok := new(big.Rat).SetString(string(raw))
	if !ok || !r.IsInt() || r.Sign() < 0 || r.Num().BitLen() > 53 || r.Num().Cmp(big.NewInt(9007199254740991)) > 0 {
		return "", bad
	}
	return r.Num().String(), nil
}
func optionalID(raw json.RawMessage) (*string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	s, err := decimalID(raw)
	if err != nil {
		return nil, err
	}
	return &s, nil
}
func signatureValid(s string) bool { _, err := strconv.ParseUint(s, 10, 32); return err == nil }
func positiveCounter(raw json.RawMessage) bool {
	value, err := decimalID(raw)
	return err == nil && value != "0"
}
func integer(raw json.RawMessage, maximum uint64) (uint64, error) {
	if len(raw) == 0 || raw[0] == '"' {
		return 0, errors.New("invalid_integer")
	}
	value, err := decimalID(raw)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseUint(value, 10, 64)
	if err != nil || n > maximum {
		return 0, errors.New("invalid_integer")
	}
	return n, nil
}
func parsePort(raw json.RawMessage) (*uint16, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	n, err := integer(raw, 65535)
	if err != nil {
		return nil, errors.New("invalid_port")
	}
	port := uint16(n)
	return &port, nil
}
func parseIP(value string) (netip.Addr, error) {
	if value == "" || strings.TrimSpace(value) != value || strings.Contains(value, "%") || (strings.Contains(value, ":") && strings.Contains(value, ".")) {
		return netip.Addr{}, errors.New("invalid_ip")
	}
	ip, err := netip.ParseAddr(value)
	if err != nil || ip.Is4In6() {
		return netip.Addr{}, errors.New("invalid_ip")
	}
	return ip, nil
}
func canonicalIP(ip netip.Addr) string {
	if ip.Is4() {
		return ip.String()
	}
	if !ip.Is6() {
		return ""
	}
	b := ip.As16()
	var words [8]string
	for i := range words {
		words[i] = strconv.FormatUint(uint64(b[i*2])<<8|uint64(b[i*2+1]), 16)
	}
	return strings.Join(words[:], ":")
}
func parseCIDR(value string) (netip.Prefix, error) {
	parts := strings.Split(value, "/")
	if len(parts) != 2 || !prefixDigits.MatchString(parts[1]) {
		return netip.Prefix{}, errors.New("invalid_cidr")
	}
	ip, err := parseIP(parts[0])
	if err != nil {
		return netip.Prefix{}, err
	}
	bits, err := strconv.Atoi(parts[1])
	if err != nil || bits < 0 || bits > ip.BitLen() {
		return netip.Prefix{}, errors.New("invalid_cidr")
	}
	return netip.PrefixFrom(ip, bits).Masked(), nil
}
func parseTuple(src, dst string, srcPort, dstPort json.RawMessage) (tuple, error) {
	s, err := parseIP(src)
	if err != nil {
		return tuple{}, err
	}
	d, err := parseIP(dst)
	if err != nil {
		return tuple{}, err
	}
	if s.BitLen() != d.BitLen() {
		return tuple{}, errors.New("address_family_mismatch")
	}
	sp, err := parsePort(srcPort)
	if err != nil {
		return tuple{}, err
	}
	dp, err := parsePort(dstPort)
	if err != nil {
		return tuple{}, err
	}
	return tuple{s, d, sp, dp}, nil
}
func tuplesMatch(a, b tuple) bool {
	ports := func(a, b *uint16) bool { return a == nil || b == nil || *a == *b }
	return (a.source == b.source && a.destination == b.destination && ports(a.sourcePort, b.sourcePort) && ports(a.destinationPort, b.destinationPort)) || (a.source == b.destination && a.destination == b.source && ports(a.sourcePort, b.destinationPort) && ports(a.destinationPort, b.sourcePort))
}
func (n *Normalizer) isLAN(ip netip.Addr) bool {
	for _, prefix := range n.lans {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}
func (n *Normalizer) roleValid(subject, peer netip.Addr) bool {
	if !subject.IsValid() || !peer.IsValid() || n.isLAN(subject) || !n.isLAN(peer) {
		return false
	}
	for _, prefix := range forbidden {
		if prefix.Contains(subject) {
			return false
		}
	}
	return true
}
func timestamp(value string) (observed, precise string, err error) {
	bad := errors.New("invalid_timestamp")
	m := clockPattern.FindStringSubmatch(value)
	if m == nil {
		return "", "", bad
	}
	zone := m[8]
	if zone != "Z" {
		zone = strings.ReplaceAll(zone, ":", "")
		hour, _ := strconv.Atoi(zone[1:3])
		minute, _ := strconv.Atoi(zone[3:5])
		if hour > 23 || minute > 59 {
			return "", "", bad
		}
		value = value[:len(value)-len(m[8])] + zone[:3] + ":" + zone[3:]
	}
	t, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return "", "", bad
	}
	// time.Parse accepts a comma fraction; the anchored grammar above does not.
	t = t.UTC()
	return t.Truncate(time.Millisecond).Format("2006-01-02T15:04:05.000Z"), t.Format("2006-01-02T15:04:05.000000000Z"), nil
}
