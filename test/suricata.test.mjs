import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { normalizeEve } from '../lib/suricata.mjs';

const config = JSON.parse(readFileSync(new URL('../config/suricata-lab.json', import.meta.url), 'utf8'));
const fixtures = readFileSync(new URL('../fixtures/eve.synthetic.jsonl', import.meta.url), 'utf8').trim().split(/\r?\n/).map(JSON.parse);
const sample = index => structuredClone(fixtures[index]);
function run(index = 0, recordPatch = {}, channelPatch = {}, selectedConfig = config) {
  const row = sample(index);
  return normalizeEve({ ...row.record, ...recordPatch }, { ...row.channel, ...channelPatch }, selectedConfig);
}

test('ICMPv6 aliases normalize to one protocol without dropping signal metadata', () => {
  for (const proto of ['IPv6-ICMP', 'ICMPV6', 'ICMPv6']) {
    const result = run(2, { proto });
    assert.equal(result.status, 'evidence_only');
    assert.equal(result.evidence.protocol, 'ICMPv6');
    assert.equal(result.analysisCandidates.length, 2);
  }
  assert.equal(run(2, { proto: 'SCTP' }).evidence.protocol, 'SCTP');
});

test('known inbound EVE alert creates a controlled preventive event with exact large flow identity', () => {
  const result = run();
  assert.equal(result.status, 'eligible');
  assert.equal(result.evidence.flowId, '18446744073709551000');
  assert.equal(result.evidence.signatureId, '9000001');
  assert.equal(result.evidence.observedAt, '2026-12-06T15:00:00.000Z');
  assert.equal(result.evidence.id, result.evidence.evidenceId);
  assert.match(result.evidence.id, /^eve-[a-f0-9]{64}$/);
  assert.equal(result.policyEvent.subjectIp, '203.0.113.9');
  assert.equal(result.policyEvent.peerIp, '192.168.10.20');
  assert.equal(result.policyEvent.attribution, 'bidirectional_session');
  assert.equal(result.policyEvent.risk, 'suspected');
  assert.deepEqual(result.analysisCandidates.map(x => x.action), ['block_source', 'block_destination']);
  assert.deepEqual(result.analysisCandidates[0].allowedRisks, ['suspected']);
});

test('original flow tuple resolves outbound destination even when alert packet addresses are reversed', () => {
  const result = run(1);
  assert.equal(result.status, 'eligible');
  assert.equal(result.evidence.sourceIp, '198.51.100.12');
  assert.equal(result.evidence.destinationIp, '192.168.10.20');
  assert.equal(result.policyEvent.detector, 'suspicious_destination');
  assert.equal(result.policyEvent.subjectIp, '198.51.100.12');
  assert.equal(result.policyEvent.peerIp, '192.168.10.20');
  assert.equal(result.policyEvent.interface, 'lan');
  assert.deepEqual(result.analysisCandidates.map(x => x.action), ['block_destination']);
  assert.deepEqual(result.analysisCandidates[0].allowedRisks, ['suspected', 'high']);
});

test('unreviewed signatures remain evidence-only but expose scoped candidates for analytical triage', () => {
  const result = run(2);
  assert.equal(result.status, 'evidence_only');
  assert.equal(result.reason, 'rule_not_approved');
  assert.equal(result.policyEvent, undefined);
  assert.equal(result.evidence.severity, 1);
  assert.equal(result.analysisCandidates.length, 2);
  for (const candidate of result.analysisCandidates) {
    assert.equal(candidate.policyEvent.subjectIp, '203.0.113.30');
    assert.deepEqual(candidate.allowedRisks, ['suspected', 'high']);
    assert.equal(candidate.policyEvent.risk, 'suspected');
  }
});

test('unilateral flows and missing original tuples cannot produce analytical candidates', () => {
  const result = run(3);
  assert.equal(result.status, 'evidence_only');
  assert.equal(result.reason, 'two_way_evidence_missing');
  assert.deepEqual(result.analysisCandidates, []);
  const noFlowTuple = sample(0);
  delete noFlowTuple.record.flow.src_ip;
  delete noFlowTuple.record.flow.dest_ip;
  const noTuple = normalizeEve(noFlowTuple.record, noFlowTuple.channel, config);
  assert.equal(noTuple.status, 'evidence_only');
  assert.deepEqual(noTuple.analysisCandidates, []);
});

test('flow ID alone, fake state and body attribution do not establish two-way observation', () => {
  const row = sample(0);
  row.record.flow = { src_ip: row.record.src_ip, dest_ip: row.record.dest_ip, state: 'established' };
  row.record.attribution = 'bidirectional_session';
  const result = normalizeEve(row.record, row.channel, config);
  assert.equal(result.status, 'evidence_only');
  assert.deepEqual(result.analysisCandidates, []);
});

test('unsafe numeric identifiers are rejected while their exact decimal strings are accepted', () => {
  for (const field of ['flow_id', 'tx_id', 'pcap_cnt']) {
    assert.equal(run(0, { [field]: 9007199254740992 }).reason, 'invalid_numeric_id');
    assert.notEqual(run(0, { [field]: '9007199254740992' }).status, 'rejected');
  }
  assert.equal(run(0, { flow_id: '18446744073709551616' }).reason, 'invalid_numeric_id');
  assert.equal(run(0, { flow_id: '1e3' }).reason, 'invalid_numeric_id');
  assert.equal(run(0, { flow_id: -1 }).reason, 'invalid_numeric_id');
});

test('microsecond timestamps normalize engine time without collapsing observation identity', () => {
  const a = run(0, { timestamp: '2026-12-06T15:00:00.000123+0000' });
  const b = run(0, { timestamp: '2026-12-06T15:00:00.000124Z' });
  const equivalent = run(0, { timestamp: '2026-12-06T12:00:00.000123-03:00' });
  assert.equal(a.evidence.observedAt, b.evidence.observedAt);
  assert.notEqual(a.evidence.id, b.evidence.id);
  assert.equal(a.evidence.id, equivalent.evidence.id);
  for (const timestamp of ['2026-12-06T15:00:00', '2026-02-30T15:00:00Z', '2026-12-06T24:00:00Z', '2026-12-06T15:00:00+2500', 'not-a-date']) {
    assert.equal(run(0, { timestamp }).reason, 'invalid_timestamp');
  }
});

test('replay identity ignores key order, signature text and unrelated secret-bearing fields', () => {
  const row = sample(0), base = normalizeEve(row.record, row.channel, config);
  const changed = Object.fromEntries(Object.entries(row.record).reverse());
  changed.alert = { ...changed.alert, signature: 'Authorization: Bearer secret-value', action: 'blocked' };
  changed.http = { authorization: 'secret-value', url: '/?token=private' };
  changed.payload = 'embedded-content-is-not-read';
  const replay = normalizeEve(changed, row.channel, config);
  assert.equal(base.evidence.id, replay.evidence.id);
  assert.ok(replay.evidence.note.length <= 256);
  assert.doesNotMatch(JSON.stringify(replay), /secret-value|private|embedded-content|Bearer/);
  assert.equal(replay.policyEvent.applicationStatus, undefined);
  assert.equal(replay.policyEvent.detector, 'external_attack');
});

test('channel identity and interface are never taken from the EVE body', () => {
  const row = sample(0);
  row.record.collectorId = 'suricata-lab'; row.record.sensorBootId = 'forged'; row.record.in_iface = 'lan';
  assert.equal(normalizeEve(row.record, {}, config).reason, 'channel_not_authorized');
  assert.equal(normalizeEve(row.record, row.channel, config).policyEvent.interface, 'wan');
  assert.equal(run(0, {}, { collectorId: 'unknown' }).reason, 'channel_not_authorized');
  assert.equal(run(0, {}, { interfaceId: 'management' }).reason, 'channel_not_authorized');
  assert.equal(run(0, {}, { sensorBootId: 'boot;command' }).reason, 'channel_not_authorized');
  assert.notEqual(run().evidence.id, run(0, {}, { sensorBootId: 'boot-v2' }).evidence.id);
});

test('namespace tuple boundaries cannot collide and transaction/packet IDs distinguish observations', () => {
  const cfg = structuredClone(config);
  cfg.collectors['a:b'] = { interfaces: ['wan'] }; cfg.collectors.a = { interfaces: ['wan'] };
  const a = run(0, {}, { collectorId: 'a:b', sensorBootId: 'c' }, cfg);
  const b = run(0, {}, { collectorId: 'a', sensorBootId: 'b:c' }, cfg);
  assert.notEqual(a.evidence.id, b.evidence.id);
  assert.notEqual(run(0, { tx_id: 1 }).evidence.id, run(0, { tx_id: 2 }).evidence.id);
  assert.notEqual(run(0, { pcap_cnt: 1 }).evidence.id, run(0, { pcap_cnt: 2 }).evidence.id);
});

test('unrelated flow tuples cannot lend packet counters to another alert', () => {
  const row = sample(0); row.record.flow.src_ip = '203.0.113.99';
  const result = normalizeEve(row.record, row.channel, config);
  assert.equal(result.status, 'evidence_only');
  assert.equal(result.reason, 'flow_tuple_mismatch');
  assert.deepEqual(result.analysisCandidates, []);
});

test('IP literal validation prevents hostnames, mapped IPv4, zones and command text', () => {
  for (const src_ip of ['attacker.example', '203.0.113.9;command', '203.0.113.9/32', '203.0.113.9 ', '::ffff:203.0.113.9', '::ffff:cb00:7109', 'fe80::1%wan']) {
    assert.equal(run(0, { src_ip }).status, 'rejected');
  }
  const row = sample(0); row.record.flow.src_ip = 'attacker.example';
  assert.equal(normalizeEve(row.record, row.channel, config).reason, 'invalid_ip');
});

test('IPv6 literals canonicalize consistently and remain separated from LAN targets', () => {
  const row = sample(0);
  row.record.src_ip = row.record.flow.src_ip = '2001:0DB8:0:0:0:0:0:9';
  row.record.dest_ip = row.record.flow.dest_ip = 'fd42:0010:0:0:0:0:0:20';
  const result = normalizeEve(row.record, row.channel, config);
  assert.equal(result.status, 'eligible');
  assert.equal(result.policyEvent.subjectIp, '2001:db8:0:0:0:0:0:9');
  assert.equal(result.policyEvent.peerIp, 'fd42:10:0:0:0:0:0:20');
});

test('no network alert creates LAN quarantine, regardless of message or body fields', () => {
  const row = sample(0);
  row.record.detector = 'lan_compromise'; row.record.assetId = 'lab-pc-20'; row.record.bindingId = 'lease-v1';
  row.record.alert.signature = 'critical compromised endpoint';
  const result = normalizeEve(row.record, row.channel, config);
  assert.equal(result.policyEvent.detector, 'external_attack');
  assert.ok(result.analysisCandidates.every(c => c.action !== 'quarantine_host'));
});

test('rule revision/direction mismatches do not trigger prevention and critical requires approved scope', () => {
  const row = sample(0);
  row.record.alert.rev = 2;
  assert.equal(normalizeEve(row.record, row.channel, config).status, 'evidence_only');
  assert.equal(run(0, { direction: 'to_client' }).status, 'evidence_only');
  const cfg = structuredClone(config); cfg.rules[0].risk = 'critical';
  const approved = run(0, {}, {}, cfg);
  assert.deepEqual(approved.analysisCandidates[0].allowedRisks, ['suspected', 'high', 'critical']);
  const wrongInterface = run(0, {}, { interfaceId: 'lan' }, cfg);
  assert.equal(wrongInterface.status, 'evidence_only');
  assert.deepEqual(wrongInterface.analysisCandidates, []);
});

test('malformed records, counters, ports, configuration and oversize input fail safely', () => {
  assert.equal(normalizeEve(null, fixtures[0].channel, config).reason, 'invalid_record');
  assert.equal(run(0, { event_type: 'http' }).reason, 'unsupported_event_type');
  assert.equal(run(0, { src_port: 65536 }).reason, 'invalid_port');
  assert.equal(run(0, { proto: 'TCP;command' }).reason, 'unsupported_protocol');
  assert.equal(run(0, { src_ip: '2001:db8::9' }).reason, 'address_family_mismatch');
  assert.equal(run(0, { alert: null }).reason, 'invalid_alert');
  assert.equal(run(0, { flow: 'invalid' }).reason, 'invalid_flow');
  assert.equal(run(0, { payload: 'x'.repeat(32768) }).reason, 'record_too_large');
  const row = sample(0); row.record.flow.pkts_toclient = 9007199254740992;
  assert.equal(normalizeEve(row.record, row.channel, config).status, 'evidence_only');
  const duplicate = structuredClone(config); duplicate.rules.push({ ...duplicate.rules[0] });
  assert.equal(run(0, {}, {}, duplicate).reason, 'invalid_config');
  const quarantine = structuredClone(config); quarantine.rules[0].detector = 'lan_compromise';
  assert.equal(run(0, {}, {}, quarantine).reason, 'invalid_config');
});
