import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { PolicyEngine } from '../lib/engine.mjs';
import { AnalysisLedger, canonicalJson } from '../lib/analysis.mjs';

const NOW = Date.parse('2026-12-06T15:00:00Z');
const iso = time => new Date(time).toISOString();
const config = JSON.parse(readFileSync(new URL('../config/lab.json', import.meta.url), 'utf8'));
const channel = { collectorId: 'suricata-lab', sensorBootId: 'boot-v1', interfaceId: 'wan' };
function setup(overrides = {}, limits = {}) {
  const engine = new PolicyEngine({ ...structuredClone(config), ...overrides });
  return { engine, ledger: new AnalysisLedger(engine, limits) };
}
function observation({ id = 'ev-1', prevent = false, risk = 'suspected', candidates = ['block_source', 'block_destination'] } = {}) {
  const event = { id: 'prevent-' + id, evidenceId: id, observedAt: iso(NOW), detector: 'external_attack', risk,
    subjectIp: '203.0.113.9', peerIp: '192.168.10.20', interface: 'wan', attribution: 'bidirectional_session' };
  return {
    status: prevent ? 'eligible' : 'evidence_only',
    evidence: { id, evidenceId: id, observedAt: iso(NOW), kind: 'network.alert', sourceIp: event.subjectIp,
      destinationIp: event.peerIp, signatureId: '9000001', severity: 2, protocol: 'TCP', note: 'Reviewed numeric alert metadata' },
    policyEvent: prevent ? event : null,
    analysisCandidates: candidates.map(action => ({ action, allowedRisks: ['suspected', 'high'], policyEvent: { ...event, id: 'candidate-' + id + '-' + action } }))
  };
}
function decision(packet, changes = {}) {
  const candidate = packet.candidates[0];
  return { schemaVersion: 1, packetId: packet.packetId, packetDigest: packet.digest, classification: 'suspicious',
    findings: candidate ? [{ evidenceIds: candidate.evidenceIds, candidateId: candidate.id, action: candidate.action, risk: 'suspected', reason: 'Synthetic analysis, no model call' }] : [],
    summary: 'Synthetic analysis for a bounded context', ...changes };
}

test('unknown alerts can be analyzed without assuming an attack or blocking beforehand', () => {
  const { engine, ledger } = setup();
  const stored = ledger.record(observation(), channel, NOW);
  assert.equal(stored.prevention, null);
  assert.equal(engine.snapshot(NOW).activeBlocks.length, 0);
  const packet = ledger.createPacket(NOW);
  assert.equal(packet.events.length, 1);
  assert.equal(packet.candidates.length, 2);
  const result = ledger.applyDecision(decision(packet), NOW + 1000);
  assert.equal(result.status, 'accepted');
  assert.deepEqual(engine.snapshot(NOW + 1000).activeBlocks.map(x => x.action), ['block_source']);
});

test('known eligible alerts are contained before any analytical provider runs', () => {
  const { engine, ledger } = setup();
  assert.equal(ledger.record(observation({ prevent: true }), channel, NOW).prevention.status, 'would_block');
  const before = engine.snapshot(NOW).activeBlocks;
  const packet = ledger.createPacket(NOW);
  assert.equal(ledger.applyDecision(decision(packet), NOW + 1000).status, 'accepted');
  assert.deepEqual(engine.snapshot(NOW + 1000).activeBlocks, before);
});

test('packets expose pseudonymous references and bounded signal fields rather than IPs or raw logs', () => {
  const { ledger } = setup();
  const value = observation(); value.evidence.rawSecret = 'secret-from-raw-log';
  ledger.record(value, channel, NOW);
  const packet = ledger.createPacket(NOW), text = JSON.stringify(packet);
  assert.doesNotMatch(text, /203\.0\.113|192\.168|secret-from-raw-log/);
  assert.match(packet.digest, /^[0-9a-f]{64}$/);
  assert.equal(packet.events[0].subjectRef, packet.candidates[0].subjectRef);
  assert.equal(packet.events[0].candidateIds.length, 2);
});

test('immutable observation IDs cannot be replaced with altered facts', () => {
  const { ledger } = setup();
  ledger.record(observation(), channel, NOW);
  assert.equal(ledger.record(observation(), channel, NOW + 1000).status, 'duplicate');
  const changed = observation(); changed.evidence.severity = 1;
  assert.throws(() => ledger.record(changed, channel, NOW + 1000), /evidence_identity_conflict/);
});

test('model output cannot nominate an arbitrary address, TTL, action or evidence', () => {
  for (const mutate of [
    d => { d.targetIp = '192.168.10.1'; },
    d => { d.findings[0].ttl = 999999; },
    d => { d.findings[0].candidateId = 'unknown'; },
    d => { d.findings[0].evidenceIds = ['outside-packet']; },
    d => { d.findings[0].action = 'quarantine_host'; },
    d => { d.findings[0].risk = 'critical'; }
  ]) {
    const { engine, ledger } = setup(); ledger.record(observation(), channel, NOW);
    const packet = ledger.createPacket(NOW), response = decision(packet); mutate(response);
    assert.equal(ledger.applyDecision(response, NOW + 1000).status, 'rejected');
    assert.equal(engine.snapshot(NOW + 1000).activeBlocks.length, 0);
  }
});

test('digest changes, deadlines, policy revisions and relevant DHCP generations invalidate analysis', () => {
  for (const kind of ['digest', 'deadline', 'policy', 'binding']) {
    const { engine, ledger } = setup(); ledger.record(observation(), channel, NOW);
    const packet = ledger.createPacket(NOW), response = decision(packet);
    if (kind === 'digest') response.packetDigest = '0'.repeat(64);
    if (kind === 'policy') ledger.sourceRevision = 'lab-v2';
    if (kind === 'binding') engine.bindAsset({ ...config.assetBindings[0], generation: 2, assetId: 'replacement-pc', bindingId: 'lease-v2' });
    const at = kind === 'deadline' ? NOW + 30000 : NOW + 1000;
    assert.equal(ledger.applyDecision(response, at).status, 'rejected', kind);
    assert.equal(engine.snapshot(at).activeBlocks.length, 0);
  }
});

test('an unrelated DHCP update does not invalidate another asset context', () => {
  const { engine, ledger } = setup(); ledger.record(observation(), channel, NOW);
  const packet = ledger.createPacket(NOW);
  engine.bindAsset({ ip: '192.168.10.21', generation: 1, assetId: 'other-pc', bindingId: 'other-lease', validUntil: iso(NOW + 60000) });
  assert.equal(ledger.applyDecision(decision(packet), NOW + 1000).status, 'accepted');
});

test('replaying an analysis or creating another packet for the same evidence cannot renew TTL', () => {
  const { engine, ledger } = setup(); ledger.record(observation(), channel, NOW);
  const packet = ledger.createPacket(NOW), response = decision(packet);
  ledger.applyDecision(response, NOW + 1000);
  const before = engine.snapshot(NOW + 1000).activeBlocks;
  assert.equal(ledger.applyDecision(response, NOW + 2000).reason, 'analysis_replay');
  const next = ledger.createPacket(NOW + 2000);
  assert.equal(ledger.applyDecision(decision(next), NOW + 3000).status, 'accepted');
  assert.deepEqual(engine.snapshot(NOW + 3000).activeBlocks, before);
});

test('benign verdicts cannot release a block, and contradictory containment is rejected', () => {
  const { engine, ledger } = setup(); ledger.record(observation({ prevent: true }), channel, NOW);
  const packet = ledger.createPacket(NOW), before = engine.snapshot(NOW).activeBlocks;
  assert.equal(ledger.applyDecision(decision(packet, { classification: 'benign' }), NOW + 1000).reason, 'classification_cannot_contain');
  const benign = decision(packet, { classification: 'benign', findings: [] });
  assert.equal(ledger.applyDecision(benign, NOW + 1000).status, 'accepted');
  assert.deepEqual(engine.snapshot(NOW + 1000).activeBlocks, before);
});

test('multi-finding admissions are atomic under block capacity failure', () => {
  const { engine, ledger } = setup({ maxActiveBlocks: 1 }); ledger.record(observation(), channel, NOW);
  const packet = ledger.createPacket(NOW), response = decision(packet);
  response.findings = packet.candidates.map(c => ({ candidateId: c.id, evidenceIds: c.evidenceIds, action: c.action, risk: 'suspected', reason: 'Synthetic finding' }));
  assert.match(ledger.applyDecision(response, NOW + 1000).reason, /^policy_rejected/);
  assert.equal(engine.snapshot(NOW + 1000).activeBlocks.length, 0);
  assert.equal(engine.snapshot(NOW + 1000).rememberedKeys, 0);
});

test('invalid finding at the end does not cause a partial containment', () => {
  const { engine, ledger } = setup(); ledger.record(observation(), channel, NOW);
  const packet = ledger.createPacket(NOW), response = decision(packet);
  response.findings.push({ ...response.findings[0], candidateId: 'forged' });
  assert.equal(ledger.applyDecision(response, NOW + 1000).status, 'rejected');
  assert.equal(engine.snapshot(NOW + 1000).activeBlocks.length, 0);
});

test('limits and canonical encoding prevent unbounded contexts and ambiguous fingerprints', () => {
  assert.equal(canonicalJson({ b: 2, a: 1 }), canonicalJson({ a: 1, b: 2 }));
  assert.throws(() => canonicalJson({ a: undefined }), /invalid_context_value/);
  const { ledger } = setup({}, { maxEvidence: 1, maxPackets: 1 });
  ledger.record(observation(), channel, NOW);
  assert.throws(() => ledger.record(observation({ id: 'ev-2' }), channel, NOW), /evidence_capacity/);
  ledger.createPacket(NOW);
  assert.throws(() => ledger.createPacket(NOW), /packet_capacity/);
  assert.throws(() => setup({}, { maxEventsPerPacket: 100 }), /invalid_analysis_limits/);
});

test('a network observation cannot fabricate endpoint quarantine eligibility', () => {
  const { ledger } = setup(); const item = observation();
  item.analysisCandidates = [{ action: 'quarantine_host', allowedRisks: ['suspected'], policyEvent: {
    id: 'forged-endpoint', evidenceId: item.evidence.evidenceId, observedAt: item.evidence.observedAt,
    detector: 'lan_compromise', risk: 'suspected', subjectIp: '192.168.10.20', interface: 'wan',
    attribution: 'endpoint_binding', assetId: 'lab-pc-20', bindingId: 'lease-v1'
  } }];
  assert.throws(() => ledger.record(item, channel, NOW), /invalid_candidate_binding/);
});

test('a locally bound endpoint candidate can quarantine only its resolved LAN address', () => {
  const { engine, ledger } = setup();
  const evidenceId = 'endpoint-1', observedAt = iso(NOW);
  const event = { id: 'endpoint-candidate-1', evidenceId, observedAt, detector: 'lan_compromise', risk: 'suspected',
    subjectIp: '192.168.10.20', interface: 'lan', attribution: 'endpoint_binding', assetId: 'lab-pc-20', bindingId: 'lease-v1' };
  ledger.record({ status: 'evidence_only', policyEvent: null,
    evidence: { evidenceId, observedAt, kind: 'endpoint.alert', sourceIp: '192.168.10.20', destinationIp: '192.168.10.1', note: 'Synthetic endpoint evidence' },
    analysisCandidates: [{ action: 'quarantine_host', policyEvent: event, allowedRisks: ['suspected', 'high'] }]
  }, { collectorId: 'endpoint-lab', sensorBootId: 'endpoint-boot-1', interfaceId: 'lan' }, NOW);
  const packet = ledger.createPacket(NOW);
  assert.equal(ledger.applyDecision(decision(packet), NOW + 1000).status, 'accepted');
  assert.deepEqual(engine.snapshot(NOW + 1000).activeBlocks.map(b => [b.action, b.ip]), [['quarantine_host', '192.168.10.20']]);
});

test('a candidate cannot nominate an address absent from its own observation', () => {
  const { ledger } = setup(); const value = observation();
  value.analysisCandidates[0].policyEvent.subjectIp = '203.0.113.99';
  assert.throws(() => ledger.record(value, channel, NOW), /candidate_not_observed/);
});

test('ports remain aligned with pseudonymous subject and peer when the wire direction is reversed', () => {
  const { ledger } = setup(); const value = observation({ candidates: ['block_destination'] });
  value.evidence.sourceIp = '192.168.10.20'; value.evidence.destinationIp = '203.0.113.9';
  value.evidence.sourcePort = 55000; value.evidence.destinationPort = 443;
  value.analysisCandidates[0].policyEvent.detector = 'suspicious_destination';
  value.analysisCandidates[0].policyEvent.interface = 'lan';
  ledger.record(value, { ...channel, interfaceId: 'lan' }, NOW);
  const packet = ledger.createPacket(NOW);
  assert.equal(packet.events[0].signal.sourcePort, 443);
  assert.equal(packet.events[0].signal.destinationPort, 55000);
  assert.equal(packet.events[0].subjectRef, ledger.alias('203.0.113.9'));
});

test('private authorization state cannot be widened through inputs or returned packet references', () => {
  const { engine, ledger } = setup(); const value = observation();
  ledger.record(value, channel, NOW);
  const packet = ledger.createPacket(NOW), original = structuredClone(packet);
  assert.equal(ledger.evidence, undefined);
  assert.equal(ledger.packets, undefined);
  assert.equal(ledger.aliasKey, undefined);
  value.analysisCandidates[0].allowedRisks.push('critical');
  value.analysisCandidates[0].policyEvent.subjectIp = '203.0.113.99';
  packet.candidates[0].allowedRisks.push('critical');
  packet.events[0].signal.severity = 255;
  const forged = decision(packet); forged.findings[0].risk = 'critical';
  assert.equal(ledger.applyDecision(forged, NOW + 1000).reason, 'unauthorized_analysis_finding');
  assert.equal(engine.snapshot(NOW + 1000).activeBlocks.length, 0);
  assert.equal(ledger.applyDecision(decision(original), NOW + 1000).status, 'accepted');
  assert.equal(engine.snapshot(NOW + 1000).activeBlocks[0].ip, '203.0.113.9');
});

test('signal contract preserves canonical protocols and severity boundaries', () => {
  for (const protocol of ['TCP', 'UDP', 'ICMP', 'ICMPv6', 'SCTP']) {
    const { ledger } = setup(); const value = observation();
    Object.assign(value.evidence, { protocol, severity: 255 });
    ledger.record(value, channel, NOW);
    const signal = ledger.createPacket(NOW).events[0].signal;
    assert.equal(signal.protocol, protocol); assert.equal(signal.severity, 255);
  }
  for (const patch of [{ severity: 0 }, { severity: 256 }, { protocol: 'ICMPV6' }]) {
    const { ledger } = setup(); const value = observation(); Object.assign(value.evidence, patch);
    ledger.record(value, channel, NOW);
    assert.throws(() => ledger.createPacket(NOW), /invalid_severity|unsupported_protocol/);
  }
});
