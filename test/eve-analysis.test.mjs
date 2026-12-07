import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { normalizeEve } from '../lib/suricata.mjs';
import { AnalysisLedger } from '../lib/analysis.mjs';
import { PolicyEngine } from '../lib/engine.mjs';

const NOW = Date.parse('2026-12-06T15:00:03.000Z');
const policy = JSON.parse(readFileSync(new URL('../config/lab.json', import.meta.url), 'utf8'));
const normalizer = JSON.parse(readFileSync(new URL('../config/suricata-lab.json', import.meta.url), 'utf8'));
const fixtures = readFileSync(new URL('../fixtures/eve.synthetic.jsonl', import.meta.url), 'utf8').trim().split(/\r?\n/).map(JSON.parse);
const fixture = index => structuredClone(fixtures[index]);
function setup(overrides = {}) {
  const engine = new PolicyEngine({ ...structuredClone(policy), ...overrides });
  return { engine, ledger: new AnalysisLedger(engine) };
}
function observe(ledger, row, now = NOW) {
  const normalized = normalizeEve(row.record, row.channel, normalizer);
  assert.notEqual(normalized.status, 'rejected');
  return { normalized, recorded: ledger.record(normalized, row.channel, now) };
}
function finding(candidate, changes = {}) {
  return { candidateId: candidate.id, evidenceIds: [...candidate.evidenceIds], action: candidate.action,
    risk: 'suspected', reason: 'Synthetic integration finding; no model call', ...changes };
}
function decision(packet, findings = [], changes = {}) {
  return { schemaVersion: 1, packetId: packet.packetId, packetDigest: packet.digest,
    classification: 'suspicious', findings, summary: 'Synthetic EVE integration decision', ...changes };
}

test('EVE-approved signature produces preventive containment before any analysis request', () => {
  const { engine, ledger } = setup();
  const { normalized, recorded } = observe(ledger, fixture(0));
  assert.equal(normalized.status, 'eligible');
  assert.equal(recorded.prevention.status, 'would_block');
  const before = engine.snapshot(NOW).activeBlocks;
  assert.deepEqual(before.map(b => [b.action, b.ip]), [
    ['block_source', '203.0.113.9'], ['block_destination', '203.0.113.9']
  ]);
  const packet = ledger.createPacket(NOW);
  const result = ledger.applyDecision(decision(packet, [], { classification: 'insufficient_evidence' }), NOW + 1000);
  assert.equal(result.status, 'accepted');
  assert.deepEqual(engine.snapshot(NOW + 1000).activeBlocks, before);
});

test('unknown EVE signature can yield one host-validated destination action without implicitly blocking its source', () => {
  const { engine, ledger } = setup();
  const { normalized, recorded } = observe(ledger, fixture(2));
  assert.equal(normalized.status, 'evidence_only');
  assert.equal(recorded.prevention, null);
  assert.equal(engine.snapshot(NOW).activeBlocks.length, 0);
  const packet = ledger.createPacket(NOW);
  const candidate = packet.candidates.find(c => c.action === 'block_destination');
  const result = ledger.applyDecision(decision(packet, [finding(candidate, { risk: 'high' })]), NOW + 1000);
  assert.equal(result.status, 'accepted');
  assert.equal(result.applicationStatus, 'simulation_only');
  assert.deepEqual(engine.snapshot(NOW + 1000).activeBlocks.map(b => [b.action, b.ip]), [
    ['block_destination', '203.0.113.30']
  ]);
});

test('unknown EVE decisions cannot widen the target, risk, action or evidence set', () => {
  for (const mutate of [
    d => { d.targetIp = '192.168.10.1'; },
    d => { d.findings[0].action = 'quarantine_host'; },
    d => { d.findings[0].risk = 'critical'; },
    d => { d.findings[0].evidenceIds = ['evidence-outside-the-packet']; },
    d => { d.findings[0].candidateId = 'unrecognized-target'; }
  ]) {
    const { engine, ledger } = setup(); observe(ledger, fixture(2));
    const packet = ledger.createPacket(NOW), response = decision(packet, [finding(packet.candidates[0])]);
    mutate(response);
    assert.equal(ledger.applyDecision(response, NOW + 1000).status, 'rejected');
    assert.equal(engine.snapshot(NOW + 1000).activeBlocks.length, 0);
  }
});

test('EVE without two-way evidence remains analyzable but has no authorized containment candidate', () => {
  const { engine, ledger } = setup();
  const { normalized } = observe(ledger, fixture(3));
  assert.equal(normalized.status, 'evidence_only');
  assert.deepEqual(normalized.analysisCandidates, []);
  const packet = ledger.createPacket(NOW);
  assert.equal(packet.events.length, 1);
  assert.equal(packet.candidates.length, 0);
  const forged = decision(packet, [{ candidateId: 'forged', evidenceIds: [normalized.evidence.id],
    action: 'block_source', risk: 'high', reason: 'Unilateral alert cannot nominate a block' }]);
  assert.equal(ledger.applyDecision(forged, NOW + 1000).reason, 'unauthorized_analysis_finding');
  assert.equal(engine.snapshot(NOW + 1000).activeBlocks.length, 0);
  assert.equal(ledger.applyDecision(decision(packet, [], { classification: 'insufficient_evidence' }), NOW + 1000).status, 'accepted');
});

test('outbound request and reverse-response EVE records resolve the same remote subject pseudonym', () => {
  const { engine, ledger } = setup();
  const response = fixture(1); response.record.alert.signature_id = 9999998;
  const request = structuredClone(response);
  request.record.src_ip = '192.168.10.20'; request.record.src_port = 55000;
  request.record.dest_ip = '198.51.100.12'; request.record.dest_port = 443;
  request.record.direction = 'to_server'; request.record.pcap_cnt = 55;
  const a = observe(ledger, response).normalized.evidence.id;
  const b = observe(ledger, request).normalized.evidence.id;
  const packet = ledger.createPacket(NOW);
  const eventA = packet.events.find(e => e.evidenceId === a), eventB = packet.events.find(e => e.evidenceId === b);
  assert.equal(eventA.subjectRef, ledger.alias('198.51.100.12'));
  assert.equal(eventA.subjectRef, eventB.subjectRef);
  assert.equal(eventB.peerRef, ledger.alias('192.168.10.20'));
  assert.notEqual(eventB.subjectRef, ledger.alias(request.record.src_ip));
  assert.doesNotMatch(JSON.stringify(packet), /198\.51\.100\.12|192\.168\.10\.20/);
  const result = ledger.applyDecision(decision(packet, [finding(packet.candidates.find(c => c.evidenceIds.includes(b)))]), NOW + 1000);
  assert.equal(result.status, 'accepted');
  assert.deepEqual(engine.snapshot(NOW + 1000).activeBlocks.map(block => block.ip), ['198.51.100.12']);
});

test('IPv6 EVE candidates resolve canonical remote addresses while preserving the internal victim', () => {
  const { engine, ledger } = setup();
  const row = fixture(2);
  row.record.src_ip = row.record.flow.src_ip = '2001:0DB8:0000:0:0:0:0:30';
  row.record.dest_ip = row.record.flow.dest_ip = 'fd42:0010:0:0:0:0:0:20';
  const { normalized } = observe(ledger, row);
  const packet = ledger.createPacket(NOW);
  assert.equal(packet.events[0].subjectRef, ledger.alias('2001:db8::30'));
  assert.doesNotMatch(JSON.stringify(packet), /2001:|fd42:/);
  const candidate = packet.candidates.find(c => c.action === 'block_source');
  assert.equal(ledger.applyDecision(decision(packet, [finding(candidate)]), NOW + 1000).status, 'accepted');
  const blocks = engine.snapshot(NOW + 1000).activeBlocks;
  assert.deepEqual(blocks.map(b => [b.family, b.ip]), [[6, '2001:db8:0:0:0:0:0:30']]);
  assert.equal(blocks.some(b => b.ip === normalized.policyEvent?.peerIp || b.ip.startsWith('fd42:')), false);
});

test('EVE replay, analysis replay and another packet for the same evidence do not renew containment', () => {
  const { engine, ledger } = setup();
  const row = fixture(2); observe(ledger, row);
  const packet = ledger.createPacket(NOW), candidate = packet.candidates.find(c => c.action === 'block_destination');
  const response = decision(packet, [finding(candidate)]);
  assert.equal(ledger.applyDecision(response, NOW + 1000).status, 'accepted');
  const before = engine.snapshot(NOW + 1000).activeBlocks;
  assert.equal(observe(ledger, row, NOW + 2000).recorded.status, 'duplicate');
  assert.equal(ledger.applyDecision(response, NOW + 2000).reason, 'analysis_replay');
  const next = ledger.createPacket(NOW + 2000), same = next.candidates.find(c => c.action === 'block_destination');
  assert.equal(ledger.applyDecision(decision(next, [finding(same)]), NOW + 3000).status, 'accepted');
  assert.deepEqual(engine.snapshot(NOW + 3000).activeBlocks, before);
});

test('the same EVE observation can authorize its other scoped action without renewing the first action', () => {
  const { engine, ledger } = setup(); observe(ledger, fixture(2));
  const first = ledger.createPacket(NOW);
  const destination = first.candidates.find(c => c.action === 'block_destination');
  ledger.applyDecision(decision(first, [finding(destination)]), NOW + 1000);
  const original = engine.snapshot(NOW + 1000).activeBlocks[0];
  const second = ledger.createPacket(NOW + 2000), source = second.candidates.find(c => c.action === 'block_source');
  assert.equal(ledger.applyDecision(decision(second, [finding(source)]), NOW + 3000).status, 'accepted');
  const blocks = engine.snapshot(NOW + 3000).activeBlocks;
  assert.equal(blocks.length, 2);
  assert.deepEqual(blocks.find(b => b.action === 'block_destination'), original);
});

test('relevant DHCP generation changes invalidate pending EVE decisions without affecting other blocks', () => {
  const { engine, ledger } = setup();
  observe(ledger, fixture(0)); observe(ledger, fixture(2));
  const packet = ledger.createPacket(NOW), unknownId = normalizeEve(fixtures[2].record, fixtures[2].channel, normalizer).evidence.id;
  const candidate = packet.candidates.find(c => c.evidenceIds.includes(unknownId));
  const before = engine.snapshot(NOW).activeBlocks;
  engine.bindAsset({ ...policy.assetBindings[0], generation: 2, assetId: 'replacement-pc', bindingId: 'lease-v2' });
  assert.equal(ledger.applyDecision(decision(packet, [finding(candidate)]), NOW + 1000).reason, 'context_changed');
  assert.deepEqual(engine.snapshot(NOW + 1000).activeBlocks, before);
});

test('EVE packet digests and deadlines bind the response to the issued context', () => {
  for (const kind of ['digest', 'deadline']) {
    const { engine, ledger } = setup(); observe(ledger, fixture(2));
    const packet = ledger.createPacket(NOW), response = decision(packet, [finding(packet.candidates[0])]);
    if (kind === 'digest') response.packetDigest = '0'.repeat(64);
    const at = kind === 'deadline' ? NOW + 30000 : NOW + 1000;
    assert.equal(ledger.applyDecision(response, at).status, 'rejected');
    assert.equal(engine.snapshot(at).activeBlocks.length, 0);
  }
});

test('mixed EVE fixtures preserve prevention while unknown alerts remain eligible for bounded analytical decisions', () => {
  const { engine, ledger } = setup();
  for (const row of fixtures) observe(ledger, row);
  assert.equal(engine.snapshot(NOW).activeBlocks.length, 3);
  const packet = ledger.createPacket(NOW);
  assert.equal(packet.events.length, 4); assert.equal(packet.candidates.length, 5);
  const unknown = normalizeEve(fixtures[2].record, fixtures[2].channel, normalizer);
  const candidate = packet.candidates.find(c => c.evidenceIds.includes(unknown.evidence.id) && c.action === 'block_destination');
  const result = ledger.applyDecision(decision(packet, [finding(candidate)]), NOW + 1000);
  assert.equal(result.status, 'accepted');
  const blocks = engine.snapshot(NOW + 1000).activeBlocks;
  assert.equal(blocks.length, 4);
  assert.ok(blocks.every(b => b.applicationStatus === 'simulation_only'));
  assert.equal(blocks.some(b => b.ip === '192.168.10.20'), false);
  assert.equal(blocks.some(b => b.ip === '203.0.113.40'), false);
  assert.equal(blocks.some(b => b.action === 'block_source' && b.ip === '203.0.113.30'), false);
});
