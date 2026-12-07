import { createHash, createHmac, randomBytes, randomUUID } from 'node:crypto';
import { PolicyEngine } from './engine.mjs';
import { parseIp, parseCidr, inCidr, isExternalCandidate } from './ip.mjs';

const ID = /^[A-Za-z0-9_.:-]{1,128}$/;
const HEX = /^[a-f0-9]{64}$/;
const RISKS = ['suspected', 'high', 'critical'];
const ACTIONS = { external_attack: ['block_source', 'block_destination'], suspicious_destination: ['block_destination'], lan_compromise: ['quarantine_host'] };
const KEYS = {
  decision: ['schemaVersion', 'packetId', 'packetDigest', 'classification', 'findings', 'summary'],
  finding: ['evidenceIds', 'candidateId', 'action', 'risk', 'reason']
};

export function canonicalJson(value, depth = 0) {
  if (depth > 16) throw new Error('context_too_deep');
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'number' && Number.isFinite(value)) return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(x => canonicalJson(x, depth + 1)).join(',') + ']';
  if (value && Object.getPrototypeOf(value) === Object.prototype) {
    return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + canonicalJson(value[key], depth + 1)).join(',') + '}';
  }
  throw new Error('invalid_context_value');
}
const digest = value => createHash('sha256').update(canonicalJson(value)).digest('hex');
const exact = (value, keys) => value && Object.getPrototypeOf(value) === Object.prototype &&
  Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
const safeText = (value, max) => typeof value === 'string' && value.length > 0 && value.length <= max && !/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(value);
const validNow = value => Number.isSafeInteger(value) && value >= 0 && value < 8640000000000000 - 604800000;
const cloneEngine = engine => Object.assign(Object.create(PolicyEngine.prototype), structuredClone({ ...engine }));

// All inputs here come from local normalizers. This library exposes no network
// listener and does not authenticate an external collector.
export class AnalysisLedger {
  #evidence = new Map();
  #packets = new Map();
  #aliasKey = randomBytes(32);
  #limits;

  constructor(engine, { maxEvidence = 128, maxPackets = 16, maxEventsPerPacket = 12, maxContextBytes = 65536, packetTtlMs = 30000, sourceRevision = 'lab-v1' } = {}) {
    if (!(engine instanceof PolicyEngine)) throw new Error('invalid_policy_engine');
    for (const [value, cap] of [[maxEvidence, 4096], [maxPackets, 64], [maxEventsPerPacket, 12], [maxContextBytes, 131072], [packetTtlMs, 30000]]) {
      if (!Number.isSafeInteger(value) || value <= 0 || value > cap) throw new Error('invalid_analysis_limits');
    }
    if (!ID.test(sourceRevision)) throw new Error('invalid_source_revision');
    this.engine = engine;
    this.#limits = Object.freeze({ maxEvidence, maxPackets, maxEventsPerPacket, maxContextBytes, packetTtlMs });
    this.sourceRevision = sourceRevision;
  }

  tick(now) {
    if (!validNow(now)) throw new Error('invalid_analysis_clock');
    this.engine.tick(now);
    for (const [id, entry] of this.#evidence) if (entry.observedMs < now - this.engine.config.maxEventAgeSeconds * 1000) this.#evidence.delete(id);
    for (const [id, record] of this.#packets) if (record.expiresAtMs <= now) this.#packets.delete(id);
  }

  alias(ip) { return 'ref-' + createHmac('sha256', this.#aliasKey).update(parseIp(ip).ip).digest('hex').slice(0, 24); }

  validateTemplate(template, action, channel, evidence) {
    if (!template || !ID.test(template.id) || template.evidenceId !== evidence.evidenceId || template.observedAt !== evidence.observedAt ||
        template.interface !== channel.interfaceId || !ACTIONS[template.detector]?.includes(action) || !RISKS.includes(template.risk) ||
        !this.engine.config.collectors[channel.collectorId]?.includes(template.detector)) throw new Error('invalid_candidate');
    const subject = parseIp(template.subjectIp), peer = template.peerIp === undefined ? null : parseIp(template.peerIp);
    const observedIps = new Set([parseIp(evidence.sourceIp).ip, parseIp(evidence.destinationIp).ip]);
    if (!observedIps.has(subject.ip) || (peer && (!observedIps.has(peer.ip) || peer.ip === subject.ip))) throw new Error('candidate_not_observed');
    const lans = this.engine.config.lanCidrs.map(parseCidr), isLan = ip => lans.some(cidr => inCidr(ip, cidr));
    if (this.engine.protected.has(subject.ip)) throw new Error('protected_candidate');
    if (template.detector === 'lan_compromise') {
      const binding = this.engine.bindings.get(subject.ip);
      if (evidence.kind !== 'endpoint.alert' || !isLan(subject) || !this.engine.config.internalInterfaces.includes(template.interface) || template.attribution !== 'endpoint_binding' ||
          !binding || binding.assetId !== template.assetId || binding.bindingId !== template.bindingId) throw new Error('invalid_candidate_binding');
    } else {
      const interfaces = template.detector === 'external_attack' ? this.engine.config.wanInterfaces : this.engine.config.internalInterfaces;
      if (!peer || !isLan(peer) || isLan(subject) || !isExternalCandidate(subject) || !interfaces.includes(template.interface) ||
          template.attribution !== 'bidirectional_session') throw new Error('invalid_candidate_scope');
    }
    return { ...structuredClone(template), subjectIp: subject.ip, ...(peer ? { peerIp: peer.ip } : {}) };
  }

  record(normalized, channel, now = Date.now()) {
    this.tick(now);
    if (!channel || !ID.test(channel.collectorId) || !ID.test(channel.interfaceId) || !ID.test(channel.sensorBootId) ||
        !Object.hasOwn(this.engine.config.collectors, channel.collectorId)) throw new Error('unknown_analysis_collector');
    if (!normalized || normalized.status === 'rejected' || !normalized.evidence) throw new Error('invalid_observation');
    const e = structuredClone(normalized.evidence);
    if (!ID.test(e.evidenceId) || (e.id !== undefined && e.id !== e.evidenceId) || !['network.alert', 'endpoint.alert'].includes(e.kind)) throw new Error('invalid_evidence');
    const observedMs = Date.parse(e.observedAt);
    if (!Number.isFinite(observedMs) || observedMs < now - this.engine.config.maxEventAgeSeconds * 1000 || observedMs > now + this.engine.config.futureSkewSeconds * 1000) throw new Error('stale_evidence');
    parseIp(e.sourceIp); parseIp(e.destinationIp);
    if (e.note !== undefined && !safeText(e.note, 256)) throw new Error('invalid_evidence_note');
    const inputs = normalized.analysisCandidates ?? [];
    if (!Array.isArray(inputs) || inputs.length > 3) throw new Error('invalid_candidates');
    const candidates = inputs.map(candidate => {
      if (!Array.isArray(candidate.allowedRisks) || !candidate.allowedRisks.length || candidate.allowedRisks.some(r => !RISKS.includes(r))) throw new Error('invalid_candidate_risks');
      const event = this.validateTemplate(candidate.policyEvent, candidate.action, channel, e);
      return { action: candidate.action, event, allowedRisks: [...new Set(candidate.allowedRisks)], collectorId: channel.collectorId };
    });
    let preventiveEvent = null;
    if (normalized.policyEvent) {
      const permitted = ACTIONS[normalized.policyEvent.detector];
      if (!permitted) throw new Error('invalid_preventive_event');
      preventiveEvent = this.validateTemplate(normalized.policyEvent, permitted[0], channel, e);
    }
    const identity = digest({ evidence: e, candidates, preventiveEvent, collectorId: channel.collectorId });
    const previous = this.#evidence.get(e.evidenceId);
    if (previous) {
      if (previous.identity !== identity) throw new Error('evidence_identity_conflict');
      return { status: 'duplicate', evidenceId: e.evidenceId, prevention: null };
    }
    if (this.#evidence.size >= this.#limits.maxEvidence) throw new Error('evidence_capacity_reached');
    const prevention = preventiveEvent ? this.engine.ingest(preventiveEvent, { collectorId: channel.collectorId }, now) : null;
    this.#evidence.set(e.evidenceId, { evidence: e, candidates, identity, observedMs, prevention });
    return { status: 'recorded', evidenceId: e.evidenceId, prevention };
  }

  policyFingerprint() {
    const { assetBindings, ...policy } = this.engine.config;
    return digest({ policy, sourceRevision: this.sourceRevision });
  }

  bindingSnapshot(candidates) {
    const ips = new Set();
    for (const c of candidates) for (const ip of [c.event.subjectIp, c.event.peerIp]) if (ip) ips.add(parseIp(ip).ip);
    return [...ips].sort().map(ip => ({ ip, binding: this.engine.bindings.has(ip) ? structuredClone(this.engine.bindings.get(ip)) : null }));
  }

  createPacket(now = Date.now(), evidenceIds) {
    this.tick(now);
    if (this.#packets.size >= this.#limits.maxPackets) throw new Error('packet_capacity_reached');
    const ids = evidenceIds ?? [...this.#evidence.keys()].slice(-this.#limits.maxEventsPerPacket);
    if (!Array.isArray(ids) || !ids.length || ids.length > this.#limits.maxEventsPerPacket || new Set(ids).size !== ids.length) throw new Error('invalid_packet_evidence');
    const entries = ids.map(id => { const entry = this.#evidence.get(id); if (!entry) throw new Error('unknown_packet_evidence'); return entry; });
    const privateCandidates = new Map(), events = [], candidates = [];
    for (const entry of entries) {
      const e = entry.evidence, primary = entry.candidates[0]?.event;
      const subjectRef = this.alias(primary?.subjectIp ?? e.sourceIp), peerRef = this.alias(primary?.peerIp ?? e.destinationIp);
      const candidateIds = [];
      for (const c of entry.candidates) {
        if (this.alias(c.event.subjectIp) !== subjectRef) throw new Error('inconsistent_candidate_subject');
        const id = 'cand-' + digest({ evidenceId: e.evidenceId, action: c.action, event: c.event }).slice(0, 40);
        candidateIds.push(id);
        const pub = { id, action: c.action, subjectRef, allowedRisks: c.allowedRisks, evidenceIds: [e.evidenceId] };
        candidates.push(pub); privateCandidates.set(id, { ...structuredClone(c), public: pub });
      }
      const signal = { note: e.note ?? 'Normalized local evidence', occurrences: 1 };
      if (e.signatureId !== undefined) {
        const sid = Number(e.signatureId);
        if (!Number.isSafeInteger(sid) || sid < 0 || sid > 4294967295) throw new Error('invalid_signature_id');
        signal.signatureId = sid;
      }
      if (e.severity !== undefined) {
        if (!Number.isInteger(e.severity) || e.severity < 1 || e.severity > 255) throw new Error('invalid_severity');
        signal.severity = e.severity;
      }
      if (e.protocol !== undefined) {
        if (!['TCP', 'UDP', 'ICMP', 'ICMPv6', 'SCTP'].includes(e.protocol)) throw new Error('unsupported_protocol');
        signal.protocol = e.protocol;
      }
      // In the public packet, sourcePort belongs to subjectRef and
      // destinationPort belongs to peerRef, irrespective of packet direction.
      const subjectIsWireSource = parseIp(primary?.subjectIp ?? e.sourceIp).ip === parseIp(e.sourceIp).ip;
      const portPairs = subjectIsWireSource ? [['sourcePort', 'sourcePort'], ['destinationPort', 'destinationPort']] : [['destinationPort', 'sourcePort'], ['sourcePort', 'destinationPort']];
      for (const [input, output] of portPairs) {
        if (Number.isInteger(e[input]) && e[input] >= 0 && e[input] <= 65535) signal[output] = e[input];
      }
      events.push({ evidenceId: e.evidenceId, kind: e.kind, subjectRef, peerRef, signal, candidateIds });
    }
    const snapshots = this.bindingSnapshot([...privateCandidates.values()]);
    let expiresAtMs = Math.min(now + this.#limits.packetTtlMs, ...entries.map(entry => entry.observedMs + this.engine.config.maxEventAgeSeconds * 1000));
    for (const item of snapshots) if (item.binding) expiresAtMs = Math.min(expiresAtMs, Date.parse(item.binding.validUntil));
    if (expiresAtMs <= now) throw new Error('expired_packet_binding');
    const body = { schemaVersion: 1, packetId: 'pkt-' + randomUUID(), createdAt: new Date(now).toISOString(), expiresAt: new Date(expiresAtMs).toISOString(), events, candidates };
    const state = { policy: this.policyFingerprint(), bindings: snapshots, evidence: entries.map(e => [e.evidence.evidenceId, e.identity]), candidates: [...privateCandidates] };
    const packetDigest = digest({ body, state });
    const packet = { ...body, digest: packetDigest };
    if (Buffer.byteLength(canonicalJson(packet)) > this.#limits.maxContextBytes) throw new Error('packet_too_large');
    this.#packets.set(packet.packetId, { packet: structuredClone(packet), state, privateCandidates, expiresAtMs, consumed: false });
    return structuredClone(packet);
  }

  applyDecision(decision, now = Date.now()) {
    this.tick(now);
    const reject = reason => ({ status: 'rejected', reason, results: [] });
    let serialized;
    try { serialized = canonicalJson(decision); } catch { return reject('invalid_analysis_response'); }
    if (Buffer.byteLength(serialized) > 65536 || !exact(decision, KEYS.decision) || decision.schemaVersion !== 1 || !ID.test(decision.packetId) || !HEX.test(decision.packetDigest)) return reject('invalid_analysis_response');
    const record = this.#packets.get(decision.packetId);
    if (!record || record.expiresAtMs <= now) return reject('unknown_or_expired_packet');
    if (record.consumed) return reject('analysis_replay');
    if (decision.packetDigest !== record.packet.digest) return reject('context_digest_mismatch');
    if (this.policyFingerprint() !== record.state.policy || canonicalJson(this.bindingSnapshot([...record.privateCandidates.values()])) !== canonicalJson(record.state.bindings)) return reject('context_changed');
    for (const [id, identity] of record.state.evidence) if (this.#evidence.get(id)?.identity !== identity) return reject('context_changed');
    if (!['benign', 'suspicious', 'attack', 'insufficient_evidence'].includes(decision.classification) || !safeText(decision.summary, 2048) || !Array.isArray(decision.findings) || decision.findings.length > 36) return reject('invalid_analysis_response');
    const planned = [], seen = new Set();
    for (const finding of decision.findings) {
      if (!exact(finding, KEYS.finding) || !safeText(finding.reason, 1024) || !Array.isArray(finding.evidenceIds) || !finding.evidenceIds.length ||
          new Set(finding.evidenceIds).size !== finding.evidenceIds.length) return reject('invalid_analysis_finding');
      const candidate = record.privateCandidates.get(finding.candidateId);
      if (!candidate || !candidate.allowedRisks.includes(finding.risk) || finding.evidenceIds.some(id => !candidate.public.evidenceIds.includes(id)) ||
          !['observe', candidate.action].includes(finding.action)) return reject('unauthorized_analysis_finding');
      const key = finding.candidateId;
      if (seen.has(key)) return reject('duplicate_analysis_finding');
      seen.add(key);
      if (finding.action !== 'observe') {
        if (!['suspicious', 'attack'].includes(decision.classification)) return reject('classification_cannot_contain');
        planned.push({ candidate, risk: finding.risk });
      }
    }
    // Validate every finding before attempting any action; commit the in-memory
    // transaction only when every policy admission succeeds. No await here.
    const draft = cloneEngine(this.engine), results = [];
    for (const { candidate, risk } of planned) {
      const result = draft.ingest({ ...candidate.event, risk }, { collectorId: candidate.collectorId }, now, { onlyActions: [candidate.action] });
      if (result.status === 'rejected') { record.consumed = true; return reject('policy_rejected:' + result.reason); }
      results.push(result);
    }
    Object.assign(this.engine, draft);
    record.consumed = true;
    return { status: 'accepted', classification: decision.classification, results, applicationStatus: 'simulation_only' };
  }
}
