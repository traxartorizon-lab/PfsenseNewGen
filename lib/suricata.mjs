import { createHash } from 'node:crypto';
import { parseIp, parseCidr, inCidr, isExternalCandidate } from './ip.mjs';

const IDENTIFIER = /^[a-zA-Z0-9_.:-]{1,128}$/;
const DIRECTIONS = new Set(['to_server', 'to_client']);
const ACTORS = new Set(['source', 'destination', 'flow_client', 'flow_server']);
const DETECTORS = new Set(['external_attack', 'suspicious_destination']);
const RISKS = ['suspected', 'high', 'critical'];
const PROTOCOLS = new Set(['TCP', 'UDP', 'ICMP', 'IPV6-ICMP', 'ICMPV6', 'SCTP']);
const MAX_UINT64 = 18446744073709551615n;
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);

function decimalId(value) {
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value) || value < 0) throw new Error('invalid_numeric_id');
    return String(value);
  }
  if (typeof value !== 'string' || !/^\d{1,20}$/.test(value) || BigInt(value) > MAX_UINT64) throw new Error('invalid_numeric_id');
  return BigInt(value).toString();
}

function optionalId(value) { return value === undefined ? null : decimalId(value); }
function port(value) {
  if (value === undefined) return undefined;
  if (!Number.isInteger(value) || value < 0 || value > 65535) throw new Error('invalid_port');
  return value;
}
function protocol(value) {
  if (typeof value !== 'string' || value.trim() !== value || !PROTOCOLS.has(value.toUpperCase())) throw new Error('unsupported_protocol');
  const name = value.toUpperCase();
  return name === 'IPV6-ICMP' || name === 'ICMPV6' ? 'ICMPv6' : name;
}
function timestamp(value) {
  const m = typeof value === 'string' && /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:?\d{2})$/.exec(value);
  if (!m) throw new Error('invalid_timestamp');
  const [, year, month, day, hour, minute, second, fraction = '', zone] = m;
  const y = Number(year), mo = Number(month), d = Number(day);
  const leap = y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  if (mo < 1 || mo > 12 || d < 1 || d > days[mo - 1] || Number(hour) > 23 || Number(minute) > 59 || Number(second) > 59) throw new Error('invalid_timestamp');
  const offset = zone === 'Z' ? 'Z' : zone.includes(':') ? zone : zone.slice(0, 3) + ':' + zone.slice(3);
  const milliseconds = Date.parse(year + '-' + month + '-' + day + 'T' + hour + ':' + minute + ':' + second + '.' + fraction.padEnd(3, '0').slice(0, 3) + offset);
  if (!Number.isFinite(milliseconds)) throw new Error('invalid_timestamp');
  // Preserve sub-millisecond precision while canonicalizing equivalent offsets.
  const precise = new Date(Math.floor(milliseconds / 1000) * 1000).toISOString().replace(/\.\d{3}Z$/, '.' + fraction.padEnd(9, '0') + 'Z');
  return { observedAt: new Date(milliseconds).toISOString(), precise };
}

function compileConfig(config) {
  if (!object(config) || !Array.isArray(config.lanCidrs) || !config.lanCidrs.length || config.lanCidrs.length > 64 || !object(config.collectors) || !Object.keys(config.collectors).length || Object.keys(config.collectors).length > 64 || !Array.isArray(config.rules) || config.rules.length > 256) throw new Error('invalid_config');
  const interfaces = key => {
    const values = config[key];
    if (!Array.isArray(values) || !values.length || values.length > 32 || !values.every(x => typeof x === 'string' && IDENTIFIER.test(x))) throw new Error('invalid_config');
    return values;
  };
  const wan = interfaces('wanInterfaces'), internal = interfaces('internalInterfaces');
  if (wan.some(x => internal.includes(x))) throw new Error('invalid_config');
  for (const [id, collector] of Object.entries(config.collectors)) {
    if (!IDENTIFIER.test(id) || !object(collector) || !Array.isArray(collector.interfaces) || !collector.interfaces.length || collector.interfaces.length > 32 || !collector.interfaces.every(x => typeof x === 'string' && IDENTIFIER.test(x) && (wan.includes(x) || internal.includes(x)))) throw new Error('invalid_config');
  }
  const keys = new Set();
  const rules = config.rules.map(rule => {
    if (!object(rule) || !DIRECTIONS.has(rule.direction) || !ACTORS.has(rule.actor) || !DETECTORS.has(rule.detector) || !RISKS.includes(rule.risk)) throw new Error('invalid_config');
    const compiled = { ...rule, signatureId: decimalId(rule.signatureId), gid: decimalId(rule.gid), rev: decimalId(rule.rev), protocol: rule.protocol === undefined ? null : protocol(rule.protocol) };
    const key = JSON.stringify([compiled.gid, compiled.signatureId, compiled.rev, compiled.direction]);
    if (keys.has(key)) throw new Error('invalid_config');
    keys.add(key);
    return compiled;
  });
  return { lans: config.lanCidrs.map(parseCidr), collectors: config.collectors, wan, internal, rules };
}

function positiveCounter(value) {
  try { return BigInt(decimalId(value)) > 0n; } catch { return false; }
}
function tupleMatches(wire, flow) {
  const portsMatch = (a, b) => a === undefined || b === undefined || a === b;
  return (wire.source.ip === flow.source.ip && wire.destination.ip === flow.destination.ip && portsMatch(wire.sourcePort, flow.sourcePort) && portsMatch(wire.destinationPort, flow.destinationPort)) ||
    (wire.source.ip === flow.destination.ip && wire.destination.ip === flow.source.ip && portsMatch(wire.sourcePort, flow.destinationPort) && portsMatch(wire.destinationPort, flow.sourcePort));
}

/** Channel identity is supplied by the caller, not read from EVE JSON.
 * This pure normalizer does not authenticate channels or observe packets itself.
 * Documentation address ranges remain usable for offline simulation only.
 */
export function normalizeEve(record, channel, config) {
  const reject = reason => ({ status: 'rejected', reason, analysisCandidates: [] });
  let cfg;
  try { cfg = compileConfig(config); } catch { return reject('invalid_config'); }
  if (!object(channel) || !['collectorId', 'sensorBootId', 'interfaceId'].every(key => typeof channel[key] === 'string' && IDENTIFIER.test(channel[key])) || !Object.hasOwn(cfg.collectors, channel.collectorId) || !cfg.collectors[channel.collectorId].interfaces.includes(channel.interfaceId)) return reject('channel_not_authorized');
  if (!object(record)) return reject('invalid_record');
  let size;
  try { size = Buffer.byteLength(JSON.stringify(record)); } catch { return reject('invalid_record'); }
  if (size > 32768) return reject('record_too_large');
  if (record.event_type !== 'alert') return reject('unsupported_event_type');
  if (!object(record.alert)) return reject('invalid_alert');
  if (!Number.isSafeInteger(record.alert.severity) || record.alert.severity < 1 || record.alert.severity > 255) return reject('invalid_severity');
  let clock, flowId, signatureId, gid, rev, wire, flow, proto, txId, pcapCount;
  try {
    clock = timestamp(record.timestamp);
    flowId = decimalId(record.flow_id);
    signatureId = decimalId(record.alert.signature_id);
    gid = optionalId(record.alert.gid); rev = optionalId(record.alert.rev);
    txId = optionalId(record.tx_id); pcapCount = optionalId(record.pcap_cnt);
    proto = protocol(record.proto);
    wire = { source: parseIp(record.src_ip), destination: parseIp(record.dest_ip), sourcePort: port(record.src_port), destinationPort: port(record.dest_port) };
    if (wire.source.family !== wire.destination.family) throw new Error('address_family_mismatch');
    if (record.flow !== undefined && !object(record.flow)) throw new Error('invalid_flow');
    if (record.flow?.src_ip !== undefined || record.flow?.dest_ip !== undefined) {
      flow = { source: parseIp(record.flow.src_ip), destination: parseIp(record.flow.dest_ip), sourcePort: port(record.flow.src_port), destinationPort: port(record.flow.dest_port) };
      if (flow.source.family !== flow.destination.family) throw new Error('address_family_mismatch');
    }
  } catch (error) { return reject(['invalid_timestamp', 'invalid_numeric_id', 'invalid_port', 'unsupported_protocol', 'invalid_flow', 'address_family_mismatch'].includes(error.message) ? error.message : 'invalid_ip'); }
  const direction = DIRECTIONS.has(record.direction) ? record.direction : null;
  const identity = [
    'suricata.eve.alert.v1', [channel.collectorId, channel.sensorBootId, channel.interfaceId],
    clock.precise, flowId, [wire.source.ip, wire.destination.ip, wire.sourcePort ?? null, wire.destinationPort ?? null, proto],
    flow ? [flow.source.ip, flow.destination.ip, flow.sourcePort ?? null, flow.destinationPort ?? null] : null,
    [gid, signatureId, rev], direction, txId, pcapCount
  ];
  const hash = createHash('sha256').update(JSON.stringify(identity)).digest('hex');
  const evidenceId = 'eve-' + hash;
  const evidence = {
    id: evidenceId, evidenceId, observedAt: clock.observedAt, kind: 'network.alert',
    sourceIp: wire.source.ip, destinationIp: wire.destination.ip, flowId, signatureId,
    severity: record.alert.severity, protocol: proto,
    ...(wire.sourcePort === undefined ? {} : { sourcePort: wire.sourcePort }),
    ...(wire.destinationPort === undefined ? {} : { destinationPort: wire.destinationPort }),
    note: 'Alerta Suricata de assinatura ' + (gid ?? '?') + ':' + signatureId + ':' + (rev ?? '?') + '. Texto bruto, credenciais, cabeçalhos e payload omitidos.'
  };
  const isLan = address => cfg.lans.some(range => inCidr(address, range));
  const roleValid = (subject, peer) => !isLan(subject) && isExternalCandidate(subject) && isLan(peer);
  const twoWay = positiveCounter(record.flow?.pkts_toserver) && positiveCounter(record.flow?.pkts_toclient);
  const tupleValid = !flow || tupleMatches(wire, flow);
  const makeEvent = (detector, risk, subject, peer, action) => ({
    id: 'event-' + hash + (action ? '-' + action : ''), evidenceId, observedAt: clock.observedAt,
    detector, risk, subjectIp: subject.ip, peerIp: peer.ip, interface: channel.interfaceId,
    attribution: 'bidirectional_session'
  });
  const rule = cfg.rules.find(r => r.signatureId === signatureId && r.gid === gid && r.rev === rev && r.direction === direction && (!r.protocol || r.protocol === proto));
  let policyEvent;
  if (rule && twoWay && tupleValid) {
    const pair = rule.actor === 'source' ? [wire.source, wire.destination] : rule.actor === 'destination' ? [wire.destination, wire.source] : rule.actor === 'flow_client' && flow ? [flow.source, flow.destination] : rule.actor === 'flow_server' && flow ? [flow.destination, flow.source] : null;
    const ifaceValid = rule.detector === 'external_attack' ? cfg.wan.includes(channel.interfaceId) : cfg.internal.includes(channel.interfaceId);
    if (pair && roleValid(...pair) && ifaceValid) policyEvent = makeEvent(rule.detector, rule.risk, ...pair);
  }
  const analysisCandidates = [];
  if (flow && twoWay && tupleValid) {
    let detector, subject, peer, candidateActions;
    if (cfg.wan.includes(channel.interfaceId) && roleValid(flow.source, flow.destination)) {
      detector = 'external_attack'; subject = flow.source; peer = flow.destination;
      candidateActions = ['block_source', 'block_destination'];
    } else if (cfg.internal.includes(channel.interfaceId) && roleValid(flow.destination, flow.source)) {
      detector = 'suspicious_destination'; subject = flow.destination; peer = flow.source;
      candidateActions = ['block_destination'];
    }
    if (candidateActions) for (const action of candidateActions) {
      const sameApprovedScope = policyEvent && policyEvent.detector === detector && policyEvent.subjectIp === subject.ip && policyEvent.peerIp === peer.ip;
      const maximum = sameApprovedScope ? RISKS.indexOf(policyEvent.risk) : RISKS.indexOf('high');
      analysisCandidates.push({ action, policyEvent: makeEvent(detector, 'suspected', subject, peer, action), allowedRisks: RISKS.slice(0, maximum + 1) });
    }
  }
  if (policyEvent) return { status: 'eligible', evidence, policyEvent, analysisCandidates };
  const reason = !rule ? 'rule_not_approved' : !twoWay ? 'two_way_evidence_missing' : !tupleValid ? 'flow_tuple_mismatch' : 'rule_scope_mismatch';
  return { status: 'evidence_only', reason, evidence, analysisCandidates };
}
