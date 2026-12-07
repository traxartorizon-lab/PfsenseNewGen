import { parseIp, parseCidr, inCidr, isExternalCandidate } from './ip.mjs';

const DETECTORS = new Set(['external_attack', 'suspicious_destination', 'lan_compromise']);
const RISKS = new Set(['suspected', 'high', 'critical']);
const ACTIONS = Object.freeze({
  block_source: 'AI_SUSPECT_SOURCES',
  block_destination: 'AI_SUSPECT_DESTS',
  quarantine_host: 'AI_QUARANTINE'
});
const identifier = value => typeof value === 'string' && /^[a-zA-Z0-9_.:-]{1,128}$/.test(value);
const time = value => typeof value === 'string' && /(?:Z|[+-]\d\d:\d\d)$/.test(value) ? Date.parse(value) : NaN;
const iso = value => new Date(value).toISOString();
const validTimestamp = value => Number.isSafeInteger(value) && Math.abs(value) <= 8640000000000000;
const CONFIG_CAPS = Object.freeze({
  maxEpisodeSeconds: 604800,
  maxEventAgeSeconds: 3600,
  futureSkewSeconds: 300,
  maxEventBytes: 65536,
  maxActiveBlocks: 65536,
  maxNewBlocksPerMinute: 4096,
  maxRememberedEvents: 131072,
  maxAssetBindings: 2048
});

export class PolicyEngine {
  constructor(config) {
    if (config?.mode !== 'simulate') throw new Error('simulation_only');
    for (const [key, cap] of Object.entries(CONFIG_CAPS)) {
      if (!Number.isSafeInteger(config[key]) || config[key] <= 0 || config[key] > cap) throw new Error(`invalid_config:${key}`);
    }
    for (const risk of RISKS) {
      if (!Number.isSafeInteger(config.ttlSeconds?.[risk]) || config.ttlSeconds[risk] <= 0 || config.ttlSeconds[risk] > config.maxEpisodeSeconds) throw new Error('invalid_ttl');
    }
    if (!Array.isArray(config.lanCidrs) || !config.lanCidrs.length) throw new Error('missing_lan_cidrs');
    for (const key of ['internalInterfaces', 'wanInterfaces']) {
      if (!Array.isArray(config[key]) || !config[key].length || !config[key].every(identifier)) throw new Error('invalid_interfaces');
    }
    if (config.internalInterfaces.some(x => config.wanInterfaces.includes(x))) throw new Error('overlapping_interfaces');
    if (!config.collectors || typeof config.collectors !== 'object' || Array.isArray(config.collectors) || !Object.keys(config.collectors).length) throw new Error('missing_collectors');
    for (const [name, allowed] of Object.entries(config.collectors)) {
      if (!identifier(name) || !Array.isArray(allowed) || !allowed.every(x => DETECTORS.has(x))) throw new Error('invalid_collectors');
    }
    this.config = structuredClone(config);
    this.lans = config.lanCidrs.map(parseCidr);
    this.protected = new Set((config.protectedIps ?? []).map(x => parseIp(x).ip));
    this.entries = new Map();
    this.seen = new Map();
    this.admissions = [];
    this.bindings = new Map();
    this.lastNow = -Infinity;
    this.lastRevision = 0;
    if (!Array.isArray(config.assetBindings ?? [])) throw new Error('invalid_bindings');
    for (const binding of config.assetBindings ?? []) this.bindAsset(binding);
  }

  isLan(ip) { return this.lans.some(range => inCidr(ip, range)); }

  bindAsset(binding) {
    if (!binding || typeof binding !== 'object' || Array.isArray(binding)) throw new Error('invalid_binding');
    let ip;
    try { ip = parseIp(binding.ip); } catch { throw new Error('invalid_binding'); }
    const validUntil = time(binding.validUntil);
    if (!this.isLan(ip) || !identifier(binding.assetId) || !identifier(binding.bindingId) || !validTimestamp(validUntil) || !Number.isSafeInteger(binding.generation) || binding.generation <= 0) throw new Error('invalid_binding');
    const previous = this.bindings.get(ip.ip);
    if (previous) {
      if (binding.generation < previous.generation) throw new Error('stale_binding_generation');
      if (binding.generation === previous.generation) {
        if (binding.assetId !== previous.assetId || binding.bindingId !== previous.bindingId || validUntil !== time(previous.validUntil)) throw new Error('conflicting_binding_generation');
        return false;
      }
    } else if (this.bindings.size >= this.config.maxAssetBindings) {
      throw new Error('binding_capacity_reached');
    }
    this.bindings.set(ip.ip, {
      ip: ip.ip, assetId: binding.assetId, bindingId: binding.bindingId,
      validUntil: iso(validUntil), generation: binding.generation
    });
    const key = `quarantine_host:${ip.ip}`;
    const entry = this.entries.get(key);
    if (entry && (entry.assetId !== binding.assetId || entry.bindingId !== binding.bindingId)) this.entries.delete(key);
    return true;
  }

  tick(now) {
    if (!validTimestamp(now) || now < this.lastNow) throw new Error('clock_moved_backwards');
    this.lastNow = now;
    for (const [key, entry] of this.entries) {
      const binding = this.bindings.get(entry.ip);
      const bindingInvalid = entry.action === 'quarantine_host' && (!binding || time(binding.validUntil) <= now || binding.assetId !== entry.assetId || binding.bindingId !== entry.bindingId);
      if (entry.expiresAtMs <= now || bindingInvalid) this.entries.delete(key);
    }
    for (const [id, record] of this.seen) if (record.expiresAt <= now) this.seen.delete(id);
    this.admissions = this.admissions.filter(x => x > now - 60000);
  }

  // context.collectorId represents channel identity; event JSON cannot grant trust.
  // The CLI provides a LAB identity only. No authenticated network ingest exists yet.
  ingest(event, context, now = Date.now(), options = {}) {
    this.tick(now);
    const reject = reason => ({ status: 'rejected', reason, eventId: event?.id ?? null });
    if (!event || typeof event !== 'object' || Array.isArray(event)) return reject('invalid_event');
    let bytes;
    try { bytes = Buffer.byteLength(JSON.stringify(event)); } catch { return reject('invalid_event'); }
    if (bytes > this.config.maxEventBytes) return reject('event_too_large');
    if (!identifier(event.id) || !identifier(event.evidenceId)) return reject('invalid_identifiers');
    if (!DETECTORS.has(event.detector) || !RISKS.has(event.risk)) return reject('unsupported_detection');
    if (!identifier(context?.collectorId) || !Object.hasOwn(this.config.collectors, context.collectorId)) return reject('collector_not_authorized');
    const allowed = this.config.collectors[context.collectorId];
    if (!Array.isArray(allowed) || !allowed.includes(event.detector)) return reject('collector_not_authorized');
    const observed = time(event.observedAt);
    if (!Number.isFinite(observed) || observed < now - this.config.maxEventAgeSeconds * 1000 || observed > now + this.config.futureSkewSeconds * 1000) return reject('stale_or_future_event');
    // evidenceId must be the stable upstream observation ID, shared by adapters.
    const observation = JSON.stringify(['evidence', event.evidenceId]);
    const eventKey = JSON.stringify(['event', context.collectorId, event.detector, event.id]);
    let subject, peer;
    try {
      subject = parseIp(event.subjectIp);
      if (event.peerIp !== undefined) peer = parseIp(event.peerIp);
    } catch { return reject('invalid_ip'); }
    if (this.protected.has(subject.ip)) return reject('protected_infrastructure');
    let actions;
    if (event.detector === 'external_attack') {
      if (!this.config.wanInterfaces.includes(event.interface) || !peer || !this.isLan(peer) || this.isLan(subject) || !isExternalCandidate(subject)) return reject('invalid_external_source_scope');
      if (event.attribution !== 'bidirectional_session') return reject('unconfirmed_origin');
      // The subject is explicitly the attributed external actor, never the victim.
      actions = ['block_source', 'block_destination'];
    } else if (event.detector === 'suspicious_destination') {
      if (!this.config.internalInterfaces.includes(event.interface) || !peer || !this.isLan(peer) || this.isLan(subject) || !isExternalCandidate(subject)) return reject('invalid_destination_scope');
      if (event.attribution !== 'bidirectional_session') return reject('unconfirmed_origin');
      actions = ['block_destination'];
    } else {
      if (!this.config.internalInterfaces.includes(event.interface) || !this.isLan(subject) || event.attribution !== 'endpoint_binding') return reject('invalid_lan_subject');
      const binding = this.bindings.get(subject.ip);
      if (!binding || binding.assetId !== event.assetId || binding.bindingId !== event.bindingId || time(binding.validUntil) <= now) return reject('unknown_or_changed_asset_binding');
      actions = ['quarantine_host'];
    }
    // A host-validated analytical decision may narrow the actions. This option
    // is never read from a sensor event or directly from model output.
    if (!options || typeof options !== 'object' || Array.isArray(options)) return reject('invalid_action_subset');
    if (options.onlyActions !== undefined) {
      if (!Array.isArray(options.onlyActions) || !options.onlyActions.length ||
          new Set(options.onlyActions).size !== options.onlyActions.length ||
          options.onlyActions.some(action => !actions.includes(action))) return reject('invalid_action_subset');
      actions = actions.filter(action => options.onlyActions.includes(action));
    }
    const evidence = this.seen.get(observation);
    const subjects = new Set([subject.ip, ...(peer ? [peer.ip] : [])]);
    if (evidence && [...subjects].some(ip => !evidence.subjects.has(ip))) return reject('evidence_scope_changed');
    if (this.seen.has(eventKey)) return { status: 'duplicate', eventId: event.id, actions: [] };
    // One observation may justify distinct containment actions, but cannot
    // renew an action already handled or retarget an unrelated address.
    actions = actions.filter(action => !evidence?.actionKeys.has(`${action}:${subject.ip}`));
    if (!actions.length) return { status: 'duplicate', eventId: event.id, actions: [] };
    const newRememberedKeys = evidence ? 1 : 2;
    if (this.seen.size + newRememberedKeys > this.config.maxRememberedEvents) return reject('event_capacity_reached');
    const newCount = actions.filter(action => !this.entries.has(`${action}:${subject.ip}`)).length;
    if (this.entries.size + newCount > this.config.maxActiveBlocks || this.admissions.length + newCount > this.config.maxNewBlocksPerMinute) return reject('block_capacity_reached');
    const rememberUntil = Math.max(now, observed) + (this.config.maxEventAgeSeconds + this.config.futureSkewSeconds) * 1000 + 1;
    if (!validTimestamp(rememberUntil) || !validTimestamp(now + this.config.ttlSeconds[event.risk] * 1000)) return reject('invalid_expiry');
    if (!Number.isSafeInteger(this.lastRevision) || this.lastRevision < 0 || this.lastRevision >= Number.MAX_SAFE_INTEGER) return reject('revision_capacity_reached');
    const revision = this.lastRevision + 1;
    const pending = [];
    for (const action of actions) {
      const key = `${action}:${subject.ip}`;
      const previous = this.entries.get(key);
      const firstSeenAtMs = previous?.firstSeenAtMs ?? now;
      if (!validTimestamp(firstSeenAtMs + this.config.maxEpisodeSeconds * 1000)) return reject('invalid_expiry');
      const expiresAtMs = Math.min(Math.max(previous?.expiresAtMs ?? 0, now + this.config.ttlSeconds[event.risk] * 1000), firstSeenAtMs + this.config.maxEpisodeSeconds * 1000);
      const entry = {
        action, alias: ACTIONS[action], ip: subject.ip, family: subject.family,
        firstSeenAtMs, expiresAtMs, revision,
        detector: event.detector, risk: event.risk, eventId: event.id, evidenceId: event.evidenceId,
        assetId: action === 'quarantine_host' ? event.assetId : null,
        bindingId: action === 'quarantine_host' ? event.bindingId : null
      };
      pending.push({ key, entry, isNew: !previous });
    }
    const results = pending.map(({ entry }) => this.describe(entry));
    const actionKeys = new Set(evidence?.actionKeys ?? []);
    for (const { key } of pending) actionKeys.add(key);
    this.seen.set(observation, {
      expiresAt: Math.max(evidence?.expiresAt ?? 0, rememberUntil),
      actionKeys, subjects: evidence?.subjects ?? subjects
    });
    this.seen.set(eventKey, { expiresAt: rememberUntil, actionKeys: null });
    this.lastRevision = revision;
    for (const { key, entry, isNew } of pending) {
      this.entries.set(key, entry);
      if (isNew) this.admissions.push(now);
    }
    return { status: 'would_block', eventId: event.id, actions: results };
  }

  describe(entry) {
    return {
      action: entry.action, alias: entry.alias, ip: entry.ip, family: entry.family,
      expiresAt: iso(entry.expiresAtMs), revision: entry.revision,
      eventId: entry.eventId, evidenceId: entry.evidenceId,
      stateInvalidation: entry.action === 'quarantine_host'
        ? { intent: 'matching_host_states', host: entry.ip }
        : { intent: 'matching_remote_states', remote: entry.ip },
      applicationStatus: 'simulation_only'
    };
  }

  snapshot(now = Date.now()) {
    this.tick(now);
    return { mode: 'simulate', activeBlocks: [...this.entries.values()].map(x => this.describe(x)), rememberedKeys: this.seen.size };
  }

  release(action, ip, expectedRevision, now = Date.now()) {
    this.tick(now);
    const key = `${action}:${parseIp(ip).ip}`;
    const entry = this.entries.get(key);
    if (!entry || entry.revision !== expectedRevision) return false;
    return this.entries.delete(key);
  }

  rulePlan() {
    return {
      mode: 'simulate', requiresNativeValidation: true,
      instructions: 'Apply to every internal interface, both address families, above general pass rules. Recovery exceptions must be narrow. This is not an importable pfSense configuration.',
      recovery: structuredClone(this.config.recovery ?? {}),
      rules: [
        { order: 10, interfaces: this.config.wanInterfaces, direction: 'in', action: 'block', protocol: 'any', source: 'AI_SUSPECT_SOURCES', destination: 'any' },
        { order: 20, interfaces: this.config.internalInterfaces, direction: 'in', action: 'block', protocol: 'any', source: 'any', destination: 'AI_SUSPECT_DESTS' },
        { order: 30, interfaces: this.config.internalInterfaces, direction: 'in', action: 'block', protocol: 'any', source: 'AI_QUARANTINE', destination: 'any', recoveryExceptionsRequired: true }
      ],
      limitations: ['No live pf adapter or collector authentication.', 'Existing states need selective termination after confirmed application.', 'Same-VLAN traffic may bypass the firewall.', 'IP attribution and asset bindings require trusted sensor adapters.', 'No state persistence or restart reconciliation in this prototype.']
    };
  }
}
