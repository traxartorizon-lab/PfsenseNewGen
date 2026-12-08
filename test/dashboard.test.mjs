import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import '../dashboard/model.js';

const M = globalThis.NocModel;

test('dashboard metrics derive from six visible synthetic signals and unique containment targets', () => {
  const state = M.createState(), result = M.summary(state);
  assert.equal(M.events(state).length, 6);
  assert.deepEqual({ signals: result.signals, plans: result.plans, assets: result.assets, quarantines: result.quarantines },
    { signals: 6, plans: 8, assets: 2, quarantines: 1 });
  assert.deepEqual(result.riskCounts, { critical: 2, high: 2, suspected: 2 });
  assert.equal(result.series.reduce((a, b) => a + b, 0), result.signals);
  assert.ok(M.events(state).every(e => e.synthetic && e.observedAt <= M.now(state)));
});

test('risk, asset and search filters consistently update metrics, series and selection', () => {
  let state = M.withFilters(M.createState(), { risk: 'critical' });
  assert.equal(M.filtered(state).length, 2);
  assert.equal(M.summary(state).plans, 1);
  assert.equal(M.summary(state).assets, 1);
  state = M.withFilters(state, { risk: 'all', asset: 'lab-service-30', query: '203.0.113.18' });
  assert.equal(M.filtered(state).length, 1);
  assert.equal(M.selected(state).id, 'demo-004');
  assert.equal(M.summary(state).series.reduce((a, b) => a + b, 0), 1);
  state = M.withFilters(state, { query: '<img src=x onerror=alert(1)>' });
  assert.equal(M.filtered(state).length, 0);
  assert.equal(M.selected(state), null);
  assert.equal(M.summary(state).plans, 0);
});

test('pausing freezes the clock and the finite scenario stops admitting signals', () => {
  const paused = { ...M.createState(), paused: true };
  assert.equal(M.advance(paused, 100), paused);
  const end = M.advance(M.createState(), 100000);
  assert.equal(end.elapsed, M.END);
  assert.equal(M.events(end).length, 12);
  assert.equal(M.advance(end, 100).elapsed, M.END);
  assert.throws(() => M.advance(end, -1), /invalid_time_step/);
  assert.throws(() => M.advance(end, Infinity), /invalid_time_step/);
});

test('requested and failed containment never inflate active containment counters', () => {
  const initial = M.createState(), pending = M.events(initial).find(e => e.id === 'demo-006');
  assert.equal(M.stage(pending, M.now(initial)), 'requested');
  assert.equal(M.activeContainments([pending], M.now(initial)).length, 0);
  const state = M.advance(initial, 30), failed = M.events(state).find(e => e.id === 'demo-007');
  assert.equal(M.stage(failed, M.now(state)), 'failed');
  assert.equal(M.activeContainments([failed], M.now(state)).length, 0);
});

test('duplicate target observations renew an intention without double-counting it', () => {
  const state = M.advance(M.createState(), M.END), rows = M.events(state);
  const repeated = rows.filter(e => e.remoteIp === '198.51.100.12');
  const active = M.activeContainments(repeated, M.now(state));
  assert.equal(repeated.length, 2);
  assert.equal(active.length, 1);
  assert.equal(active[0].expiresAt, Math.max(...repeated.map(M.expiresAt)));
  assert.equal(M.activeContainments(rows, M.now(state) + 86400000).length, 0);
  const later = { ...repeated[0], id: 'new-shorter-ttl', observedAt: repeated[0].observedAt + 1000, risk: 'suspected' };
  const continuing = M.activeContainments([repeated[0], later], M.expiresAt(later) + 1)[0];
  assert.equal(continuing.revision, later.id, 'a shorter TTL cannot restore an older revision while the block is still alive');
  assert.equal(continuing.expiresAt, M.expiresAt(repeated[0]));
});

test('IPv4 and IPv6 quarantines are distinct while the asset identity remains shared', () => {
  const state = M.advance(M.createState(), 50), rows = M.events(state).filter(e => e.kind === 'lan_compromise');
  assert.equal(new Set(rows.map(e => e.asset.id)).size, 1);
  const quarantines = M.activeContainments(rows, M.now(state));
  assert.deepEqual(quarantines.map(a => a.ip).sort(), ['192.168.10.20', 'fd42:10::20']);
});

test('external actors and internal quarantine subjects cannot be confused in presentation actions', () => {
  const rows = M.events(M.createState());
  const remote = rows.find(e => e.kind === 'external_attack');
  assert.ok(M.actions(remote).every(a => a.ip === remote.remoteIp && a.ip !== remote.asset.ip));
  const host = rows.find(e => e.kind === 'lan_compromise');
  assert.deepEqual(M.actions(host), [{ alias: 'AI_QUARANTINE', ip: host.asset.ip, action: 'quarantine_host' }]);
  assert.equal(M.hasRemoteFlow(host), false);
  assert.equal(M.hasRemoteFlow(remote), true);
});

test('ARTEX example becomes available only at the analysis step, after preventive containment', () => {
  const state = M.createState(), event = M.events(state).at(-1);
  assert.equal(M.analysisReady(event, event.observedAt + 7999), false);
  assert.equal(M.analysisReady(event, event.observedAt + 8000), true);
  assert.equal(M.stage(event, event.observedAt + 5000), 'confirmed');
  assert.equal(M.analysisReady(event, event.observedAt + 5000), false);
});

function releaseRequest(block, patch = {}) {
  return { blockId: block.id, expectedRevision: block.revision, mode: 'temporary', minutes: 15,
    reason: 'Tráfego legítimo verificado', confirmed: true, ...patch };
}

test('manual release requires confirmation and a short reason without changing state on cancellation or failure', () => {
  const state = M.createState(), block = M.containments(state)[0];
  for (const patch of [{ confirmed: false }, { reason: '' }, { reason: 'x' }, { reason: 'x'.repeat(161) },
    { reason: 'motivo\nquebrado' }, { mode: 'all_ips' }, { minutes: -1 }, { blockId: 'unknown' }]) {
    const result = M.release(state, releaseRequest(block, patch));
    assert.equal(result.state, state);
  }
  assert.equal(state.audit.length, 0);
  assert.equal(state.releases.length, 0);
  assert.equal(state.exceptions.length, 0);
  assert.equal(M.summary(state).plans, 8);
});

test('temporary release affects one exact block revision, preserves detections, and records a single immutable audit', () => {
  const original = M.createState(), rows = M.events(original);
  const block = M.containments(original).find(b => b.ip === '203.0.113.9' && b.action === 'block_source');
  const request = releaseRequest(block, { reason: '  Tráfego legítimo verificado  ' });
  const result = M.release(original, request), state = result.state;
  assert.equal(result.status, 'temporary_release');
  assert.equal(M.summary(state).plans, 7);
  assert.deepEqual(M.events(state), rows);
  assert.equal(original.audit.length, 0);
  assert.equal(M.containments(state).find(b => b.id === block.id).status, 'released');
  assert.equal(M.containments(state).find(b => b.ip === block.ip && b.action === 'block_destination').status, 'active');
  assert.equal(M.containments(state).find(b => b.action === 'quarantine_host').status, 'active');
  assert.equal(M.eventStatus(state, rows.find(e => e.id === block.eventId)), 'partially_released');
  assert.ok(Object.isFrozen(result.record));
  assert.deepEqual({ blockId: result.record.blockId, revision: result.record.revision, reason: result.record.reason,
    until: result.record.until, actor: result.record.actor, simulated: result.record.simulated, applicationStatus: result.record.applicationStatus },
  { blockId: block.id, revision: block.revision, reason: 'Tráfego legítimo verificado', until: M.now(original) + 900000,
    actor: 'operador-demo', simulated: true, applicationStatus: 'simulation_only' });
  const duplicate = M.release(state, request);
  assert.equal(duplicate.status, 'already_released');
  assert.equal(duplicate.state, state);
  assert.equal(state.audit.length, 1);
});

test('temporary deadline restores a still-live block without renewing TTL or reviving expired blocks', () => {
  const original = M.createState(), blocks = M.containments(original);
  const live = blocks.find(b => b.action === 'quarantine_host');
  const expiring = blocks.find(b => b.ip === '203.0.113.9' && b.action === 'block_source');
  let state = M.release(original, releaseRequest(live)).state;
  state = M.release(state, releaseRequest(expiring)).state;
  state = M.advance(state, 899);
  assert.equal(M.containments(state).find(b => b.id === live.id).status, 'released');
  state = M.advance(state, 1);
  const restored = M.containments(state).find(b => b.id === live.id);
  assert.equal(restored.status, 'active');
  assert.equal(restored.expiresAt, live.expiresAt);
  assert.equal(restored.revision, live.revision);
  assert.equal(M.containments(state).some(b => b.id === expiring.id), false);
  assert.equal(state.audit.length, 2);
  assert.equal(M.events(state).length, 12, 'manual actions never erase detection history');
  assert.equal(M.summary(state).series.reduce((a, b) => a + b, 0), 0, 'old history must not be counted in the ten-minute chart');
});

test('a new detection revision reblocks during temporary release and rejects an old confirmation', () => {
  const original = M.createState();
  const block = M.containments(original).find(b => b.ip === '198.51.100.12');
  const request = releaseRequest(block);
  const state = M.advance(M.release(original, request).state, 180);
  const renewed = M.containments(state).find(b => b.id === block.id);
  assert.equal(renewed.status, 'active');
  assert.equal(renewed.revision, 'demo-011');
  assert.ok(M.now(state) < state.releases[0].until);
  const stale = M.release(state, request);
  assert.equal(stale.status, 'stale_revision');
  assert.equal(stale.state, state);
  assert.equal(state.audit.length, 1);
  let filtered = M.withFilters(state, { query: 'demo-002' });
  assert.equal(M.summary(filtered).plans, 1, 'filtering to an older observation still uses the current global revision');
  filtered = M.release(filtered, releaseRequest(renewed)).state;
  assert.equal(M.summary(filtered).plans, 0, 'releasing the current revision cannot resurrect the older observation');
});

test('manual exception keeps alerts visible across new revisions and removal is confirmed, scoped and audited', () => {
  const original = M.createState(), block = M.containments(original).find(b => b.ip === '198.51.100.12');
  let state = M.release(original, releaseRequest(block, { mode: 'exception' })).state;
  assert.equal(state.exceptions.length, 1);
  const exception = state.exceptions[0];
  state = M.advance(state, 180);
  assert.equal(M.containments(state).find(b => b.id === block.id).revision, 'demo-011');
  assert.equal(M.containments(state).find(b => b.id === block.id).status, 'exception');
  assert.equal(M.events(state).filter(e => e.remoteIp === block.ip).length, 2);
  const request = { exceptionId: exception.id, confirmed: true, reason: 'Exceção revisada pelo operador' };
  assert.equal(M.removeException(state, { ...request, confirmed: false }).state, state);
  assert.equal(M.removeException(state, { ...request, reason: '' }).state, state);
  const removed = M.removeException(state, request);
  assert.equal(removed.status, 'exception_removed');
  assert.equal(removed.state.exceptions.length, 0);
  assert.equal(M.containments(removed.state).find(b => b.id === block.id).status, 'active');
  assert.equal(removed.state.audit.length, 2);
  assert.equal(removed.state.audit[0], exception);
  assert.equal(removed.record.exceptionId, exception.id);
  assert.equal(removed.record.simulated, true);
  assert.ok(Object.isFrozen(removed.record));
  const duplicate = M.removeException(removed.state, request);
  assert.equal(duplicate.status, 'exception_not_found');
  assert.equal(duplicate.state, removed.state);
});

test('an exact exception cannot suppress another action, interface, or IP version', () => {
  const initial = M.advance(M.createState(), 50);
  const block = M.containments(initial).find(b => b.ip === '2001:db8:2::7' && b.action === 'block_destination' && b.iface === 'WAN');
  const state = M.release(initial, releaseRequest(block, { mode: 'exception' })).state;
  const blocks = M.containments(state);
  assert.equal(blocks.find(b => b.id === block.id).status, 'exception');
  assert.equal(blocks.find(b => b.ip === block.ip && b.action === 'block_source' && b.iface === 'WAN').status, 'active');
  assert.equal(blocks.find(b => b.ip === block.ip && b.action === 'block_destination' && b.iface === 'LAN').status, 'active');
  assert.ok(blocks.filter(b => b.action === 'quarantine_host').every(b => b.status === 'active'));
  assert.equal(M.summary(state).plans, M.summary(initial).plans - 1);
  assert.equal(M.createState().exceptions.length, 0, 'restart discards demo-only exceptions');
});

test('dashboard selector references and offline scripts match the delivered page', () => {
  const html = readFileSync(new URL('../dashboard/index.html', import.meta.url), 'utf8');
  const code = readFileSync(new URL('../dashboard/dashboard.js', import.meta.url), 'utf8');
  const ids = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map(m => m[1]));
  for (const [, id] of code.matchAll(/\bel\('([^']+)'\)/g)) assert.ok(ids.has(id), 'Missing UI target: ' + id);
  assert.deepEqual([...html.matchAll(/<script\s+src="([^"]+)"\s+defer/g)].map(m => m[1]), ['model.js', 'dashboard.js']);
  assert.ok(html.includes("connect-src 'none'"));
  assert.ok(html.includes('Demonstração · dados sintéticos'));
  assert.ok(html.includes('ARTEX') && html.includes('não conectado'));
  assert.match(html, /<dialog id="releaseDialog"/);
  assert.ok(html.includes('Temporária · 15 minutos simulados') && html.includes('Exceção até remoção manual'));
  assert.ok(html.includes('Motivo obrigatório') && html.includes('Nenhuma regra real do firewall será removida'));
  assert.match(code, /node\('button', 'Desbloquear', 'release-button'\)/);
  assert.match(code, /releaseButton\.type = 'button'/);
  assert.match(code, /expectedRevision: request\.expectedRevision/);
  assert.match(code, /releaseDialog'\)\.addEventListener\('cancel'/);
  assert.doesNotMatch(code, /\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML|\bfetch\s*\(|\bWebSocket\b/);
});
