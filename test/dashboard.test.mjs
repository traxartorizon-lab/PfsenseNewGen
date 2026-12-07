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

test('dashboard selector references and offline scripts match the delivered page', () => {
  const html = readFileSync(new URL('../dashboard/index.html', import.meta.url), 'utf8');
  const code = readFileSync(new URL('../dashboard/dashboard.js', import.meta.url), 'utf8');
  const ids = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map(m => m[1]));
  for (const [, id] of code.matchAll(/\bel\('([^']+)'\)/g)) assert.ok(ids.has(id), 'Missing UI target: ' + id);
  assert.deepEqual([...html.matchAll(/<script\s+src="([^"]+)"\s+defer/g)].map(m => m[1]), ['model.js', 'dashboard.js']);
  assert.ok(html.includes("connect-src 'none'"));
  assert.ok(html.includes('Demonstração · dados sintéticos'));
  assert.ok(html.includes('ARTEX') && html.includes('não conectado'));
  assert.doesNotMatch(code, /\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML|\bfetch\s*\(|\bWebSocket\b/);
});
