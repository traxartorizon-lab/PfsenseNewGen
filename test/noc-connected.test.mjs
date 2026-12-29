import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createConnectedController, parseSnapshot, startConnectedPage, buildNOCOverview } from '../dashboard/connected.js';

const at = '2026-12-08T12:00:00Z';
function snapshot(patch = {}) {
  return { mode: 'synthetic_lab', sequence: 1, generatedAt: at, healthy: true,
    blocks: [{ id: 'block-1', revision: 1, action: 'block_source', alias: 'AI_BLOCK_SRC', ip: '203.0.113.9', interface: 'wan',
      risk: 'high', observedAt: at, expiresAt: '2026-12-08T13:00:00Z', status: 'blocked', reason: 'Sinal sintético' }],
    exceptions: [], audit: [], ...patch };
}
const response = (value, status = 200) => new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json' } });
const read = value => response({ ok: true, snapshot: value });
const request = patch => ({ action: 'release_temporary', blockId: 'block-1', expectedRevision: 1, minutes: 15, reason: 'Tráfego verificado', ...patch });
const deferred = () => { let resolve; const promise = new Promise(r => { resolve = r; }); return { promise, resolve }; };
const settle = () => new Promise(resolve => setImmediate(resolve));

test('NOC overview distinguishes source from destination, keeps newest evidence and never invents LAN assets', () => {
  const base = snapshot().blocks[0];
  const view = buildNOCOverview(parseSnapshot(snapshot({blocks:[
    {...base,id:'new',observedAt:'2026-12-08T12:01:00Z',status:'released',originInterface:'hn0'},
    {...base,id:'old',status:'expired'},
    {...base,id:'destination',action:'block_destination',ip:'203.0.113.40'},
    {...base,id:'unknown',ip:'203.0.113.11',status:'future_status'}
  ]})));
  assert.equal(view.sourceCount,2);assert.equal(view.origins[0].id,'new');
  assert.equal(view.origins.some(b=>b.action==='block_destination'),false);
  assert.equal(view.blocked,1);assert.equal(view.released,1);assert.equal(view.assets,0);
  assert.deepEqual(view.interfaces,['hn0','wan']);
  assert.equal(buildNOCOverview(null).origins.length,0);
});

test('network metadata stays bounded and does not imply exfiltration or endpoint compromise',()=>{
 const sensor={state:'sensor_ready',epoch:1,lastMetadata:at,flows:[{interface:'lan',assetId:'dhcp-A',bindingId:'lease-A',natTranslation:'not_observed',flow:{id:'42',sourceIp:'192.168.10.20',destinationIp:'203.0.113.40',protocol:'TCP',observedAt:at,bytesToServer:10000,bytesToClient:100,packetsToServer:3,packetsToClient:2}}]};
 const result=parseSnapshot(snapshot({sensor}));assert.equal(result.sensor.flows[0].nat,'not_observed');assert.equal(result.sensor.flows[0].sent,10000);
 assert.throws(()=>parseSnapshot(snapshot({sensor:{...sensor,flows:Array(33).fill(sensor.flows[0])}})),/invalid_snapshot/);
 assert.throws(()=>parseSnapshot(snapshot({sensor:{...sensor,flows:[{...sensor.flows[0],flow:{...sensor.flows[0].flow,bytesToServer:Number.MAX_SAFE_INTEGER+1}}]}})),/invalid_snapshot/);
});

test('snapshot rejects oversized, malformed and duplicate records while preserving unknown status as unknown', () => {
  assert.equal(parseSnapshot(snapshot()).blocks[0].status, 'blocked');
  assert.equal(parseSnapshot(snapshot({ mode: 'defense' })).mode, 'defense');
  assert.deepEqual(parseSnapshot(snapshot({ notices: ['local_defense','collector_unavailable'] })).notices, ['local_defense','collector_unavailable']);
  assert.equal(parseSnapshot(snapshot({ blocks: [{ ...snapshot().blocks[0], status: 'new_server_state' }] })).blocks[0].status, 'new_server_state');
  for (const value of [snapshot({ blocks: Array(129).fill(snapshot().blocks[0]) }), snapshot({ exceptions: Array(129).fill({}) }),
    snapshot({ audit: Array(257).fill({}) }), snapshot({ sequence: Number.MAX_SAFE_INTEGER + 1 }), snapshot({ healthy: 'true' }),
    snapshot({ mode: 'production' }), snapshot({ generatedAt: 'tomorrow' }), snapshot({ blocks: [...snapshot().blocks, ...snapshot().blocks] })]) {
    assert.throws(() => parseSnapshot(value), /invalid_snapshot/);
  }
});

test('sensor outage is explicit while confirmed operator recovery stays available', async () => {
  const { nodes, controller } = pageFixture(snapshot({ mode:'defense', notices:['local_defense','collector_unavailable'] }));
  await settle();
  assert.equal(nodes.modeLabel.textContent,'Defesa local');
  assert.match(nodes.sourceStatus.textContent,/Coleta não confirmada/);
  assert.equal(controller.writable(),true);
  assert.throws(()=>parseSnapshot(snapshot({ notices:[{id:'injected'}] })),/invalid_snapshot/);
  assert.throws(()=>parseSnapshot(snapshot({ notices:Array(17).fill('collector_ready') })),/invalid_snapshot/);
});

test('overload reports partial coverage without disabling confirmed recovery or claiming an unavailable source is active', async () => {
  const overloaded = pageFixture(snapshot({ mode:'defense', notices:['local_defense','collector_ready','collector_overloaded'] }));
  await settle();
  assert.match(overloaded.nodes.sourceStatus.textContent,/cobertura parcial/);
  assert.equal(overloaded.controller.writable(),true);
  const unavailable = pageFixture(snapshot({ mode:'defense', notices:['local_defense','collector_overloaded'] }));
  await settle();
  assert.match(unavailable.nodes.sourceStatus.textContent,/Coleta não confirmada/);
});

test('observed interface is separate from global mitigation scope and older snapshots remain readable', async () => {
  const data=snapshot({ mode:'defense', blocks:[{...snapshot().blocks[0],interface:'global',originInterface:'hn0'}] });
  const {nodes}=pageFixture(data); await settle();
  const cell=nodes.blocksBody.children[0].children[1];
  assert.equal(cell.children[0].textContent,'Origem: hn0');
  assert.match(cell.children[1].textContent,/Global · todas as interfaces/);
  assert.equal(parseSnapshot(snapshot()).blocks[0].originInterface,'');
  assert.throws(()=>parseSnapshot(snapshot({blocks:[{...data.blocks[0],originInterface:'x'.repeat(33)}]})),/invalid_snapshot/);
});

test('read-only, unhealthy, regressed and stale states cannot send a command', async () => {
  let clock = 0, current = snapshot(), calls = 0;
  const controller = createConnectedController({ now: () => clock, canWrite: true, csrf: 'token', fetchFn: async () => { calls++; return read(current); } });
  assert.equal(controller.writable(), false);
  await controller.refresh(); assert.equal(controller.writable(), true);
  clock = 10001; assert.equal(controller.writable(), false);
  assert.deepEqual(await controller.submit(request()), { ok: false, error: 'unsafe' }); assert.equal(calls, 1);
  current = snapshot({ generatedAt: '2026-12-08T12:00:12Z', healthy: false });
  await controller.refresh(); assert.equal(controller.writable(), false);
  current = snapshot({ generatedAt: '2026-12-08T12:00:13Z', sequence: 2 });
  await controller.refresh(); assert.equal(controller.writable(), true);
  current = snapshot({ generatedAt: '2026-12-08T12:00:12Z' });
  await controller.refresh(); assert.equal(controller.writable(), false); assert.equal(controller.state.snapshot.sequence, 2);
  current = snapshot({ generatedAt: '2026-12-08T12:00:14Z', sequence: 2 });
  await controller.refresh(); assert.equal(controller.writable(), true);
  const readonly = createConnectedController({ csrf: 'token', fetchFn: async () => read(snapshot()) });
  await readonly.refresh(); assert.equal(readonly.writable(), false);
  assert.deepEqual(await readonly.submit(request()), { ok: false, error: 'unsafe' });
});

test('failed reads retain last rows, become stale after ten seconds, and frozen snapshot timestamps do not renew freshness', async () => {
  let clock = 0, failReads = false;
  const controller = createConnectedController({ canWrite: true, csrf: 'token', now: () => clock,
    fetchFn: async () => { if (failReads) throw new Error('offline'); return read(snapshot()); } });
  await controller.refresh(); const accepted = controller.state.snapshot;
  failReads = true; clock = 9000; await controller.refresh();
  assert.equal(controller.state.snapshot, accepted); assert.equal(controller.writable(), true);
  clock = 10001; assert.equal(controller.writable(), false);
  failReads = false; await controller.refresh(); assert.equal(controller.writable(), false, 'replayed unchanged snapshot cannot keep writes enabled');
});

test('refresh polling coalesces overlapping reads and recovers even from synchronous network failure', async () => {
  const gate = deferred(); let calls = 0;
  const controller = createConnectedController({ fetchFn: () => { calls++; return gate.promise; } });
  const one = controller.refresh(), two = controller.refresh(); await settle(); assert.equal(calls, 1);
  gate.resolve(read(snapshot())); await Promise.all([one, two]);
  let fail = true;
  const recovery = createConnectedController({ fetchFn: () => { if (fail) throw new Error('offline'); return Promise.resolve(read(snapshot())); } });
  assert.equal(await recovery.refresh(), false); fail = false; assert.equal(await recovery.refresh(), true);
});

test('release waits for backend snapshot, prevents duplicate POST, and uses only fixed same-origin fields', async () => {
  const post = deferred(), confirm = deferred(), calls = []; let gets = 0;
  const controller = createConnectedController({ now: () => 0, canWrite: true, csrf: 'csrf<&', requestId: () => 'request-1',
    fetchFn: async (path, options) => {
      calls.push({ path, options });
      if (options.method === 'POST') return post.promise;
      return ++gets === 1 ? read(snapshot()) : confirm.promise;
    } });
  await controller.refresh();
  const sending = controller.submit(request({ actor: 'injected', mode: 'unsafe', path: '/elsewhere' }));
  await settle(); assert.equal(controller.state.snapshot.blocks[0].status, 'blocked'); assert.equal(controller.writable(), false);
  assert.deepEqual(await controller.submit(request()), { ok: false, error: 'duplicate' });
  post.resolve(response({ ok: true })); await settle();
  assert.equal(controller.state.snapshot.blocks[0].status, 'blocked', 'POST acceptance alone must not remove a block');
  confirm.resolve(read(snapshot({ sequence: 2, generatedAt: '2026-12-08T12:00:01Z', blocks: [{ ...snapshot().blocks[0], status: 'released' }] })));
  assert.deepEqual(await sending, { ok: true }); assert.equal(controller.state.snapshot.blocks[0].status, 'released');
  const sent = calls.find(c => c.options.method === 'POST'), form = new URLSearchParams(sent.options.body);
  assert.equal(sent.path, '/artex_noc_api.php'); assert.equal(sent.options.credentials, 'same-origin'); assert.equal(sent.options.cache, 'no-store');
  assert.ok(calls.every(c => c.options.headers['X-Requested-With'] === 'XMLHttpRequest'), 'polling must preserve native session expiry');
  assert.deepEqual([...form.keys()].sort(), ['__csrf_magic', 'payload']); assert.equal(form.get('__csrf_magic'), 'csrf<&');
  assert.deepEqual(JSON.parse(form.get('payload')), { action: 'release_temporary', blockId: 'block-1', expectedRevision: 1,
    reason: 'Tráfego verificado', requestId: 'request-1', minutes: 15 });
});

test('session expiry and oversized responses suspend writes immediately while preserving accepted rows', async () => {
  for (const rejected of [() => response({ ok: false, error: 'forbidden' }, 401),
    () => response({ ok: true, snapshot: snapshot(), padding: 'x'.repeat(1048576) })]) {
    let calls = 0;
    const controller = createConnectedController({ canWrite: true, csrf: 'token', now: () => 0,
      fetchFn: async () => ++calls === 1 ? read(snapshot()) : rejected() });
    await controller.refresh(); const accepted = controller.state.snapshot;
    assert.equal(controller.writable(), true); assert.equal(await controller.refresh(), false);
    assert.equal(controller.writable(), false); assert.equal(controller.state.snapshot, accepted);
  }
});

test('successful POST with unchanged or unreadable backend stays unconfirmed without optimistic changes', async () => {
  for (const failedConfirmation of [false, true]) {
    let gets = 0;
    const controller = createConnectedController({ canWrite: true, csrf: 'token', requestId: () => 'request-1', now: () => 0,
      fetchFn: async (_path, options) => {
        if (options.method === 'POST') return response({ ok: true });
        if (++gets > 1 && failedConfirmation) throw new Error('offline');
        return read(snapshot());
      } });
    await controller.refresh();
    assert.deepEqual(await controller.submit(request()), { ok: false, error: 'unconfirmed' });
    assert.equal(controller.state.snapshot.blocks[0].status, 'blocked');
  }
});

test('validation rejects stale revisions, unknown states and invalid reasons without POST; server 409 refreshes the block', async () => {
  let postCount = 0, gets = 0;
  const controller = createConnectedController({ canWrite: true, csrf: 'token', requestId: () => 'request-1', now: () => 0,
    fetchFn: async (_path, options) => {
      if (options.method === 'POST') { postCount++; return response({ ok: false, error: 'stale_revision' }, 409); }
      return read(snapshot({ blocks: [{ ...snapshot().blocks[0], revision: ++gets }] }));
    } });
  await controller.refresh();
  for (const patch of [{ expectedRevision: 0 }, { reason: '' }, { reason: 'ab' }, { reason: 'a'.repeat(161) }, { reason: 'line\nbreak' }, { minutes: 7 }]) {
    assert.equal((await controller.submit(request(patch))).ok, false);
  }
  assert.equal(postCount, 0);
  assert.deepEqual(await controller.submit(request()), { ok: false, error: 'stale_revision' });
  assert.equal(postCount, 1); assert.equal(controller.state.snapshot.blocks[0].revision, 2);
  const unknown = createConnectedController({ canWrite: true, csrf: 'token', fetchFn: async () => read(snapshot({ blocks: [{ ...snapshot().blocks[0], status: 'unknown' }] })) });
  await unknown.refresh(); assert.deepEqual(await unknown.submit(request()), { ok: false, error: 'invalid_state' });
});

test('permanent exception and removal preserve exact scope and revision without temporary minutes', async () => {
  const exception = { id: 'exception-1', blockId: 'block-1', action: 'block_source', ip: '203.0.113.9', interface: 'wan', reason: 'Verificado', operator: 'admin', createdAt: at };
  let current = snapshot(), commands = [];
  const controller = createConnectedController({ canWrite: true, csrf: 'token', requestId: () => 'request-1', now: () => 0,
    fetchFn: async (_path, options) => {
      if (options.method === 'POST') {
        const command = JSON.parse(new URLSearchParams(options.body).get('payload')); commands.push(command);
        current = snapshot({ sequence: current.sequence + 1, exceptions: command.action === 'add_exception' ? [exception] : [],
          blocks: [{ ...snapshot().blocks[0], status: command.action === 'add_exception' ? 'exception' : 'blocked' }] });
        return response({ ok: true });
      }
      return read(current);
    } });
  await controller.refresh();
  assert.deepEqual(await controller.submit(request({ action: 'add_exception' })), { ok: true });
  assert.equal(Object.hasOwn(commands[0], 'minutes'), false);
  assert.deepEqual(await controller.submit(request({ action: 'remove_exception', exceptionId: exception.id })), { ok: true });
  assert.equal(commands[1].exceptionId, exception.id); assert.equal(commands[1].expectedRevision, 1);
  assert.equal(Object.hasOwn(commands[1], 'minutes'), false);
});

// Minimal DOM surface runs the real view and event handlers without browser/network dependencies.
class Element {
  constructor(tag = 'div') { this.tagName = tag; this.children = []; this.dataset = {}; this.listeners = {}; this.disabled = false; this.hidden = false; this.value = ''; this.classList = { toggle() {} }; }
  set innerHTML(_) { throw new Error('unsafe_html_sink'); }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  addEventListener(name, listener) { (this.listeners[name] ??= []).push(listener); }
  async fire(name, target = this) { for (const listener of this.listeners[name] ?? []) await listener({ target, preventDefault() {} }); }
  closest() { return this.tagName === 'button' ? this : null; }
  showModal() { this.open = true; }
  close() { this.open = false; }
  focus() {}
}
function pageFixture(payload) {
  const html = readFileSync(new URL('../dashboard/connected.html', import.meta.url), 'utf8');
  const nodes = Object.fromEntries([...html.matchAll(/<([a-z]+)[^>]*\bid="([^"]+)"/g)].map(([, tag, id]) => [id, new Element(tag)]));
  const meta = { 'artex-can-write': '1', 'artex-csrf': 'csrf', 'artex-operator': '<img src=x onerror=alert(1)>' };
  function all() { const result = []; const visit = n => { result.push(n); for (const c of n.children) visit(c); }; for (const n of Object.values(nodes)) visit(n); return result; }
  const doc = { getElementById: id => nodes[id], createElement: tag => new Element(tag), querySelector: selector => ({ content: meta[selector.match(/"([^"]+)"/)[1]] }),
    querySelectorAll: selector => all().filter(n => Object.hasOwn(n.dataset, selector === '[data-kind]' ? 'kind' : 'expires')) };
  const calls = [];
  const env = { performance: { now: () => 0 }, crypto: { randomUUID: () => 'request-1' }, setInterval: () => 1, clearInterval() {}, addEventListener() {},
    fetch: async (path, options) => { calls.push({ path, options }); return read(payload); } };
  const controller = startConnectedPage(doc, env);
  return { nodes, doc, calls, controller };
}

test('LAN alerts stay separate from confirmed firewall actions', async () => {
  const {nodes} = pageFixture(snapshot({mode:'defense', blocks:[], lanWatch:{interfaces:1, alerts:[{ip:'192.0.2.11',interface:'lan',port:445,at}]}}));
  await settle();
  assert.match(nodes.lanAlerts.children[0].textContent,/192\.0\.2\.11 → TCP\/445/);
  assert.equal(String(nodes.activeCount.textContent),'0');
});

test('confirmed measures separate current source, destination and isolation actions', async () => {
  const data = snapshot();
  const base = data.blocks[0];
  data.blocks.push({...base,id:'out',action:'block_destination'}, {...base,id:'lan',action:'quarantine_host'},
    {...base,id:'old',status:'expired'}, {...base,id:'wait',status:'pending'});
  const {nodes} = pageFixture(data);
  await settle();
  assert.equal(String(nodes.overviewBlocked.textContent), '3');
  assert.equal(nodes.overviewMeasures.textContent, 'Origem (1) · Destino / envio (1) · Isolamento (1)');
});

test('filtered release keeps the selected IP when the filter changes', async () => {
  const data = snapshot();
  data.blocks.push({ ...data.blocks[0], id: 'block-2', ip: '203.0.113.222' });
  const { nodes, calls } = pageFixture(data);
  await settle();
  nodes.blockIP.value = '113.222';
  await nodes.blockIP.fire('input');
  const button = nodes.blocksBody.children[0].children[5].children[0];
  assert.equal(button.dataset.id, 'block-2');
  await nodes.blocksBody.fire('click', button);
  assert.equal(nodes.commandDialog.open, true);
  nodes.blockIP.value = '';
  await nodes.blockIP.fire('input');
  assert.match(nodes.dialogScope.textContent, /203\.0\.113\.222/);
  await nodes.cancelCommand.fire('click');
  assert.equal(calls.some(c => c.options.method === 'POST'), false);
});

test('NOC filters keep global counts and issue no requests', async () => {
  const data = snapshot();
  data.blocks.push({ ...data.blocks[0], id: 'block-2', ip: '203.0.113.222', status: 'released' });
  const { nodes, calls } = pageFixture(data);
  await settle();
  const count = calls.length;
  nodes.blockIP.value = '113.222';
  await nodes.blockIP.fire('input');
  assert.equal(nodes.visibleBlocks.textContent, '1 de 2');
  nodes.onlyBlocked.checked = true;
  await nodes.onlyBlocked.fire('change');
  assert.equal(nodes.blocksBody.children.length, 0);
  assert.equal(nodes.blocksEmpty.hidden, false);
  nodes.blockIP.value = '';
  await nodes.blockIP.fire('input');
  assert.equal(nodes.blocksBody.children.length, 1);
  assert.equal(String(nodes.releasedCount.textContent), '1');
  assert.equal(calls.length, count);
});

test('dialog cancellation sends no command; hostile server text stays text and unknown status never appears blocked', async () => {
  const attack = '<img src=x onerror=alert(1)>', data = snapshot({ blocks: [{ ...snapshot().blocks[0], reason: attack },
    { ...snapshot().blocks[0], id: 'block-2', ip: '203.0.113.10', status: 'future_status' }] });
  const { nodes, doc, calls } = pageFixture(data);
  assert.equal(nodes.modeLabel.textContent, 'Sincronizando');
  await settle();
  assert.equal(nodes.operatorLabel.textContent, attack);
  const rows = nodes.blocksBody.children;
  assert.equal(rows[0].children[4].children[1].textContent, attack);
  assert.equal(rows[1].children[4].children[0].textContent, 'Estado desconhecido');
  assert.equal(rows[1].children[5].children[0].disabled, true);
  const release = doc.querySelectorAll('[data-kind]').find(b => b.dataset.id === 'block-1');
  await nodes.blocksBody.fire('click', release); assert.equal(nodes.commandDialog.open, true);
  await nodes.cancelCommand.fire('click'); assert.equal(nodes.commandDialog.open, false);
  assert.equal(calls.filter(c => c.options.method === 'POST').length, 0);
  await nodes.blocksBody.fire('click', release); await nodes.commandDialog.fire('cancel');
  assert.equal(calls.filter(c => c.options.method === 'POST').length, 0);
});
