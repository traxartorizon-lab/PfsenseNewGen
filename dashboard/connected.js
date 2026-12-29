const ENDPOINT = '/artex_noc_api.php';
const MAX_RESPONSE_BYTES = 1048576;
const STALE_MS = 10000;
const ACTIONS = Object.freeze({ block_source: 'Origem', block_destination: 'Destino / envio', quarantine_host: 'Isolamento' });
const STATES = Object.freeze({ blocked: 'Bloqueado', released: 'Liberado temporariamente', exception: 'Exceção permanente', expired: 'Expirado', pending: 'Pendente', failed: 'Falha' });
const COMMANDS = Object.freeze({ release_temporary: 'Liberação temporária', add_exception: 'Criar exceção', remove_exception: 'Remover exceção' });
const ERRORS = Object.freeze({
  forbidden: 'Sessão sem permissão ou token inválido. Atualize a página e autentique-se novamente.',
  stale_revision: 'O bloqueio mudou. Confira o estado atualizado e abra uma nova confirmação.',
  unavailable: 'Backend indisponível. Confira o estado antes de tentar novamente.',
  backend_failed: 'O backend não confirmou a alteração. Confira o estado atual.',
  persistence_failed: 'O servidor não confirmou a persistência. Confira o estado atual.',
  replay: 'Esta solicitação já foi processada. Confira o estado atual.',
  not_found: 'O registro não está mais disponível. Confira a lista atualizada.',
  invalid_command: 'Comando inválido. Confira os campos e o escopo.',
  invalid_state: 'O estado atual não permite esta operação.',
  capacity: 'O servidor atingiu o limite de registros.',
  clock_regression: 'O relógio do servidor regrediu. Comandos suspensos.',
  stale_observation: 'A observação do servidor está desatualizada.',
  invalid_observation: 'O servidor recebeu uma observação inválida.',
  unconfirmed: 'Solicitação recebida, mas a alteração ainda não foi confirmada pelo estado do backend.',
  unsafe: 'Comandos suspensos: atualize o estado saudável e confira seus privilégios.',
  duplicate: 'Há um comando em andamento. Aguarde a confirmação.',
  invalid_reason: 'Informe um motivo de 3 a 160 caracteres, em uma única linha.',
  invalid_snapshot: 'O servidor retornou um estado inválido ou acima do limite.',
});

function fail(code) { throw Object.assign(new Error(code), { code }); }
function record(value) { if (!value || typeof value !== 'object' || Array.isArray(value)) fail('invalid_snapshot'); return value; }
function textField(value, max = 160, empty = false) {
  if (typeof value !== 'string' || value.length > max || (!empty && !value.length)) fail('invalid_snapshot');
  return value;
}
function timestamp(value, optional = false) {
  if (optional && (value === '' || value === null || value === undefined)) return '';
  textField(value, 64);
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)$/.test(value) || !Number.isFinite(Date.parse(value))) fail('invalid_snapshot');
  return value;
}
function boundedRows(rows, maximum, mapper) {
  if (!Array.isArray(rows) || rows.length > maximum) fail('invalid_snapshot');
  const seen = new Set();
  return Object.freeze(rows.map(item => {
    const row = Object.freeze(mapper(record(item)));
    if (seen.has(row.id)) fail('invalid_snapshot');
    seen.add(row.id);
    return row;
  }));
}
function boundedNotices(value) {
  if (!Array.isArray(value) || value.length > 16) fail('invalid_snapshot');
  const notices = value.map(n => textField(n, 128));
  if (new Set(notices).size !== notices.length) fail('invalid_snapshot');
  return Object.freeze(notices);
}

// Only whitelisted, bounded fields reach the view. Unknown statuses remain unknown.
export function parseSnapshot(value) {
  const s = record(value);
  if (!['synthetic_lab', 'defense'].includes(s.mode) || typeof s.healthy !== 'boolean' || !Number.isSafeInteger(s.sequence) || s.sequence < 0) fail('invalid_snapshot');
  return Object.freeze({ mode: s.mode, healthy: s.healthy, sequence: s.sequence, generatedAt: timestamp(s.generatedAt),
    notices: boundedNotices(s.notices ?? []),
    lanWatch: s.lanWatch == null ? null : parseLAN(s.lanWatch),
    sensor: s.sensor ? (() => { const v=record(s.sensor);if(!Number.isSafeInteger(v.epoch)||v.epoch<0||!Array.isArray(v.flows)||v.flows.length>32)fail('invalid_snapshot');return Object.freeze({state:textField(v.state,128),epoch:v.epoch,lastMetadata:timestamp(v.lastMetadata,true),flows:v.flows.map(row=>{const r=record(row),f=record(r.flow);for(const c of [f.bytesToServer,f.bytesToClient,f.packetsToServer,f.packetsToClient])if(!Number.isSafeInteger(c)||c<0)fail('invalid_snapshot');return Object.freeze({interface:textField(r.interface,32),assetId:textField(r.assetId??'',128,true),bindingId:textField(r.bindingId??'',128,true),source:textField(f.sourceIp,64),destination:textField(f.destinationIp,64),protocol:textField(f.protocol,16),sent:f.bytesToServer,received:f.bytesToClient,at:timestamp(f.observedAt),nat:textField(r.natTranslation,64)});})}); })() : null,
    usage: s.usage ? (() => { const u=record(s.usage), reserved=record(u.reserved), limits=record(u.limits); for (const v of [reserved.requests,reserved.inputTokens,reserved.outputTokens,reserved.estimatedMicrosUSD,limits.dailyRequests,limits.dailyMicrosUSD]) if (!Number.isSafeInteger(v)||v<0) fail('invalid_snapshot');return Object.freeze({requests:reserved.requests,inputTokens:reserved.inputTokens,outputTokens:reserved.outputTokens,cost:reserved.estimatedMicrosUSD,dailyRequests:limits.dailyRequests,budget:limits.dailyMicrosUSD}); })() : null,
    blocks: boundedRows(s.blocks, 128, b => {
      if (!Number.isSafeInteger(b.revision) || b.revision < 1) fail('invalid_snapshot');
      return { id: textField(b.id, 200), revision: b.revision, action: textField(b.action, 64), alias: textField(b.alias, 128, true),
        ip: textField(b.ip, 64), interface: textField(b.interface, 64), originInterface: textField(b.originInterface ?? '',32,true), risk: textField(b.risk, 64), observedAt: timestamp(b.observedAt),
        expiresAt: timestamp(b.expiresAt, true), status: textField(b.status, 64), reason: textField(b.reason ?? '', 1024, true), evidenceId:textField(b.evidenceId??'',128,true),assetId:textField(b.assetId??'',128,true),bindingId:textField(b.bindingId??'',128,true),decisionSource:textField(b.decisionSource??'',64,true) };
    }),
    exceptions: boundedRows(s.exceptions, 128, e => ({ id: textField(e.id, 200), blockId: textField(e.blockId, 200),
      action: textField(e.action, 64), ip: textField(e.ip, 64), interface: textField(e.interface, 64), reason: textField(e.reason, 1024, true),
      operator: textField(e.operator, 200), createdAt: timestamp(e.createdAt) })),
    audit: boundedRows(s.audit, 256, a => ({ id: textField(a.id, 200), at: timestamp(a.at), operator: textField(a.operator, 200),
      action: textField(a.action, 64), blockId: textField(a.blockId, 200, true), reason: textField(a.reason, 1024, true), result: textField(a.result, 200) })),
  });
}

async function responseObject(response) {
  const advertised = response.headers?.get?.('content-length');
  if (advertised && Number(advertised) > MAX_RESPONSE_BYTES) fail('invalid_snapshot');
  const body = await response.text();
  if (body.length > MAX_RESPONSE_BYTES || new TextEncoder().encode(body).length > MAX_RESPONSE_BYTES) fail('invalid_snapshot');
  try { return record(JSON.parse(body)); } catch { fail('invalid_snapshot'); }
}
function reasonText(value) {
  if (typeof value !== 'string') fail('invalid_reason');
  const reason = value.trim(), length = Array.from(reason).length;
  if (length < 3 || length > 160 || /[\u0000-\u001f\u007f]/u.test(reason)) fail('invalid_reason');
  return reason;
}
function errorCode(error) { return error?.code && Object.hasOwn(ERRORS, error.code) ? error.code : 'unavailable'; }
async function boundedFetch(fetchFn, options) {
  const abort = new AbortController(), timeout = setTimeout(() => abort.abort(), 12000);
  try {
    const response = await fetchFn(ENDPOINT, { ...options, signal: abort.signal });
    return { response, body: await responseObject(response) };
  }
  finally { clearTimeout(timeout); }
}

// Commands never edit local rows. A second GET must confirm the resulting state.
export function createConnectedController({ fetchFn = globalThis.fetch.bind(globalThis), now = () => performance.now(),
  canWrite = false, csrf = '', requestId = () => globalThis.crypto.randomUUID(), notify = () => {} } = {}) {
  const state = { snapshot: null, receivedAt: null, advancedAt: null, readError: '', regression: false, posting: false, operation: null };
  let reading = null;
  const changed = () => notify(state);
  function stale() {
    const clock = now();
    return !state.snapshot || !state.snapshot.healthy || state.regression || ['forbidden', 'invalid_snapshot'].includes(state.readError) || state.receivedAt === null ||
      clock < state.receivedAt || clock - state.receivedAt > STALE_MS || clock - state.advancedAt > STALE_MS;
  }
  function writable() { return canWrite && csrf.length > 0 && !csrf.includes('%%') && !stale() && !state.posting; }
  function serverNow() { return state.snapshot ? Date.parse(state.snapshot.generatedAt) + Math.max(0, now() - state.receivedAt) : null; }
  async function refresh() {
    if (reading) return reading;
    reading = Promise.resolve().then(async () => {
      try {
        const { response, body } = await boundedFetch(fetchFn, { method: 'GET', credentials: 'same-origin', cache: 'no-store', redirect: 'error', headers: { Accept: 'application/json', 'X-Requested-With': 'XMLHttpRequest' } });
        if (!response.ok || body.ok !== true) fail([401, 403].includes(response.status) ? 'forbidden' : 'unavailable');
        const next = parseSnapshot(body.snapshot), previous = state.snapshot;
        if (previous && (next.sequence < previous.sequence || Date.parse(next.generatedAt) < Date.parse(previous.generatedAt))) {
          state.regression = true;
          fail('clock_regression');
        }
        const clock = now();
        if (!previous || Date.parse(next.generatedAt) > Date.parse(previous.generatedAt) || next.sequence > previous.sequence) state.advancedAt = clock;
        state.snapshot = next;
        state.receivedAt = clock;
        state.readError = '';
        state.regression = false;
        return true;
      } catch (error) { state.readError = errorCode(error); return false; }
      finally { reading = null; changed(); }
    });
    return reading;
  }
  function commandFor(input) {
    if (!writable()) fail('unsafe');
    const block = state.snapshot.blocks.find(b => b.id === input.blockId);
    if (!block || block.revision !== input.expectedRevision) fail('stale_revision');
    if (!Object.hasOwn(ACTIONS, block.action) || !Object.hasOwn(STATES, block.status)) fail('invalid_state');
    const command = { action: input.action, blockId: block.id, expectedRevision: block.revision, reason: reasonText(input.reason), requestId: requestId() };
    if (input.action === 'remove_exception') {
      const exception = state.snapshot.exceptions.find(e => e.id === input.exceptionId && e.blockId === block.id && e.ip === block.ip && e.action === block.action && e.interface === block.interface);
      if (!exception) fail('stale_revision');
      command.exceptionId = exception.id;
    } else {
      if (block.status !== 'blocked') fail('invalid_state');
      if (input.action === 'release_temporary') {
        if (![15, 30, 60].includes(input.minutes)) fail('invalid_command');
        command.minutes = input.minutes;
      } else if (input.action !== 'add_exception') fail('invalid_command');
    }
    return command;
  }
  async function submit(input) {
    if (state.posting) return { ok: false, error: 'duplicate' };
    let command;
    try { command = commandFor(input); } catch (error) { return { ok: false, error: errorCode(error) }; }
    state.posting = true;
    state.operation = { ok: null, message: 'Enviando comando e aguardando confirmação do backend…' };
    changed();
    let result;
    try {
      const { response, body } = await boundedFetch(fetchFn, { method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
        headers: { Accept: 'application/json', 'X-Requested-With': 'XMLHttpRequest', 'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8' },
        body: new URLSearchParams({ __csrf_magic: csrf, payload: JSON.stringify(command) }).toString() });
      if (!response.ok || body.ok !== true) fail([401, 403].includes(response.status) ? 'forbidden' : response.status === 409 ? 'stale_revision' :
        response.status === 503 ? 'unavailable' : Object.hasOwn(ERRORS, body.error) ? body.error : 'invalid_command');
      // A GET begun before this response cannot confirm this command.
      if (reading) await reading;
      const refreshed = await refresh(), block = state.snapshot?.blocks.find(b => b.id === command.blockId);
      const confirmed = refreshed && !stale() && (command.action === 'remove_exception'
        ? !state.snapshot.exceptions.some(e => e.id === command.exceptionId)
        : block?.revision === command.expectedRevision && block.status === (command.action === 'add_exception' ? 'exception' : 'released') &&
          (command.action !== 'add_exception' || state.snapshot.exceptions.some(e => e.blockId === block.id && e.ip === block.ip && e.action === block.action && e.interface === block.interface)));
      if (!confirmed) fail('unconfirmed');
      result = { ok: true };
      state.operation = { ok: true, message: 'Alteração confirmada pelo estado do backend. Confira a tabela e a auditoria.' };
    } catch (error) {
      const code = errorCode(error);
      result = { ok: false, error: code };
      state.operation = { ok: false, message: ERRORS[code] };
      if (code !== 'unconfirmed') {
        if (reading) await reading;
        await refresh();
      }
    } finally { state.posting = false; changed(); }
    return result;
  }
  return Object.freeze({ state, stale, writable, serverNow, refresh, submit });
}

function dateLabel(value) { return value ? new Date(value).toLocaleString('pt-BR', { hour12: false }) : 'Sem prazo informado'; }
function parseLAN(value) {
  const {interfaces, alerts} = record(value);
  if (!Number.isInteger(interfaces) || interfaces < 0 || interfaces > 64 || !Array.isArray(alerts) || alerts.length > 16) fail('invalid_snapshot');
  return {interfaces, alerts: alerts.map(item => {
    const a = record(item);
    if (![22,445,3389,5985,5986].includes(a.port)) fail('invalid_snapshot');
    return {ip: textField(a.ip, 15), link: textField(a.interface, 32), port: a.port, at: timestamp(a.at)};
  })};
}
function actionLabel(value) { return Object.hasOwn(ACTIONS, value) ? ACTIONS[value] : 'Tipo desconhecido'; }
function auditLabel(value) { const labels = {observe:'Nova detecção',expire:'Expiração do bloqueio',reconcile:'Sincronização das regras'}; return Object.hasOwn(COMMANDS,value) ? COMMANDS[value] : Object.hasOwn(labels,value) ? labels[value] : value; }
function resultLabel(value) { return value === 'applied' ? 'Aplicado' : value === 'failed' ? 'Falha' : value; }
function stateLabel(value) { return Object.hasOwn(STATES, value) ? STATES[value] : 'Estado desconhecido'; }
function remaining(expiresAt, clock) {
  if (!expiresAt || clock === null) return 'Sem prazo informado';
  const seconds = Math.max(0, Math.ceil((Date.parse(expiresAt) - clock) / 1000));
  if (!seconds) return 'Prazo atingido · aguardando servidor';
  return `${Math.floor(seconds / 60)} min ${seconds % 60} s restantes`;
}

export function buildNOCOverview(snapshot) {
  const blocks = snapshot?.blocks ?? [], flows = snapshot?.sensor?.flows ?? [];
  const sources = [...blocks].filter(b => b.action === 'block_source').sort((a, b) => Date.parse(b.observedAt) - Date.parse(a.observedAt));
  const seen = new Set();
  const origins = sources.filter(b => { if (seen.has(b.ip)) return false; seen.add(b.ip); return true; }).slice(0, 4);
  const active = blocks.filter(b => b.status === 'blocked');
  const measures = Object.entries(ACTIONS).map(([action, label]) => ({
    label, count: active.filter(b => b.action === action).length
  })).filter(m => m.count);
  return { origins, measures, sourceCount: new Set(sources.map(b => b.ip)).size,
    interfaces: [...new Set(sources.map(b => b.originInterface || b.interface))].slice(0, 4),
    blocked: active.length, released: blocks.filter(b => b.status === 'released').length,
    assets: new Set(flows.filter(f => f.assetId).map(f => f.assetId)).size,
    events: [...(snapshot?.audit ?? [])].sort((a, b) => Date.parse(b.at) - Date.parse(a.at)).slice(0, 5) };
}

export function startConnectedPage(doc = globalThis.document, env = globalThis) {
  const el = id => doc.getElementById(id), meta = name => doc.querySelector(`meta[name="${name}"]`)?.content ?? '';
  const canWrite = ['1', 'true'].includes(meta('artex-can-write')), csrf = meta('artex-csrf');
  let target = null, controller;
  const make = (tag, content, className) => { const node = doc.createElement(tag); if (content !== undefined) node.textContent = content; if (className) node.className = className; return node; };
  const cell = (row, value, secondary, className) => {
    const td = make('td', undefined, className);
    td.append(make('span', value));
    if (secondary !== undefined) td.append(make('span', secondary, 'cell-secondary'));
    row.append(td); return td;
  };
  function buttonCell(row, text, id, kind, enabled) {
    const td = make('td'), button = make('button', text, 'release-button connected-action');
    button.type = 'button'; button.disabled = !enabled; button.dataset.id = id; button.dataset.kind = kind;
    button.title = enabled ? text : canWrite ? 'É necessário um estado saudável, atual e compatível.' : 'Seu usuário possui acesso somente para leitura.';
    td.append(button); row.append(td);
  }
  function linkedBlock(exception) {
    return controller.state.snapshot?.blocks.find(b => b.id === exception.blockId && b.action === exception.action && b.ip === exception.ip && b.interface === exception.interface && Object.hasOwn(STATES, b.status) && Object.hasOwn(ACTIONS, b.action));
  }
  function selectionCurrent() {
    if (!target || !controller.writable()) return false;
    const block = controller.state.snapshot.blocks.find(b => b.id === target.blockId);
    return !!block && block.revision === target.expectedRevision && (target.action === 'remove_exception'
      ? controller.state.snapshot.exceptions.some(e => e.id === target.exceptionId && linkedBlock(e)?.id === block.id)
      : block.status === 'blocked' && Object.hasOwn(ACTIONS, block.action));
  }
  function updateStatus() {
    const { snapshot, readError, posting, operation } = controller.state, stale = controller.stale();
    el('connectionLabel').textContent = !snapshot ? 'Aguardando backend' : stale ? 'Estado desatualizado ou backend indisponível' : readError ? 'Falha de consulta · última leitura ainda recente' : 'Estado saudável recebido do backend';
    el('lastUpdate').textContent = snapshot ? `Última atualização do servidor: ${dateLabel(snapshot.generatedAt)} · sequência ${snapshot.sequence}` : 'Última atualização: aguardando';
    el('connectionDot').classList.toggle('muted-dot', stale);
    el('staleWarning').hidden = !stale;
    el('staleWarning').textContent = controller.state.regression ? 'Horário ou sequência do servidor regrediu. Comandos suspensos até receber um estado consistente.' :
      readError === 'forbidden' ? 'Sessão expirada ou sem permissão. Comandos suspensos; autentique-se novamente pelo pfSense.' :
      readError === 'invalid_snapshot' ? 'O servidor retornou um estado inválido ou acima do limite. Comandos suspensos até uma leitura válida.' :
      snapshot && !snapshot.healthy ? 'Backend sem confirmação saudável. Os últimos registros permanecem visíveis e os comandos estão suspensos.' :
      'Estado indisponível ou sem atualização há mais de 10 segundos. Comandos suspensos; os últimos registros permanecem visíveis.';
    el('permissionLabel').textContent = canWrite ? 'Operador com permissão de alteração · confirmação e motivo obrigatórios.' : 'Acesso somente para leitura · alterações exigem privilégio administrativo.';
    el('refreshButton').disabled = posting;
    for (const button of doc.querySelectorAll('[data-kind]')) {
      const block = button.dataset.kind === 'release' ? snapshot?.blocks.find(b => b.id === button.dataset.id) : linkedBlock(snapshot?.exceptions.find(e => e.id === button.dataset.id) ?? {});
      button.disabled = !controller.writable() || !block || (button.dataset.kind === 'release' && (block.status !== 'blocked' || !Object.hasOwn(ACTIONS, block.action)));
    }
    for (const label of doc.querySelectorAll('[data-expires]')) label.textContent = remaining(label.dataset.expires, controller.serverNow());
    if (operation) el('operationStatus').textContent = operation.message;
    el('confirmCommand').disabled = posting || !selectionCurrent();
    el('cancelCommand').disabled = posting;
    el('commandReason').disabled = posting;
    el('releaseMode').disabled = posting;
    el('releaseMinutes').disabled = posting;
    if (target && !posting && !selectionCurrent()) el('dialogError').textContent = 'O estado ou os privilégios mudaram. Cancele e confira a lista antes de confirmar novamente.';
  }
  function render() {
    const snapshot = controller.state.snapshot;
    if (el('lanStatus')) {
      const lan = snapshot?.lanWatch;
      el('lanStatus').textContent = !lan?.interfaces ? 'Coleta LAN indisponível' :
        controller.stale() ? 'Última leitura recebida' : 'Registros do PF · IPv4';
      const list = el('lanAlerts');
      if (list.dataset.last !== JSON.stringify(lan ?? null)) {
        list.dataset.last = JSON.stringify(lan ?? null);
        list.replaceChildren(...(lan?.alerts ?? []).map(a => make('p', `${dateLabel(a.at)} · ${a.link} · ${a.ip} → TCP/${a.port} · Investigar origem`)));
        if (!lan?.alerts.length) list.textContent = lan?.interfaces ? 'Nenhum alerta nos últimos 15 minutos de coleta. Somente conexões negadas e registradas são visíveis.' : 'Sem dados recentes da LAN.';
      }
    }
    if (el('overviewSources')) {
      const view = buildNOCOverview(snapshot);
      el('overviewSources').replaceChildren(...view.origins.map(origin => {
        const node = make('div', undefined, 'noc-origin');
        node.append(make('strong', origin.ip, 'mono'), make('small', `${origin.originInterface || origin.interface} · ${stateLabel(origin.status)}`));
        return node;
      }));
      if (!view.origins.length) el('overviewSources').append(make('p', snapshot ? 'Nenhuma origem registrada.' : 'Aguardando dados do servidor.'));
      el('overviewSourceCount').textContent = snapshot ? `${view.sourceCount} ${view.sourceCount === 1 ? 'origem' : 'origens'}` : 'Aguardando';
      el('overviewInterfaces').textContent = view.interfaces.length ? view.interfaces.join(' · ') : snapshot ? 'Sem origem observada' : 'Aguardando interfaces';
      el('overviewBlocked').textContent = snapshot ? view.blocked : '—';
      const breakdown = el('overviewMeasures');
      breakdown.hidden = !view.measures.length;
      breakdown.textContent = view.measures.map(m => `${m.label} (${m.count})`).join(' · ');
      el('overviewReleased').textContent = snapshot ? view.released : '—';
      el('overviewAssets').textContent = view.assets ? `${view.assets} ativos LAN com vínculo confirmado.` : 'Ativos LAN: sem telemetria confirmada.';
      el('overviewTimeline').replaceChildren(...view.events.map(event => {
        const node = make('li', undefined, 'noc-event');
        node.append(make('small', dateLabel(event.at)), make('strong', auditLabel(event.action)), make('span', `${event.operator} · ${resultLabel(event.result)}`));
        return node;
      }));
      if (!view.events.length) el('overviewTimeline').append(make('li', snapshot ? 'Nenhum evento registrado.' : 'Aguardando eventos.'));
    }
    if (el('modeLabel')) el('modeLabel').textContent = snapshot ? snapshot.mode === 'defense' ? 'Defesa local' : 'Laboratório: eventos sintéticos' : 'Sincronizando';
    if (el('sourceStatus')) el('sourceStatus').textContent = !snapshot ? 'Aguardando estado da coleta.' : snapshot.mode !== 'defense' ? 'Evidências sintéticas; sem sensor de produção.' : !snapshot.notices.includes('collector_ready') ? 'Coleta não confirmada; liberações confirmadas pelo firewall continuam disponíveis.' : snapshot.notices.includes('collector_overloaded') ? 'Sobrecarga na coleta; cobertura parcial. Confira os bloqueios e as exceções.' : 'Coleta local ativa.';
    if(el('sensorStatus'))el('sensorStatus').textContent=snapshot?.sensor ? `Sensor: ${snapshot.sensor.state} · Últimos metadados: ${dateLabel(snapshot.sensor.lastMetadata)} · Suspeita baseada na rede; sem comprovação de comprometimento interno.` : 'Sensor de rede desabilitado ou ainda não validado.';
    if(el('sensorFlowsBody')){el('sensorFlowsBody').replaceChildren();for(const f of snapshot?.sensor?.flows??[]){const row=make('tr');cell(row,f.interface,f.assetId||'Sem vínculo DHCP atual');cell(row,`${f.source} → ${f.destination}`,f.protocol);cell(row,`${f.sent} / ${f.received}`,'Contadores observados; sem conclusão sobre conteúdo');cell(row,dateLabel(f.at),f.nat==='not_observed'?'Tupla do sensor; tradução NAT desconhecida':f.nat);el('sensorFlowsBody').append(row);}}
    if(el('analysisStatus')) el('analysisStatus').textContent = snapshot?.mode === 'defense' ? 'Regras locais · sem provedor de IA' : 'Aguardando estado da detecção.';
    if(el('coverageStatus')) el('coverageStatus').textContent = snapshot?.mode==='defense' ? 'Cobertura atual: probes IPv4 negados na WAN. Sensor de upload e comprometimento LAN indisponível; IPv6 suspenso. Tráfego lateral no mesmo segmento não cruza o firewall.' : 'Laboratório: evidências sintéticas.';
    if (snapshot) {
      el('activeCount').textContent = snapshot.blocks.filter(b => b.status === 'blocked').length;
      el('pendingCount').textContent = snapshot.blocks.filter(b => b.status === 'pending').length;
      el('releasedCount').textContent = snapshot.blocks.filter(b => b.status === 'released').length;
      el('exceptionCount').textContent = snapshot.exceptions.length;
      el('sequenceLabel').textContent = `SEQUÊNCIA ${snapshot.sequence}`;
      const query = (el('blockIP').value || '').trim().toLowerCase();
      const activeOnly = el('onlyBlocked').checked;
      const visible = snapshot.blocks.filter(b => (!activeOnly || b.status === 'blocked') &&
        b.ip.toLowerCase().includes(query));
      el('visibleBlocks').textContent = `${visible.length} de ${snapshot.blocks.length}`;
      const rows = visible.map(block => {
        const row = make('tr');
        cell(row, actionLabel(block.action), block.ip, 'mono'); cell(row, `Origem: ${block.originInterface || 'não informada'}`, `${block.interface === 'global' ? 'Global · todas as interfaces' : block.interface} · ${block.alias} · ${block.assetId||'ativo não identificado'} · ${block.bindingId||'sem vínculo'}`, 'mono');
        cell(row, block.risk); const time = cell(row, dateLabel(block.observedAt));
        const expiry = make('span', remaining(block.expiresAt, controller.serverNow()), 'cell-secondary'); expiry.dataset.expires = block.expiresAt; time.append(expiry);
        const status = make('td'), badge = make('span', stateLabel(block.status), 'connected-status');
        badge.dataset.state = Object.hasOwn(STATES, block.status) ? block.status : 'unknown'; status.append(badge, make('span', block.reason || 'Sem motivo informado', 'cell-secondary'),make('span',`${block.decisionSource==='local_deterministic_rule'?'Regra local determinística':block.decisionSource==='artex_validated_response'?'Decisão legada (somente histórico)':'Política do sensor'} · Prova ${block.evidenceId||'não informada'}`,'cell-secondary')); row.append(status);
        buttonCell(row, 'Desbloquear', block.id, 'release', controller.writable() && block.status === 'blocked' && Object.hasOwn(ACTIONS, block.action));
        return row;
      });
      el('blocksBody').replaceChildren(...rows);
      el('blocksEmpty').hidden = rows.length > 0;
      el('blocksEmpty').textContent = snapshot.blocks.length ? 'Nenhum registro corresponde aos filtros.' : 'Nenhum bloqueio registrado no estado recebido.';
      const exceptions = snapshot.exceptions.map(exception => {
        const row = make('tr'); cell(row, actionLabel(exception.action), exception.ip, 'mono'); cell(row, exception.interface, undefined, 'mono');
        cell(row, exception.reason); cell(row, exception.operator, dateLabel(exception.createdAt));
        buttonCell(row, 'Remover exceção', exception.id, 'remove', controller.writable() && !!linkedBlock(exception)); return row;
      });
      el('exceptionsBody').replaceChildren(...exceptions);
      el('exceptionsEmpty').hidden = exceptions.length > 0; el('exceptionsEmpty').textContent = 'Nenhuma exceção permanente registrada.';
      const audit = [...snapshot.audit].reverse().map(entry => {
        const row = make('tr'); cell(row, dateLabel(entry.at), entry.operator); cell(row, auditLabel(entry.action));
        cell(row, entry.blockId, undefined, 'mono'); cell(row, entry.reason); cell(row, resultLabel(entry.result)); return row;
      });
      el('auditBody').replaceChildren(...audit);
      el('auditEmpty').hidden = audit.length > 0; el('auditEmpty').textContent = 'Nenhuma operação registrada na auditoria recebida.';
    }
    updateStatus();
  }
  controller = createConnectedController({ fetchFn: env.fetch.bind(env), now: () => env.performance.now(), csrf, canWrite,
    requestId: () => env.crypto.randomUUID(), notify: render });
  el('operatorLabel').textContent = meta('artex-operator') || 'Não informado';
  function openCommand(id, kind) {
    if (!controller.writable()) return;
    const snapshot = controller.state.snapshot, exception = kind === 'remove' ? snapshot.exceptions.find(e => e.id === id) : null;
    const block = kind === 'remove' ? exception && linkedBlock(exception) : snapshot.blocks.find(b => b.id === id);
    if (!block || (kind !== 'remove' && (block.status !== 'blocked' || !Object.hasOwn(ACTIONS, block.action)))) return;
    target = { action: kind === 'remove' ? 'remove_exception' : 'release_temporary', blockId: block.id, expectedRevision: block.revision };
    if (exception) target.exceptionId = exception.id;
    el('dialogTitle').textContent = exception ? 'Confirmar remoção da exceção' : 'Confirmar desbloqueio';
    el('dialogScope').textContent = `${actionLabel(block.action)} · IP ${block.ip} · ${block.interface === 'global' ? 'escopo global: todas as interfaces' : `interface ${block.interface}`} · revisão ${block.revision}.`;
    el('modeField').hidden = !!exception; el('minutesField').hidden = !!exception;
    el('releaseMode').value = 'release_temporary'; el('releaseMinutes').value = '15'; el('commandReason').value = ''; el('dialogError').textContent = '';
    el('dialogPolicy').textContent = exception ? 'A remoção afeta somente esta exceção. A política poderá voltar a conter o IP; confira o estado confirmado pelo servidor.' :
      'Novo risco pode bloquear novamente durante a liberação temporária. A exceção permanente vale para este IP, tipo e escopo exibido, e mantém os alertas visíveis.';
    updateStatus(); el('commandDialog').showModal(); el('commandReason').focus();
  }
  for (const body of ['blocksBody', 'exceptionsBody']) el(body).addEventListener('click', event => {
    const button = event.target.closest('button[data-kind]');
    if (button && !button.disabled) openCommand(button.dataset.id, button.dataset.kind);
  });
  function cancel() { if (controller.state.posting) return; target = null; el('commandDialog').close(); }
  el('blockIP').addEventListener('input', render);
  el('onlyBlocked').addEventListener('change', render);
  el('cancelCommand').addEventListener('click', cancel);
  el('commandDialog').addEventListener('cancel', event => { event.preventDefault(); cancel(); });
  el('releaseMode').addEventListener('change', () => { el('minutesField').hidden = el('releaseMode').value !== 'release_temporary'; });
  el('commandForm').addEventListener('submit', async event => {
    event.preventDefault();
    if (!target || controller.state.posting || !selectionCurrent()) return;
    const input = { ...target, reason: el('commandReason').value };
    if (input.action !== 'remove_exception') {
      input.action = el('releaseMode').value;
      if (input.action === 'release_temporary') input.minutes = Number(el('releaseMinutes').value);
    }
    const result = await controller.submit(input);
    if (result.ok) { target = null; el('commandDialog').close(); }
    else { el('dialogError').textContent = ERRORS[result.error]; updateStatus(); }
  });
  el('refreshButton').addEventListener('click', () => { void controller.refresh(); });
  render(); void controller.refresh();
  const poll = env.setInterval(() => { void controller.refresh(); }, 2000), tick = env.setInterval(updateStatus, 1000);
  env.addEventListener('pagehide', () => { env.clearInterval(poll); env.clearInterval(tick); }, { once: true });
  return controller;
}

if (typeof document !== 'undefined') startConnectedPage();
