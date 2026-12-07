/* Offline presentation model. No collectors, model calls or firewall execution. */
(function (root) {
  'use strict';
  const BASE = Date.parse('2026-12-06T15:06:00Z');
  const END = 260;
  const TTL = Object.freeze({ suspected: 900, high: 3600, critical: 14400 });
  const RISKS = Object.freeze({ suspected: 'Suspeito', high: 'Alto', critical: 'Crítico' });
  const ASSETS = Object.freeze([
    { id: 'lab-pc-20', name: 'LAB-PC-20', ip: '192.168.10.20' },
    { id: 'lab-service-30', name: 'LAB-SERVICE-30', ip: '192.168.10.30' },
    { id: 'lab-pc-20', name: 'LAB-PC-20 · IPv6', ip: 'fd42:10::20' }
  ]);
  const definitions = [
    [-240, 'external_attack', 'suspected', 0, '203.0.113.9', 0, 'Enumeração incomum', 'Contatos repetidos com serviços publicados; sessão bidirecional ilustrativa.'],
    [-190, 'suspicious_destination', 'high', 0, '198.51.100.12', 1, 'Destino fora do padrão', 'Conexão de saída para destino sem histórico no cenário.'],
    [-140, 'lan_compromise', 'critical', 0, '203.0.113.9', 0, 'Possível comprometimento LAN', 'Evento sintético do endpoint vinculado à identidade atual do ativo.'],
    [-85, 'external_attack', 'high', 1, '203.0.113.18', 0, 'Abuso de autenticação', 'Falhas repetidas de autenticação correlacionadas a uma conexão observada.'],
    [-32, 'external_attack', 'suspected', 2, '2001:db8:2::7', 2, 'Reconhecimento IPv6', 'Consultas repetidas a serviços do laboratório; origem ilustrativa.'],
    [-2, 'suspicious_destination', 'critical', 2, '2001:db8:2::7', 2, 'Saída suspeita por IPv6', 'Destino observado associado a um sinal crítico sintético.'],
    [15, 'external_attack', 'high', 1, '203.0.113.27', 0, 'Padrão de acesso anômalo', 'O cenário demonstra uma falha de aplicação, sem alegar bloqueio efetivo.', 'failed'],
    [35, 'lan_compromise', 'high', 2, '2001:db8:2::7', 2, 'Contenção do endereço IPv6', 'O vínculo IPv6 é tratado separadamente do endereço IPv4 do mesmo ativo.'],
    [70, 'suspicious_destination', 'suspected', 1, '198.51.100.44', 1, 'Novo destino de saída', 'Novo destino e repetição de conexões classificados pelo detector ilustrativo.'],
    [115, 'external_attack', 'critical', 0, '203.0.113.31', 0, 'Tentativa de exploração', 'Assinatura fictícia selecionada para demonstrar contenção imediata.'],
    [175, 'suspicious_destination', 'high', 0, '198.51.100.12', 1, 'Reincidência de destino', 'Uma nova observação ilustra a renovação de uma intenção existente.'],
    [240, 'external_attack', 'suspected', 1, '203.0.113.40', 0, 'Último sinal do cenário', 'Fim do conjunto finito de eventos sintéticos; sem conexão de rede.']
  ];
  const templates = definitions.map((d, i) => Object.freeze({
    id: 'demo-' + String(i + 1).padStart(3, '0'), offset: d[0], kind: d[1], risk: d[2],
    assetIndex: d[3], remoteIp: d[4], remoteIndex: d[5], title: d[6], context: d[7],
    outcome: d[8] || 'confirmed', asset: ASSETS[d[3]],
    sensor: d[1] === 'lan_compromise' ? 'endpoint-lab' : 'suricata-lab',
    iface: d[1] === 'external_attack' ? 'WAN' : 'LAN',
    evidenceId: 'evidence-demo-' + String(i + 1).padStart(3, '0')
  }));

  function createState() {
    return { elapsed: 0, paused: false, selectedId: 'demo-003', filters: { risk: 'all', asset: 'all', query: '' } };
  }
  function now(state) { return BASE + state.elapsed * 1000; }
  function events(state) {
    const end = now(state), start = end - 600000;
    return templates.filter(e => BASE + e.offset * 1000 <= end && BASE + e.offset * 1000 >= start)
      .map(e => ({ ...e, observedAt: BASE + e.offset * 1000, synthetic: true })).slice(-100);
  }
  function filtered(state) {
    const f = state.filters, q = f.query.toLocaleLowerCase('pt-BR');
    return events(state).filter(e => (f.risk === 'all' || e.risk === f.risk) &&
      (f.asset === 'all' || e.asset.id === f.asset) &&
      [e.title, e.remoteIp, e.asset.ip, e.asset.name, e.sensor, e.id].join(' ').toLocaleLowerCase('pt-BR').includes(q));
  }
  function select(state, id) {
    return { ...state, selectedId: filtered(state).some(e => e.id === id) ? id : null };
  }
  function withFilters(state, patch) {
    const f = { ...state.filters, ...patch };
    if (!Object.hasOwn(RISKS, f.risk)) f.risk = 'all';
    if (!ASSETS.some(a => a.id === f.asset)) f.asset = 'all';
    f.query = String(f.query || '').slice(0, 80);
    const next = { ...state, filters: f }, rows = filtered(next);
    next.selectedId = rows.some(e => e.id === state.selectedId) ? state.selectedId : rows[0]?.id || null;
    return next;
  }
  function selected(state) { return filtered(state).find(e => e.id === state.selectedId) || null; }
  function advance(state, seconds = 5) {
    if (!Number.isFinite(seconds) || seconds < 0) throw new Error('invalid_time_step');
    if (state.paused) return state;
    return { ...state, elapsed: Math.min(END, state.elapsed + seconds) };
  }
  function stage(event, timestamp) {
    const age = (timestamp - event.observedAt) / 1000;
    if (age < 2) return 'detected';
    if (age < 5) return 'requested';
    if (event.outcome === 'failed') return 'failed';
    if (timestamp >= expiresAt(event)) return 'expired';
    return 'confirmed';
  }
  function expiresAt(event) { return event.observedAt + (5 + TTL[event.risk]) * 1000; }
  function analysisReady(event, timestamp) { return timestamp >= event.observedAt + 8000; }
  function hasRemoteFlow(event) { return event.kind !== 'lan_compromise'; }
  function actions(event) {
    if (event.kind === 'external_attack') return [
      { alias: 'AI_SUSPECT_SOURCES', ip: event.remoteIp, action: 'block_source' },
      { alias: 'AI_SUSPECT_DESTS', ip: event.remoteIp, action: 'block_destination' }
    ];
    if (event.kind === 'suspicious_destination') return [{ alias: 'AI_SUSPECT_DESTS', ip: event.remoteIp, action: 'block_destination' }];
    return [{ alias: 'AI_QUARANTINE', ip: event.asset.ip, action: 'quarantine_host' }];
  }
  function activeContainments(rows, timestamp) {
    const active = new Map();
    for (const event of rows) {
      if (stage(event, timestamp) !== 'confirmed') continue;
      for (const action of actions(event)) {
        const key = action.alias + '|' + action.ip;
        if (!active.has(key) || active.get(key).expiresAt < expiresAt(event)) {
          active.set(key, { ...action, expiresAt: expiresAt(event), eventId: event.id });
        }
      }
    }
    return [...active.values()];
  }
  function summary(state) {
    const rows = filtered(state), timestamp = now(state), active = activeContainments(rows, timestamp);
    const riskCounts = { critical: 0, high: 0, suspected: 0 }, series = Array(10).fill(0);
    for (const e of rows) {
      riskCounts[e.risk]++;
      const bin = Math.max(0, Math.min(9, Math.floor((e.observedAt - timestamp + 600000) / 60000)));
      series[bin]++;
    }
    return { signals: rows.length, plans: active.length, assets: new Set(rows.map(e => e.asset.id)).size,
      quarantines: active.filter(a => a.action === 'quarantine_host').length, riskCounts, series };
  }
  const stageLabels = Object.freeze({ detected: 'Sinal observado', analysis: 'Análise ilustrativa', requested: 'Contenção solicitada', confirmed: 'Contenção simulada', failed: 'Falha simulada', expired: 'Prazo encerrado' });
  root.NocModel = Object.freeze({ BASE, END, TTL, RISKS, ASSETS, createState, now, events, filtered, select,
    withFilters, selected, advance, stage, expiresAt, analysisReady, hasRemoteFlow, actions, activeContainments, summary, stageLabels });
})(globalThis);
