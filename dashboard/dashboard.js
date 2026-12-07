/* Synthetic offline controller: no real ARTEX, API, telemetry or mitigation. */
(function () {
  'use strict';
  const M = globalThis.NocModel;
  if (!M) return;
  const el = id => document.getElementById(id);
  const stamp = ms => new Intl.DateTimeFormat('pt-BR', { timeZone: 'America/Sao_Paulo', hour: '2-digit', minute: '2-digit', second: '2-digit' }).format(ms);
  const minute = ms => stamp(ms).slice(0, 5);
  let state = M.createState(), view = 'overview', timer = null;
  const reduced = typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (reduced) state.paused = true;

  function node(tag, text, className) {
    const n = document.createElement(tag);
    if (text !== undefined) n.textContent = String(text);
    if (className) n.className = className;
    return n;
  }
  function setText(id, text) { el(id).textContent = String(text); }
  function remaining(event) {
    const stage = M.stage(event, M.now(state));
    if (stage === 'failed') return 'Não aplicada';
    if (stage === 'expired') return 'Encerrado';
    if (stage !== 'confirmed') return 'Pendente';
    const seconds = Math.max(0, Math.ceil((M.expiresAt(event) - M.now(state)) / 1000));
    return seconds >= 3600 ? Math.floor(seconds / 3600) + 'h ' + Math.floor(seconds % 3600 / 60) + 'min' : Math.ceil(seconds / 60) + 'min';
  }
  function actionLabel(e) {
    return e.kind === 'external_attack' ? 'Origem + destino' : e.kind === 'suspicious_destination' ? 'Saída ao destino' : 'Quarentena LAN';
  }
  function renderRows(rows) {
    const focusedId = document.activeElement?.dataset?.eventId;
    const fragment = document.createDocumentFragment();
    for (const e of [...rows].reverse()) {
      const tr = node('tr');
      tr.classList.toggle('is-selected', state.selectedId === e.id);
      const first = node('td'), button = node('button', e.title, 'event-select');
      button.type = 'button';
      button.dataset.eventId = e.id;
      button.setAttribute('aria-pressed', String(state.selectedId === e.id));
      button.addEventListener('click', () => { state = M.select(state, e.id); render(); });
      first.append(button, node('span', stamp(e.observedAt) + ' · ' + e.id, 'cell-secondary'));
      const ip = node('td', e.kind === 'lan_compromise' ? e.asset.ip : e.remoteIp, 'mono');
      const target = node('td', e.asset.name, 'cell-target');
      target.append(node('span', e.iface, 'interface-tag'), node('span', e.asset.ip, 'cell-secondary mono'));
      const risk = node('td'); risk.append(node('span', M.RISKS[e.risk], 'risk-chip ' + e.risk));
      const action = node('td', actionLabel(e), 'action-cell');
      action.append(node('span', M.stageLabels[M.stage(e, M.now(state))], 'cell-secondary'));
      tr.append(first, ip, target, risk, action, node('td', remaining(e), 'ttl-cell'));
      fragment.append(tr);
    }
    el('incidentRows').replaceChildren(fragment);
    if (focusedId) {
      const replacement = [...el('incidentRows').querySelectorAll('[data-event-id]')].find(n => n.dataset.eventId === focusedId);
      replacement?.focus({ preventScroll: true });
    }
    el('emptyState').hidden = rows.length !== 0;
  }
  function timeline(event) {
    const age = (M.now(state) - event.observedAt) / 1000;
    const steps = [
      [0, 'Sinal observado', 'Evento sintético associado ao ativo.'],
      [2, 'Contenção preventiva solicitada', 'Política bloquear primeiro; não aguarda uma chamada de IA.'],
      [5, event.outcome === 'failed' ? 'Aplicação simulada falhou' : 'Contenção simulada registrada',
        event.outcome === 'failed' ? 'Não contar como regra aplicada.' : 'Nenhuma regra real foi aplicada ao pfSense.'],
      [8, 'Análise ARTEX ilustrativa', 'Exemplo posterior à intenção preventiva; ARTEX não conectado.']
    ];
    const list = steps.map((step, index) => {
      const li = node('li');
      const reached = age >= step[0];
      li.className = reached ? (index === 3 || age < steps[index + 1]?.[0] ? 'is-current' : 'is-complete') : '';
      const content = node('div');
      content.append(node('span', step[1], 'timeline-title'), node('span', step[2], 'timeline-subtitle'));
      li.append(node('span', undefined, 'timeline-dot'), content, node('time', reached ? stamp(event.observedAt + step[0] * 1000) : 'Aguardar'));
      return li;
    });
    el('responseTimeline').replaceChildren(...list);
  }
  function renderDetail(e) {
    const remoteFlow = Boolean(e && M.hasRemoteFlow(e));
    for (let i = 0; i < 3; i++) {
      el('remoteNode' + i).classList.toggle('is-selected', remoteFlow && e.remoteIndex === i);
      el('assetNode' + i).classList.toggle('is-selected', e?.assetIndex === i);
    }
    el('selectedIngress').setAttribute('visibility', remoteFlow ? 'visible' : 'hidden');
    el('selectedEgress').setAttribute('visibility', remoteFlow ? 'visible' : 'hidden');
    if (!e) {
      setText('detailTitle', 'Nenhum sinal selecionado');
      for (const id of ['detailIdentity', 'detailSubject', 'detailAsset', 'detailSensor', 'detailCorrelation', 'detailRecommendation']) setText(id, '—');
      setText('detailAnalysis', 'Altere os filtros para selecionar uma evidência sintética.');
      setText('detailRisk', 'Sem seleção'); el('detailRisk').className = 'risk-chip';
      el('responseTimeline').replaceChildren(); el('detailEvidence').replaceChildren();
      setText('selectedFlowLabel', 'Nenhum fluxo selecionado');
      setText('selectedFlowStatus', 'SEM SELEÇÃO');
      setText('gatewayFlowLabel', 'SEM FLUXO SELECIONADO');
      return;
    }
    setText('detailTitle', e.title); setText('detailIdentity', e.id + ' · ' + e.evidenceId);
    setText('detailRisk', M.RISKS[e.risk]); el('detailRisk').className = 'risk-chip ' + e.risk;
    setText('detailSubject', e.kind === 'lan_compromise' ? e.asset.ip : e.remoteIp);
    setText('detailAsset', e.asset.name + ' / ' + e.asset.ip);
    setText('detailSensor', e.sensor + ' / ' + e.iface);
    setText('detailCorrelation', e.context);
    const ready = M.analysisReady(e, M.now(state));
    setText('detailAnalysis', ready ? 'Exemplo: ' + e.context + ' A inferência permanece uma hipótese; o cenário não comprova uma invasão.' : 'Aguardando a etapa de análise ilustrativa. A intenção preventiva local não depende dela.');
    const scope = e.kind === 'lan_compromise' ? 'Saída do endereço interno restrita pela intenção de quarentena.' : 'Comunicação inteira ao destino é afetada.';
    setText('detailRecommendation', ready ? actionLabel(e) + ' por ' + Math.round(M.TTL[e.risk] / 60) + ' min, com prazo e revalidação do vínculo. ' + scope : 'Ainda sem recomendação ARTEX de exemplo. Consulte a intenção preventiva na trilha de resposta.');
    el('detailEvidence').replaceChildren(...[
      'ID estável: ' + e.evidenceId,
      'Origem da evidência: ' + e.sensor + ' (sintético).',
      e.kind === 'lan_compromise' ? 'Vínculo de ativo ilustrativo; endereços IPv4 e IPv6 são distintos.' : 'Atribuição de sessão bidirecional ilustrativa; sem pacotes capturados.',
      'Intenções: ' + M.actions(e).map(a => a.alias + ' → ' + a.ip).join('; ')
    ].map(text => node('li', text)));
    timeline(e);
    el('networkMap').setAttribute('data-risk', e.risk);
    setText('remoteIp' + e.remoteIndex, e.remoteIp);
    const ys = [83, 165, 247], left = ys[e.remoteIndex], right = ys[e.assetIndex];
    el('selectedIngress').setAttribute('d', 'M220 ' + left + 'C310 ' + left + ' 320 165 397 165');
    el('selectedEgress').setAttribute('d', 'M503 165C580 165 590 ' + right + ' 676 ' + right);
    setText('selectedFlowLabel', remoteFlow ? e.remoteIp + ' ↔ ' + e.asset.ip + ' · ' + e.iface : 'Alvo da intenção: ' + e.asset.ip + ' · evidência de endpoint, sem fluxo remoto correlacionado');
    setText('selectedFlowStatus', M.stageLabels[M.stage(e, M.now(state))].toLocaleUpperCase('pt-BR'));
    setText('gatewayFlowLabel', actionLabel(e).toLocaleUpperCase('pt-BR') + ' · SIMULAÇÃO');
  }
  function renderChart(series) {
    const max = Math.max(1, ...series), bottom = 116;
    const points = series.map((value, i) => [12 + i * 276 / 9, bottom - value * 94 / max]);
    el('chartLine').setAttribute('points', points.map(p => p.join(',')).join(' '));
    el('chartArea').setAttribute('d', 'M12 116 L' + points.map(p => p.join(' ')).join(' L') + ' L288 116 Z');
    el('chartPoints').replaceChildren(...points.map((p, i) => {
      const circle = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
      circle.setAttribute('cx', p[0]); circle.setAttribute('cy', p[1]); circle.setAttribute('r', 2.5);
      const title = document.createElementNS('http://www.w3.org/2000/svg', 'title');
      title.textContent = series[i] + ' eventos no intervalo'; circle.append(title); return circle;
    }));
    setText('chartStart', minute(M.now(state) - 600000)); setText('chartEnd', minute(M.now(state)));
  }
  function render() {
    const rows = M.filtered(state), summary = M.summary(state), end = state.elapsed >= M.END;
    setText('simulationClock', stamp(M.now(state)));
    setText('metricSignals', summary.signals); setText('metricPlans', summary.plans);
    setText('metricAssets', summary.assets); setText('metricQuarantines', summary.quarantines);
    setText('eventTotal', M.events(state).length); setText('filteredCount', rows.length);
    setText('rowCount', rows.length + ' de ' + M.events(state).length + ' sinais'); setText('chartTotal', summary.signals);
    for (const risk of Object.keys(M.RISKS)) {
      setText(risk + 'Count', summary.riskCounts[risk]);
      el(risk + 'Progress').max = Math.max(1, summary.signals); el(risk + 'Progress').value = summary.riskCounts[risk];
    }
    setText('pauseLabel', end ? 'Concluído' : state.paused ? 'Retomar' : 'Pausar');
    el('pauseButton').disabled = end; el('pauseButton').setAttribute('aria-pressed', String(state.paused));
    el('pauseButton').classList.toggle('is-paused', state.paused);
    el('networkMap').classList.toggle('is-paused', state.paused || end);
    setText('emulationLabel', end ? 'Cenário concluído' : state.paused ? 'Emulação pausada' : 'Emulação em curso');
    setText('scenarioProgress', M.events(state).length + ' / 12 sinais sintéticos · ARTEX não conectado');
    renderRows(rows); renderChart(summary.series); renderDetail(M.selected(state));
  }
  function setView(name) {
    view = ['overview', 'incidents', 'analysis'].includes(name) ? name : 'overview';
    document.body.classList.toggle('view-incidents', view === 'incidents');
    document.body.classList.toggle('view-analysis', view === 'analysis');
    el('analysisIntro').hidden = view !== 'analysis';
    setText('pageTitle', view === 'analysis' ? 'Contexto e decisão.' : view === 'incidents' ? 'Sinais e respostas.' : 'Visão de defesa.');
    document.querySelectorAll('[data-view]').forEach(button => {
      const active = button.dataset.view === view;
      button.classList.toggle('is-active', active); button.setAttribute('aria-pressed', String(active));
    });
  }
  const assetIds = new Set();
  for (const asset of M.ASSETS) if (!assetIds.has(asset.id)) {
    assetIds.add(asset.id); const option = node('option', asset.name.replace(' · IPv6', ''));
    option.value = asset.id; el('assetFilter').append(option);
  }
  function filter() {
    state = M.withFilters(state, { query: el('searchInput').value, risk: el('riskFilter').value, asset: el('assetFilter').value }); render();
  }
  el('searchInput').addEventListener('input', filter);
  el('riskFilter').addEventListener('change', filter); el('assetFilter').addEventListener('change', filter);
  el('clearFilters').addEventListener('click', () => {
    el('searchInput').value = ''; el('riskFilter').value = 'all'; el('assetFilter').value = 'all'; filter();
  });
  el('pauseButton').addEventListener('click', () => { state = { ...state, paused: !state.paused }; render(); });
  el('resetButton').addEventListener('click', () => {
    const paused = state.paused; state = M.createState(); state.paused = paused;
    el('searchInput').value = ''; el('riskFilter').value = 'all'; el('assetFilter').value = 'all'; render();
    startTimer();
    setText('liveStatus', 'Cenário sintético reiniciado.');
  });
  document.querySelectorAll('[data-view]').forEach(button => button.addEventListener('click', () => setView(button.dataset.view)));
  el('fullscreenButton').addEventListener('click', async () => {
    try {
      if (document.fullscreenElement) await document.exitFullscreen();
      else if (document.documentElement.requestFullscreen) await document.documentElement.requestFullscreen();
      else throw new Error('unavailable');
    } catch { setText('liveStatus', 'Tela cheia indisponível neste navegador. O painel continua acessível.'); }
  });
  document.addEventListener('fullscreenchange', () => setText('fullscreenLabel', document.fullscreenElement ? 'Sair da tela NOC' : 'Tela NOC'));
  render();
  function startTimer() {
    if (timer !== null) return;
    timer = setInterval(() => {
      if (state.paused || document.hidden) return;
      const before = M.events(state).length;
      state = M.advance(state);
      render();
      const after = M.events(state).length;
      if (after > before) setText('liveStatus', 'Novo sinal sintético disponível; ' + after + ' sinais no cenário.');
      if (state.elapsed >= M.END) { clearInterval(timer); timer = null; }
    }, 1000);
  }
  startTimer();
})();
