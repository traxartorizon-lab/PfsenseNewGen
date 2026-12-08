/* Synthetic offline controller: no real ARTEX, API, telemetry or mitigation. */
(function () {
  'use strict';
  const M = globalThis.NocModel;
  if (!M) return;
  const el = id => document.getElementById(id);
  const stamp = ms => new Intl.DateTimeFormat('pt-BR', { timeZone: 'America/Sao_Paulo', hour: '2-digit', minute: '2-digit', second: '2-digit' }).format(ms);
  const minute = ms => stamp(ms).slice(0, 5);
  let state = M.createState(), view = 'overview', timer = null, pending = null;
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
    const stage = M.eventStatus(state, event);
    if (stage === 'failed') return 'Não aplicada';
    if (stage === 'expired') return 'Encerrado';
    if (stage === 'released') return 'Liberação temporária';
    if (stage === 'exception') return 'Exceção manual';
    if (stage !== 'confirmed' && stage !== 'partially_released') return 'Pendente';
    const active = M.containmentsForEvent(state, event).filter(block => block.status === 'active');
    const seconds = Math.max(0, Math.ceil((Math.max(...active.map(block => block.expiresAt)) - M.now(state)) / 1000));
    return seconds >= 3600 ? Math.floor(seconds / 3600) + 'h ' + Math.floor(seconds % 3600 / 60) + 'min' : Math.ceil(seconds / 60) + 'min';
  }
  function actionLabel(e) {
    return e.kind === 'external_attack' ? 'Origem + destino' : e.kind === 'suspicious_destination' ? 'Saída ao destino' : 'Quarentena LAN';
  }
  function scopeLabel(block) {
    return block.action === 'block_source' ? 'Origem' : block.action === 'block_destination' ? 'Destino / envio' : 'Isolamento';
  }
  function renderRows(rows) {
    const focusedId = document.activeElement?.dataset?.eventId;
    const focusedBlockId = document.activeElement?.dataset?.blockId;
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
      action.append(node('span', M.stageLabels[M.eventStatus(state, e)], 'cell-secondary'));
      const manual = node('td', undefined, 'manual-cell');
      const blocks = M.containmentsForEvent(state, e);
      for (const block of blocks) {
        const item = node('div', undefined, 'block-action');
        item.append(node('span', scopeLabel(block) + ' · ' + block.iface + ' · ' + block.ip, 'cell-secondary'));
        if (block.status === 'active') {
          const releaseButton = node('button', 'Desbloquear', 'release-button');
          releaseButton.type = 'button';
          releaseButton.dataset.blockId = block.id;
          releaseButton.setAttribute('aria-label', 'Desbloquear ' + scopeLabel(block) + ' de ' + block.ip + ' / ' + block.iface + ' (simulação)');
          releaseButton.addEventListener('click', () => requestRelease(block, e.id));
          item.append(releaseButton);
        } else {
          item.append(node('span', block.status === 'exception' ? 'Exceção manual · simulação' : 'Desbloqueado até ' + stamp(block.release.until) + ' · simulação', 'release-state'));
        }
        manual.append(item);
      }
      if (!blocks.length) manual.append(node('span', 'Sem bloqueio ativo', 'cell-secondary'));
      tr.append(first, ip, target, risk, action, node('td', remaining(e), 'ttl-cell'), manual);
      fragment.append(tr);
    }
    el('incidentRows').replaceChildren(fragment);
    if (focusedId) {
      const replacement = [...el('incidentRows').querySelectorAll('[data-event-id]')].find(n => n.dataset.eventId === focusedId);
      replacement?.focus({ preventScroll: true });
    }
    if (focusedBlockId) [...el('incidentRows').querySelectorAll('[data-block-id]')].find(button => button.dataset.blockId === focusedBlockId)?.focus({ preventScroll: true });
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
    const blockIds = new Set(M.actions(event).map(action => action.alias + '|' + action.ip + '|' + event.iface));
    for (const record of state.audit.filter(item => blockIds.has(item.blockId))) {
      const li = node('li', undefined, 'is-complete'), content = node('div');
      content.append(node('span', auditLabel(record), 'timeline-title'), node('span', scopeLabel(record) + ' · ' + record.ip + ' / ' + record.iface + ' · ' + record.reason, 'timeline-subtitle'));
      li.append(node('span', undefined, 'timeline-dot'), content, node('time', stamp(record.at)));
      el('responseTimeline').append(li);
    }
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
    const manual = ['released', 'exception', 'partially_released'].includes(M.eventStatus(state, e));
    setText('detailRecommendation', manual ? 'Há uma liberação manual simulada neste alvo. Consulte cada tipo de bloqueio e o registro de ações; a recomendação ilustrativa não cria nem remove exceções.' : ready ? actionLabel(e) + ' por ' + Math.round(M.TTL[e.risk] / 60) + ' min, com prazo e revalidação do vínculo. ' + scope : 'Ainda sem recomendação ARTEX de exemplo. Consulte a intenção preventiva na trilha de resposta.');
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
    setText('selectedFlowStatus', M.stageLabels[M.eventStatus(state, e)].toLocaleUpperCase('pt-BR'));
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
    const rows = M.filtered(state), summary = M.summary(state), end = state.elapsed >= M.scenarioEnd(state);
    setText('simulationClock', stamp(M.now(state)));
    setText('metricSignals', summary.signals); setText('metricPlans', summary.plans);
    setText('metricAssets', summary.assets); setText('metricQuarantines', summary.quarantines);
    setText('eventTotal', M.events(state).length); setText('filteredCount', rows.length);
    setText('rowCount', rows.length + ' de ' + M.events(state).length + ' sinais'); setText('chartTotal', summary.series.reduce((a, b) => a + b, 0));
    for (const risk of Object.keys(M.RISKS)) {
      setText(risk + 'Count', summary.riskCounts[risk]);
      el(risk + 'Progress').max = Math.max(1, summary.signals); el(risk + 'Progress').value = summary.riskCounts[risk];
    }
    setText('pauseLabel', end ? 'Concluído' : state.paused ? 'Retomar' : 'Pausar');
    el('pauseButton').disabled = end; el('pauseButton').setAttribute('aria-pressed', String(state.paused));
    el('pauseButton').classList.toggle('is-paused', state.paused);
    el('networkMap').classList.toggle('is-paused', state.paused || end);
    setText('emulationLabel', end ? 'Cenário concluído' : state.paused ? 'Emulação pausada' : state.elapsed >= M.END ? 'Aguardando prazo de desbloqueio' : 'Emulação em curso');
    setText('scenarioProgress', M.events(state).length + ' / 12 sinais sintéticos · ARTEX não conectado');
    renderRows(rows); renderChart(summary.series); renderDetail(M.selected(state)); renderManualActions();
  }
  function auditLabel(record) {
    return record.type === 'exception_added' ? 'Exceção manual adicionada · simulação' : record.type === 'exception_removed' ? 'Exceção manual removida · simulação' : 'Desbloqueio temporário · simulação';
  }
  function renderManualActions() {
    const focusedExceptionId = document.activeElement?.dataset?.exceptionId;
    const exceptions = state.exceptions.map(record => {
      const li = node('li');
      li.append(node('span', scopeLabel(record) + ' · ' + record.ip + ' / ' + record.iface), node('span', record.reason, 'cell-secondary'));
      const remove = node('button', 'Remover exceção', 'release-button'); remove.type = 'button';
      remove.dataset.exceptionId = record.id;
      remove.setAttribute('aria-label', 'Remover exceção simulada de ' + scopeLabel(record) + ' · ' + record.ip + ' / ' + record.iface);
      remove.addEventListener('click', () => openReleaseDialog({ kind: 'remove_exception', record }));
      li.append(remove); return li;
    });
    el('exceptionList').replaceChildren(...(exceptions.length ? exceptions : [node('li', 'Nenhuma exceção manual.') ]));
    if (focusedExceptionId) [...el('exceptionList').querySelectorAll('[data-exception-id]')].find(button => button.dataset.exceptionId === focusedExceptionId)?.focus({ preventScroll: true });
    const audit = state.audit.slice(-20).reverse().map(record => {
      const li = node('li');
      li.append(node('span', stamp(record.at) + ' · ' + auditLabel(record)),
        node('span', scopeLabel(record) + ' · ' + record.ip + ' / ' + record.iface + ' · revisão ' + record.revision, 'cell-secondary'),
        node('span', record.reason + ' · ' + record.actor, 'cell-secondary'));
      return li;
    });
    el('manualAudit').replaceChildren(...(audit.length ? audit : [node('li', 'Nenhuma ação manual registrada.') ]));
  }
  function requestRelease(block, eventId) {
    openReleaseDialog({ kind: 'release', blockId: block.id, expectedRevision: block.revision, record: block, eventId });
  }
  function openReleaseDialog(request) {
    if (typeof el('releaseDialog').showModal !== 'function') {
      setText('operationStatus', 'A confirmação não está disponível neste navegador. Nenhum desbloqueio foi simulado.'); return;
    }
    pending = request;
    const remove = request.kind === 'remove_exception', block = request.record;
    setText('releaseTitle', remove ? 'Remover exceção simulada' : 'Confirmar desbloqueio simulado');
    setText('releaseTarget', 'IP: ' + block.ip);
    setText('releaseScope', scopeLabel(block) + ' / ' + block.iface + ' · revisão ' + block.revision + '. Outros bloqueios permanecem independentes.');
    el('releaseModeField').hidden = remove; el('releaseMode').value = 'temporary';
    el('releaseReason').value = ''; setText('releaseError', '');
    setText('confirmRelease', remove ? 'Remover exceção' : 'Confirmar desbloqueio');
    updateReleaseExplanation(); el('releaseDialog').showModal(); el('releaseReason').focus();
  }
  function updateReleaseExplanation() {
    setText('releaseExplanation', pending?.kind === 'remove_exception' ? 'Ao remover esta exceção, o bloqueio volta se ainda estiver vigente. O histórico de alertas e ações permanece visível.' : el('releaseMode').value === 'exception' ?
      'Use somente após confirmar a legitimidade. A exceção vale para este IP, tipo e interface, inclusive em novas detecções, até remoção manual. Os alertas continuam visíveis.' :
      'Uma nova detecção pode bloquear novamente antes do prazo. Após 15 minutos simulados, o bloqueio original volta se ainda estiver vigente.');
  }
  function closeReleaseDialog() {
    const request = pending; pending = null; el('releaseDialog').close();
    if (request?.eventId) [...el('incidentRows').querySelectorAll('[data-event-id]')].find(button => button.dataset.eventId === request.eventId)?.focus({ preventScroll: true });
    else if (request?.kind === 'remove_exception') [...el('exceptionList').querySelectorAll('[data-exception-id]')].find(button => button.dataset.exceptionId === request.record.id)?.focus({ preventScroll: true });
  }
  el('releaseMode').addEventListener('change', updateReleaseExplanation);
  el('cancelRelease').addEventListener('click', closeReleaseDialog);
  el('releaseDialog').addEventListener('cancel', event => { event.preventDefault(); closeReleaseDialog(); });
  el('confirmRelease').addEventListener('click', () => {
    if (!pending) return;
    const request = pending, reason = el('releaseReason').value;
    const result = request.kind === 'remove_exception' ? M.removeException(state, { exceptionId: request.record.id, reason, confirmed: true }) :
      M.release(state, { blockId: request.blockId, expectedRevision: request.expectedRevision, mode: el('releaseMode').value, minutes: 15, reason, confirmed: true });
    if (result.state === state) {
      const errors = { invalid_reason: 'Informe um motivo de 3 a 160 caracteres, sem quebras de linha.', stale_revision: 'O bloqueio mudou durante a confirmação. Cancele e reveja a revisão atual.',
        already_released: 'Este bloqueio já foi liberado. Cancele e consulte o estado atual.', block_not_active: 'Este bloqueio já não está ativo.', exception_not_found: 'Esta exceção já foi removida.' };
      setText('releaseError', errors[result.status] || 'Não foi possível registrar esta ação simulada.'); return;
    }
    state = result.state; closeReleaseDialog(); render(); startTimer();
    const message = auditLabel(result.record) + ': ' + scopeLabel(result.record) + ' · ' + result.record.ip + ' / ' + result.record.iface + '. Nenhuma regra real foi alterada.';
    setText('operationStatus', message); setText('liveStatus', message);
    if (request.eventId) [...el('incidentRows').querySelectorAll('[data-event-id]')].find(button => button.dataset.eventId === request.eventId)?.focus({ preventScroll: true });
  });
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
    setText('operationStatus', 'Cenário reiniciado; ações manuais e exceções da demonstração foram apagadas.');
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
      if (state.elapsed >= M.scenarioEnd(state)) { clearInterval(timer); timer = null; }
    }, 1000);
  }
  startTimer();
})();
