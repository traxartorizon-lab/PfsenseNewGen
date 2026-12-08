import { createReadStream, existsSync, mkdirSync, realpathSync, writeFileSync } from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash } from 'node:crypto';
import { PolicyEngine } from './lib/engine.mjs';
import { AnalysisLedger, canonicalJson } from './lib/analysis.mjs';
import { normalizeEve } from './lib/suricata.mjs';
import { readBoundedJson, readJsonLines } from './lib/io.mjs';

const runFile = promisify(execFile);
const project = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
if (args.length > 1 || (args.length === 1 && args[0] !== '--openai')) {
  process.stderr.write('Usage: node analysis-demo.mjs [--openai]\n'); process.exitCode = 2;
} else {
  try {
    const online = args[0] === '--openai';
    if (online && readBoundedJson(join(project, 'SECURITY-NODE.json')).networkAnalysisApproved !== true) {
      throw new Error('node_security_review_pending');
    }
    const policy = readBoundedJson(join(project, 'config/lab.json'));
    const source = readBoundedJson(join(project, 'config/suricata-lab.json'));
    const engine = new PolicyEngine(policy);
    const revision = 'suricata-' + createHash('sha256').update(canonicalJson(source)).digest('hex').slice(0, 24);
    const ledger = new AnalysisLedger(engine, { sourceRevision: revision });
    const output = value => process.stdout.write(JSON.stringify(value) + '\n');
    const unknownIds = [];
    output({ type: 'mode', applicationStatus: 'simulation_only', source: 'synthetic_retimed_eve', backend: online ? 'openai_explicit' : 'offline_fixture', sensorAuthenticationImplemented: false });
    // The LAB fixture clock is never accepted as a production receive clock.
    // Only this explicit demonstration retimes its synthetic observations.
    for await (const envelope of readJsonLines(createReadStream(join(project, 'fixtures/eve.synthetic.jsonl')))) {
      const now = Date.now();
      const record = { ...envelope.record, timestamp: new Date(now).toISOString() };
      const normalized = normalizeEve(record, envelope.channel, source);
      if (normalized.status === 'rejected') { output({ type: 'normalization_rejected', reason: normalized.reason }); continue; }
      const stored = ledger.record(normalized, envelope.channel, now);
      if (normalized.status === 'evidence_only' && normalized.analysisCandidates.length) unknownIds.push(normalized.evidence.evidenceId);
      output({ type: 'observation', evidenceId: stored.evidenceId, normalization: normalized.status,
        candidates: normalized.analysisCandidates.length, prevention: stored.prevention?.status ?? 'not_eligible' });
    }
    const packet = ledger.createPacket(Date.now());
    output({ type: 'analysis_packet', packetId: packet.packetId, digest: packet.digest, events: packet.events.length,
      candidates: packet.candidates.length, expiresAt: packet.expiresAt, literalIpsIncluded: false });
    const filename = process.platform === 'win32' ? 'artex-analysis.exe' : process.platform === 'freebsd' ? 'artex-analysis-freebsd-amd64' : 'artex-analysis';
    const binary = join(project, 'artex-analysis', filename);
    if (!existsSync(binary)) throw new Error('analyzer_binary_not_built');
    const childEnv = {};
    for (const key of ['SystemRoot', 'WINDIR', 'TEMP', 'TMP']) if (process.env[key]) childEnv[key] = process.env[key];
    childEnv.GOMEMLIMIT = '64MiB';
    let childArgs;
    if (online) {
      if (!process.env.OPENAI_API_KEY || !process.env.ARTEX_LLM_MODEL) throw new Error('provider_not_configured');
      childEnv.OPENAI_API_KEY = process.env.OPENAI_API_KEY;
      childEnv.ARTEX_LLM_MODEL = process.env.ARTEX_LLM_MODEL;
      childArgs = ['--openai'];
    } else {
      const tools = join(project, '.tools'); mkdirSync(tools, { recursive: true });
      const directory = join(tools, 'analysis-demo'); mkdirSync(directory, { recursive: true });
      const actual = realpathSync(directory), boundary = realpathSync(project);
      const inside = relative(boundary, actual);
      if (!inside || inside.startsWith('..') || resolve(boundary, inside) !== actual) throw new Error('invalid_demo_directory');
      const response = { schemaVersion: 1, packetId: packet.packetId, packetDigest: packet.digest, classification: 'suspicious',
        findings: packet.candidates.filter(c => c.evidenceIds.some(id => unknownIds.includes(id))).map(c => ({
          evidenceIds: c.evidenceIds, candidateId: c.id, action: c.action, risk: 'suspected',
          reason: 'Resposta sintética para exercitar a validação; não gerada por um modelo.'
        })), summary: 'Cenário offline: intenções preventivas locais e triagem sintética dos alertas não aprovados.' };
      const fixture = join(actual, 'response.json');
      writeFileSync(fixture, JSON.stringify(response), { encoding: 'utf8', mode: 0o600 });
      childArgs = ['--fixture-response', fixture];
    }
    const pending = runFile(binary, childArgs, { cwd: project, env: childEnv, timeout: 25000, maxBuffer: 131072, windowsHide: true });
    pending.child.stdin.end(JSON.stringify(packet));
    let stdout;
    try { ({ stdout } = await pending); } catch { throw new Error('analysis_process_failed'); }
    let decision;
    try { decision = JSON.parse(stdout); } catch { throw new Error('invalid_analysis_output'); }
    const result = ledger.applyDecision(decision, Date.now());
    output({ type: 'analysis_result', backend: online ? 'openai' : 'synthetic_fixture', ...result });
    output({ type: 'final_policy_snapshot', ...engine.snapshot(Date.now()) });
    if (result.status !== 'accepted') process.exitCode = 1;
  } catch (error) {
    const reason = typeof error.message === 'string' && /^[a-z_]+$/.test(error.message) ? error.message : 'analysis_demo_failed';
    process.stderr.write(JSON.stringify({ status: 'unavailable', reason, applicationStatus: 'simulation_only' }) + '\n');
    process.exitCode = 1;
  }
}
