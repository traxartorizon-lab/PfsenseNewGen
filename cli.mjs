import { createReadStream } from 'node:fs';
import { PolicyEngine } from './lib/engine.mjs';
import { readBoundedJson, readJsonLines } from './lib/io.mjs';

// Local simulation only. Each JSONL envelope contains {receivedAt, collectorId,event}.
// collectorId here is a test fixture identity, NOT network authentication.
const [configPath, fixturePath] = process.argv.slice(2);
if (!configPath || !fixturePath) {
  process.stderr.write('Usage: node cli.mjs config/lab.json fixtures/suspicions.jsonl\n');
  process.exitCode = 2;
} else {
  try {
    const engine = new PolicyEngine(readBoundedJson(configPath));
    process.stdout.write(JSON.stringify({ type: 'rule_plan', ...engine.rulePlan() }) + '\n');
    const lines = readJsonLines(createReadStream(fixturePath, { highWaterMark: 8192 }));
    let lastNow;
    for await (const envelope of lines) {
      const now = Date.parse(envelope.receivedAt);
      const result = engine.ingest(envelope.event, { collectorId: envelope.collectorId }, now);
      lastNow = now;
      process.stdout.write(JSON.stringify(result) + '\n');
    }
    if (lastNow !== undefined) process.stdout.write(JSON.stringify({ type: 'snapshot', ...engine.snapshot(lastNow) }) + '\n');
  } catch (error) {
    const safeReason = /^(?:[a-z_]+|invalid_config:[a-zA-Z]+)$/.test(error.message) ? error.message : 'invalid_simulation_input';
    process.stderr.write(`Simulation failed: ${safeReason}\n`);
    process.exitCode = 1;
  }
}
