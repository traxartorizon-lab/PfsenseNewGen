import test from 'node:test';
import assert from 'node:assert/strict';
import { Readable } from 'node:stream';
import { readJsonLines, readBoundedJson } from '../lib/io.mjs';

const collect = async iterable => { const out = []; for await (const item of iterable) out.push(item); return out; };

test('JSONL parses split UTF-8, CRLF and final line without newline', async () => {
  const data = Buffer.from('{"name":"ação"}\r\n\n{"x":2}');
  const chunks = [...data].map(byte => Buffer.from([byte]));
  assert.deepEqual(await collect(readJsonLines(Readable.from(chunks))), [{ name: 'ação' }, { x: 2 }]);
});

test('oversized JSONL is rejected across chunks before newline or parsing', async () => {
  const stream = Readable.from([Buffer.alloc(10, 32), Buffer.alloc(10, 32), Buffer.from('\n')]);
  await assert.rejects(collect(readJsonLines(stream, 16)), /fixture_line_too_large/);
});

test('malformed JSON and invalid UTF-8 do not expose source text in errors', async () => {
  for (const content of [Buffer.from('{"secret":"private-value", bad}'), Buffer.from([0x7b, 0x22, 0xff, 0x22, 0x7d])]) {
    await assert.rejects(collect(readJsonLines(Readable.from([content]))), error => error.message === 'invalid_fixture_json');
  }
});

test('configuration is parsed only within its byte limit', () => {
  const path = new URL('../config/lab.json', import.meta.url);
  assert.equal(readBoundedJson(path).mode, 'simulate');
  assert.throws(() => readBoundedJson(path, 10), /config_too_large/);
});
