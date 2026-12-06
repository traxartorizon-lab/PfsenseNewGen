import { openSync, readSync, closeSync } from 'node:fs';

const decoder = new TextDecoder('utf-8', { fatal: true });
function parseJson(bytes) {
  try { return JSON.parse(decoder.decode(bytes)); }
  catch { throw new Error('invalid_fixture_json'); }
}

export function readBoundedJson(path, maxBytes = 65536) {
  const fd = openSync(path, 'r');
  try {
    const bytes = Buffer.alloc(maxBytes + 1);
    let size = 0;
    while (size < bytes.length) {
      const count = readSync(fd, bytes, size, bytes.length - size, null);
      if (!count) break;
      size += count;
    }
    if (size > maxBytes) throw new Error('config_too_large');
    return parseJson(bytes.subarray(0, size));
  } finally { closeSync(fd); }
}

// Reject a long line before constructing its full decoded string or JSON object.
export async function* readJsonLines(stream, maxLineBytes = 16384) {
  if (!Number.isSafeInteger(maxLineBytes) || maxLineBytes <= 0 || maxLineBytes > 65536) throw new Error('invalid_line_limit');
  let chunks = [];
  let size = 0;
  function append(chunk) {
    if (size + chunk.length > maxLineBytes) throw new Error('fixture_line_too_large');
    chunks.push(chunk);
    size += chunk.length;
  }
  function consume() {
    let bytes = Buffer.concat(chunks, size);
    chunks = [];
    size = 0;
    if (bytes.at(-1) === 13) bytes = bytes.subarray(0, bytes.length - 1);
    return bytes;
  }
  for await (const raw of stream) {
    const chunk = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
    let start = 0;
    for (;;) {
      const end = chunk.indexOf(10, start);
      if (end < 0) { append(chunk.subarray(start)); break; }
      append(chunk.subarray(start, end));
      const line = consume();
      if (line.toString('utf8').trim()) yield parseJson(line);
      start = end + 1;
    }
  }
  if (size) {
    const line = consume();
    if (line.toString('utf8').trim()) yield parseJson(line);
  }
}
