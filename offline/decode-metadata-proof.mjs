// SPDX-License-Identifier: AGPL-3.0-only
import {resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

// Decode only a canonical, unpadded RFC 4648 encoding of a SHA-256 digest.
// No files, image metadata or network responses are used to derive the proof.
export function decodeMetadataProof(proof) {
  if (typeof proof !== 'string' || !/^[A-Z2-7]{51}[AQ]$/.test(proof)) {
    throw new Error('invalid_metadata_proof');
  }
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0, value = 0;
  const bytes = [];
  for (const character of proof) {
    value = (value << 5) | alphabet.indexOf(character);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 255);
      value &= (1 << bits) - 1;
    }
  }
  if (bytes.length !== 32 || bits !== 4 || value !== 0) {
    throw new Error('invalid_metadata_proof');
  }
  return Buffer.from(bytes).toString('hex');
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    if (process.argv.length !== 3) throw new Error('invalid_metadata_proof');
    process.stdout.write(JSON.stringify({metadataSha256: decodeMetadataProof(process.argv[2])}) + '\n');
  } catch {
    process.stderr.write('invalid_metadata_proof\n');
    process.exitCode = 64;
  }
}
