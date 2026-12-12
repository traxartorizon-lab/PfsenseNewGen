// SPDX-License-Identifier: AGPL-3.0-only
import test from 'node:test';
import assert from 'node:assert/strict';
import {decodeMetadataProof} from './decode-metadata-proof.mjs';

test('console proof decodes known 256-bit vectors', () => {
  assert.equal(decodeMetadataProof('A'.repeat(52)), '00'.repeat(32));
  assert.equal(decodeMetadataProof('7'.repeat(51) + 'Q'), 'ff'.repeat(32));
  assert.equal(decodeMetadataProof('4OYMIQUY7QOBJGX36TEJS35ZEQT24QPEMSNZGTFESWMRW6CSXBKQ'),
    'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
});

test('console proof refuses ambiguous, noncanonical or malformed input', () => {
  for (const proof of [null, undefined, 1, {}, '', 'A'.repeat(51), 'A'.repeat(53),
    'A'.repeat(51) + 'B', '0' + 'A'.repeat(51), '1' + 'A'.repeat(51),
    'a'.repeat(52), 'A'.repeat(52) + '=', 'A'.repeat(52) + '\n']) {
    assert.throws(() => decodeMetadataProof(proof), /invalid_metadata_proof/);
  }
});
