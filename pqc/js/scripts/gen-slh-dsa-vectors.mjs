// Writes SLH-DSA-SHA2-128s cross-implementation vectors produced by the JS SDK.
// The Rust SDK checks them in `../rust/slh-dsa/tests/js_vectors.rs`; the Rust
// generator (`cargo run --example cross_vectors`) writes the same format.
//
//   node scripts/gen-slh-dsa-vectors.mjs <out.json>            # fixed TEST-ONLY seeds (committed)
//   node scripts/gen-slh-dsa-vectors.mjs --random <out.json>   # fresh random keys and messages
//
// Every seed and secret key in the output is a TEST-ONLY fixture: never use
// them for real keys. Random-mode files hold throwaway keys; delete them after use.

import { createHash, randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';

import {
  encodeVerifyInput,
  keygenFromSeed,
  MSG_LEN,
  SEED_LEN,
  sign,
  signHedged,
  toHex,
} from '../slh-dsa/index.js';

const FIXED_COUNT = 4;
const RANDOM_COUNT = 3;

/** TEST-ONLY seed for fixed vector `i`: byte j = (48 * i + j) mod 256. Vector 0 is 0x00..0x2f. */
function fixedSeed(i) {
  return Uint8Array.from({ length: SEED_LEN }, (_, j) => (SEED_LEN * i + j) & 0xff);
}

/** TEST-ONLY message for fixed vector `i`. */
function fixedMessage(i) {
  const patterns = [
    (j) => 0xa0 + j, // 0xa0..0xbf, same as the Rust unit tests
    () => 0x00,
    () => 0xff,
    (j) => (13 * j + 101) & 0xff,
  ];
  return Uint8Array.from({ length: MSG_LEN }, (_, j) => patterns[i](j));
}

function vector(id, seed, message) {
  const { secretKey, publicKey } = keygenFromSeed(seed);
  const signature = sign(secretKey, message);
  const hedgedSignature = signHedged(secretKey, message);
  const calldata = encodeVerifyInput(publicKey, message, signature);
  return {
    id,
    seed: toHex(seed),
    secretKey: toHex(secretKey),
    publicKey: toHex(publicKey),
    message: toHex(message),
    signature: toHex(signature),
    hedgedSignature: toHex(hedgedSignature),
    calldataSha256: `0x${createHash('sha256').update(calldata).digest('hex')}`,
  };
}

function main(argv) {
  const random = argv[0] === '--random';
  const out = random ? argv[1] : argv[0];
  if (!out || argv.length !== (random ? 2 : 1)) {
    console.error('usage: gen-slh-dsa-vectors.mjs [--random] <out.json>');
    return 2;
  }
  const count = random ? RANDOM_COUNT : FIXED_COUNT;
  const vectors = [];
  for (let i = 0; i < count; i++) {
    const seed = random ? new Uint8Array(randomBytes(SEED_LEN)) : fixedSeed(i);
    const message = random ? new Uint8Array(randomBytes(MSG_LEN)) : fixedMessage(i);
    vectors.push(vector(i, seed, message));
  }
  const doc = {
    generator: 'xlayer-pqc/slh-dsa (js)',
    parameterSet: 'SLH-DSA-SHA2-128s',
    mode: random ? 'random' : 'fixed',
    note: 'TEST-ONLY keys. signature = deterministic pure slh-sign with empty context; hedgedSignature = hedged variant.',
    vectors,
  };
  writeFileSync(out, `${JSON.stringify(doc, null, 2)}\n`, { mode: 0o600 });
  console.log(`wrote ${vectors.length} ${doc.mode} vectors to ${out}`);
  return 0;
}

process.exitCode = main(process.argv.slice(2));
