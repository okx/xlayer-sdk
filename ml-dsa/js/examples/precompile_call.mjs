// keygen -> sign -> encode precompile calldata -> eth_call request.
//
//   npm run build                                  # once, builds pkg/
//   node examples/precompile_call.mjs              # prints a summary
//   node examples/precompile_call.mjs call.json    # also writes the eth_call JSON-RPC body
//   curl -s -X POST "$XLAYER_RPC_URL" -H 'Content-Type: application/json' -d @call.json
//
// The `result` of that call is the 32-byte output word; decode it with
// `decodeOutput(result)`. The precompile only exists on networks where it is
// enabled.

import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';

import {
  ML_DSA_PRECOMPILE_ADDRESS,
  MIN_INPUT_LEN,
  decodeOutput,
  encodeOutput,
  encodeVerifyInput,
  estimateGas,
  ethCallRequest,
  generateKeyPair,
  init,
  toHex,
  verifyInput,
} from '../index.js';

await init();

// 1. Fresh keypair from the platform CSPRNG. Use `keygenFromSeed(seed)` to
//    restore a keypair from a stored 32-byte seed instead.
const { signingKey, publicKey } = generateKeyPair();

// 2. Any message length works; a 32-byte digest keeps the gas at 9006.
const msg = new Uint8Array(createHash('sha3-256').update('hello xlayer').digest());
const sig = signingKey.sign(msg);
signingKey.free();

// 3. Calldata for the precompile: pk(1952) || sig(3309) || msg.
const calldata = encodeVerifyInput(publicKey, sig, msg);
if (calldata.length !== MIN_INPUT_LEN + msg.length || !verifyInput(calldata)) {
  throw new Error('local verification failed');
}

console.log(`public key      : ${toHex(publicKey).slice(0, 18)}.. (${publicKey.length} bytes)`);
console.log(`message         : ${toHex(msg)}`);
console.log(`signature bytes : ${sig.length}`);
console.log(`calldata bytes  : ${calldata.length}`);
console.log(`precompile      : ${ML_DSA_PRECOMPILE_ADDRESS} (gas ${estimateGas(msg.length)}, not final)`);

// 4. eth_call request body.
const out = process.argv[2];
if (out) {
  writeFileSync(out, JSON.stringify(ethCallRequest(calldata)));
  console.log(`eth_call body   : written to ${out}`);
} else {
  console.log('eth_call body   : pass an output path to write it to a file');
}

// 5. Decoding the precompile's 32-byte result word.
const expected = toHex(encodeOutput(true));
console.log(`expected result : ${expected}`);
if (decodeOutput(expected) !== true) throw new Error('decodeOutput failed');
