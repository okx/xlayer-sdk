// keygen -> sign -> encode precompile calldata -> eth_call request.
//
//   node examples/slh-dsa-precompile-call.mjs               # prints a summary
//   node examples/slh-dsa-precompile-call.mjs call.json     # also writes the eth_call JSON-RPC body
//   curl -s -X POST "$XLAYER_RPC_URL" -H 'Content-Type: application/json' -d @call.json
//
// The `result` of that call is the 32-byte output word; decode it with `decodeOutput`.

import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';

import {
  decodeOutput,
  encodeOutput,
  encodeVerifyInput,
  ethCallRequest,
  generate,
  INPUT_LEN,
  sign,
  SLH_DSA_PRECOMPILE_ADDRESS_HEX,
  SLH_DSA_PRECOMPILE_GAS,
  toHex,
  verifyInput,
} from '../slh-dsa/index.js';

// 1. Fresh keypair from the platform CSPRNG. Use `keygenFromSeed(seed)` to
//    restore a keypair from a stored 48-byte seed instead.
const { secretKey, publicKey } = generate();

// 2. The precompile verifies a 32-byte message, typically a digest.
const msg = new Uint8Array(createHash('sha256').update('hello xlayer').digest());
const sig = sign(secretKey, msg);
secretKey.fill(0); // done with the secret key

// 3. Calldata for the precompile: pk(32) || msg(32) || sig(7856).
const calldata = encodeVerifyInput(publicKey, msg, sig);
if (calldata.length !== INPUT_LEN || !verifyInput(calldata)) throw new Error('local verification failed');

console.log(`public key      : ${toHex(publicKey)}`);
console.log(`message         : ${toHex(msg)}`);
console.log(`signature bytes : ${sig.length}`);
console.log(`calldata bytes  : ${calldata.length}`);
console.log(`precompile      : ${SLH_DSA_PRECOMPILE_ADDRESS_HEX} (gas ${SLH_DSA_PRECOMPILE_GAS})`);

// 4. eth_call request body.
const body = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_call', params: [ethCallRequest(calldata), 'latest'] });
const out = process.argv[2];
if (out) {
  writeFileSync(out, body);
  console.log(`eth_call body   : written to ${out}`);
} else {
  console.log('eth_call body   : pass an output path to write it to a file');
}

// 5. Decoding the precompile's 32-byte result word (raw bytes or the eth_call hex result).
console.log(`expected result : ${toHex(encodeOutput(true))}`);
console.log(`decoded         : ${decodeOutput(toHex(encodeOutput(true)))}`);
