// keygen -> sign -> encode precompile calldata -> eth_call request.
//
//   npm run build:ml-dsa                                         # once, builds ml-dsa/pkg/
//   node examples/ml-dsa-precompile-call.mjs                     # prints a summary
//   node examples/ml-dsa-precompile-call.mjs --json > call.json  # eth_call JSON-RPC body on stdout
//   curl -s -X POST "$XLAYER_RPC_URL" -H 'Content-Type: application/json' -d @call.json
//
// The summary goes to stderr, so stdout carries only the JSON body.
//
// The `result` of that call is the 32-byte output word; decode it with
// `decodeOutput(result)`. The precompile only exists on networks where it is
// enabled.

import { createHash } from 'node:crypto';

import {
  decodeOutput,
  encodeOutput,
  encodeVerifyInput,
  estimateGas,
  ethCallRequest,
  generate,
  init,
  MIN_INPUT_LEN,
  ML_DSA_PRECOMPILE_ADDRESS_HEX,
  toHex,
  verifyInput,
} from '../ml-dsa/index.js';

await init();

// 1. Fresh keypair from the platform CSPRNG. Use `keygenFromSeed(seed)` to
//    restore a keypair from a stored 32-byte seed instead.
const { signingKey, publicKey } = generate();

// 2. Any message length works; a 32-byte digest keeps the gas at 9006.
const msg = new Uint8Array(createHash('sha3-256').update('hello xlayer').digest());
const sig = signingKey.sign(msg);
signingKey.free();

// 3. Calldata for the precompile: pk(1952) || sig(3309) || msg.
const calldata = encodeVerifyInput(publicKey, sig, msg);
if (calldata.length !== MIN_INPUT_LEN + msg.length || !verifyInput(calldata)) {
  throw new Error('local verification failed');
}

console.error(`public key      : ${toHex(publicKey).slice(0, 18)}.. (${publicKey.length} bytes)`);
console.error(`message         : ${toHex(msg)}`);
console.error(`signature bytes : ${sig.length}`);
console.error(`calldata bytes  : ${calldata.length}`);
console.error(`precompile      : ${ML_DSA_PRECOMPILE_ADDRESS_HEX} (gas ${estimateGas(msg.length)}, not final)`);

// 4. eth_call request body.
if (process.argv.includes('--json')) {
  const body = { jsonrpc: '2.0', id: 1, method: 'eth_call', params: [ethCallRequest(calldata), 'latest'] };
  console.log(JSON.stringify(body));
} else {
  console.error('eth_call body   : pass --json to print it on stdout');
}

// 5. Decoding the precompile's 32-byte result word.
const expected = toHex(encodeOutput(true));
console.error(`expected result : ${expected}`);
if (decodeOutput(expected) !== true) throw new Error('decodeOutput failed');
