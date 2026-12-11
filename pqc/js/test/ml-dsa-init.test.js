// xlayer-pqc/ml-dsa before init(). Runs in its own process (node --test
// isolates files), so nothing has loaded the WebAssembly yet.

import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';

import {
  ErrorCode,
  estimateGas,
  init,
  keygenFromSeed,
  MlDsaError,
  SigningKey,
  verify,
} from '../ml-dsa/index.js';

const notReady = (err) => err instanceof MlDsaError && err.code === ErrorCode.NOT_INITIALIZED;

test('calls before init() throw NOT_INITIALIZED', () => {
  assert.throws(() => keygenFromSeed(new Uint8Array(32)), notReady);
  assert.throws(() => SigningKey.generate(), notReady);
  assert.throws(() => verify(new Uint8Array(1952), new Uint8Array(), new Uint8Array(3309)), notReady);
  assert.throws(() => estimateGas(32), notReady);
});

test('a failed init() can be retried', async () => {
  await assert.rejects(init(new Uint8Array([0, 1, 2, 3])));
  assert.throws(() => estimateGas(32), notReady);
});

test('init() accepts explicit wasm bytes', async () => {
  const bytes = await readFile(new URL('../ml-dsa/pkg/xlayer_ml_dsa_wasm_bg.wasm', import.meta.url));
  await Promise.all([init(bytes), init()]);
  assert.equal(estimateGas(32), 9006);
  assert.equal(keygenFromSeed(new Uint8Array(32)).publicKey.length, 1952);
});
