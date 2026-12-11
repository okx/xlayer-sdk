// Runs in its own process (node --test isolates files), before any init().

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

import { SigningKey, estimateGas, init, isMlDsaError, keygenFromSeed, verify } from '../index.js';

test('calls before init() throw NotInitialized', () => {
  const notReady = (err) => isMlDsaError(err) && err.code === 'NotInitialized';
  assert.throws(() => keygenFromSeed(new Uint8Array(32)), notReady);
  assert.throws(() => SigningKey.generate(), notReady);
  assert.throws(() => verify(new Uint8Array(1952), new Uint8Array(), new Uint8Array(3309)), notReady);
  assert.throws(() => estimateGas(32), notReady);
});

test('a failed init() can be retried', async () => {
  await assert.rejects(init(new Uint8Array([0, 1, 2, 3])));
  assert.throws(() => estimateGas(32), (err) => isMlDsaError(err) && err.code === 'NotInitialized');
});

test('init() accepts explicit wasm bytes', async () => {
  const bytes = await readFile(new URL('../pkg/xlayer_ml_dsa_wasm_bg.wasm', import.meta.url));
  await Promise.all([init(bytes), init()]);
  assert.equal(estimateGas(32), 9006);
  assert.equal(keygenFromSeed(new Uint8Array(32)).publicKey.length, 1952);
});
