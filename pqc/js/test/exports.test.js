// Package entry points: consumers import `xlayer-pqc/slh-dsa` and
// `xlayer-pqc/ml-dsa`, never file paths. ML-DSA needs `npm run build:ml-dsa`.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import * as localMlDsa from '../ml-dsa/index.js';
import * as local from '../slh-dsa/index.js';

test('xlayer-pqc/slh-dsa resolves to the SLH-DSA SDK', async () => {
  // Self-reference through package.json `exports`, as an installed consumer would.
  const pkg = await import('xlayer-pqc/slh-dsa');
  assert.deepEqual(Object.keys(pkg).sort(), Object.keys(local).sort());
  assert.equal(pkg.sign, local.sign);
  assert.equal(pkg.SIG_LEN, 7856);
});

test('xlayer-pqc/ml-dsa resolves to the ML-DSA SDK', async () => {
  const pkg = await import('xlayer-pqc/ml-dsa');
  assert.deepEqual(Object.keys(pkg).sort(), Object.keys(localMlDsa).sort());
  assert.equal(pkg.verify, localMlDsa.verify);
  assert.equal(pkg.SIG_LEN, 3309);
});

test('the package has no root entry point', async () => {
  await assert.rejects(import('xlayer-pqc'), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' });
});
