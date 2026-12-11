// Package entry points: consumers import `xlayer-pqc/slh-dsa`, never file paths.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import * as local from '../slh-dsa/index.js';

test('xlayer-pqc/slh-dsa resolves to the SLH-DSA SDK', async () => {
  // Self-reference through package.json `exports`, as an installed consumer would.
  const pkg = await import('xlayer-pqc/slh-dsa');
  assert.deepEqual(Object.keys(pkg).sort(), Object.keys(local).sort());
  assert.equal(pkg.sign, local.sign);
  assert.equal(pkg.SIG_LEN, 7856);
});

test('the package has no root entry point', async () => {
  await assert.rejects(import('xlayer-pqc'), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' });
});
