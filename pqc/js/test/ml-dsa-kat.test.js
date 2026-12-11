// Known-answer tests for xlayer-pqc/ml-dsa against public ML-DSA-65 vectors.
// Needs the WebAssembly build: `npm run build:ml-dsa`.
//
// PUBLIC TEST VECTORS — NOT SECRETS. Shared with the Rust SDK:
// ../../rust/ml-dsa/tests/vectors/ (NIST ACVP-Server ML-DSA FIPS204 keyGen / sigGen /
// sigVer ML-DSA-65 subsets and C2SP Wycheproof mldsa_65_verify_test; each file
// records its source URL and the SHA-256 of the original download).
//
// The JS SDK only exposes pure ML-DSA with an empty context (what the
// precompile verifies): empty-context vectors must give the expected result,
// and every signature made with a non-empty context must be rejected.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { before, test } from 'node:test';

import {
  encodeVerifyInput,
  ErrorCode,
  fromHex,
  init,
  keygenFromSeed,
  MlDsaError,
  SigningKey,
  toHex,
  verify,
  verifyInput,
} from '../ml-dsa/index.js';

const load = (name) =>
  JSON.parse(readFileSync(new URL(`../../rust/ml-dsa/tests/vectors/${name}`, import.meta.url), 'utf8'));

before(() => init());

test('ACVP keyGen (25 vectors)', () => {
  let n = 0;
  for (const g of load('acvp_mldsa65_keygen.json').testGroups) {
    assert.equal(g.parameterSet, 'ML-DSA-65');
    for (const t of g.tests) {
      const { signingKey, publicKey } = keygenFromSeed(fromHex(t.seed));
      assert.equal(toHex(publicKey), `0x${t.pk.toLowerCase()}`, `tcId ${t.tcId}`);
      assert.equal(toHex(signingKey.toBytes()), `0x${t.sk.toLowerCase()}`, `tcId ${t.tcId}`);
      const parsed = SigningKey.fromBytes(fromHex(t.sk), publicKey);
      assert.deepEqual(parsed.publicKey, publicKey);
      parsed.free();
      signingKey.free();
      n++;
    }
  }
  assert.equal(n, 25);
});

test('ACVP sigGen external/pure (30 vectors)', () => {
  let [n, det, emptyCtx] = [0, 0, 0];
  for (const g of load('acvp_mldsa65_siggen.json').testGroups) {
    for (const t of g.tests) {
      const pk = fromHex(t.pk);
      const msg = fromHex(t.message);
      const sig = fromHex(t.signature);
      if (t.context === '') {
        assert.ok(verify(pk, msg, sig), `tcId ${t.tcId}`);
        assert.ok(verifyInput(encodeVerifyInput(pk, sig, msg)), `tcId ${t.tcId}`);
        emptyCtx++;
        if (g.deterministic) {
          const sk = SigningKey.fromBytes(fromHex(t.sk), pk);
          assert.deepEqual(sk.signDeterministic(msg), sig, `tcId ${t.tcId}`);
          sk.free();
          det++;
        }
      } else {
        assert.equal(verify(pk, msg, sig), false, `tcId ${t.tcId}: non-empty context`);
      }
      n++;
    }
  }
  assert.deepEqual([n, det, emptyCtx], [30, 1, 2]);
});

test('ACVP sigVer external/pure (15 vectors)', () => {
  let [n, emptyCtx] = [0, 0];
  for (const g of load('acvp_mldsa65_sigver.json').testGroups) {
    for (const t of g.tests) {
      const got = verify(fromHex(t.pk), fromHex(t.message), fromHex(t.signature));
      if (t.context === '') {
        assert.equal(got, t.testPassed, `tcId ${t.tcId} (${t.reason})`);
        emptyCtx++;
      } else {
        assert.equal(got, false, `tcId ${t.tcId}: non-empty context`);
      }
      n++;
    }
  }
  assert.deepEqual([n, emptyCtx], [15, 1]);
});

test('Wycheproof mldsa_65_verify (210 vectors)', () => {
  const file = load('wycheproof_mldsa_65_verify_test.json');
  assert.equal(file.algorithm, 'ML-DSA-65');
  let [emptyCtx, withCtx, valid] = [0, 0, 0];
  for (const g of file.testGroups) {
    const pk = fromHex(g.publicKey);
    for (const t of g.tests) {
      const msg = fromHex(t.msg);
      const sig = fromHex(t.sig);
      let got;
      try {
        got = verify(pk, msg, sig);
      } catch (err) {
        // Wrong-length keys / signatures are typed errors, i.e. invalid.
        assert.ok(err instanceof MlDsaError && err.code === ErrorCode.INVALID_LENGTH, `tcId ${t.tcId}`);
        got = false;
      }
      if (t.ctx === undefined || t.ctx === '') {
        assert.equal(got, t.result === 'valid', `tcId ${t.tcId} (${t.comment})`);
        emptyCtx++;
        valid += Number(got);
      } else {
        assert.equal(got, false, `tcId ${t.tcId}: non-empty context`);
        withCtx++;
      }
    }
  }
  assert.deepEqual([emptyCtx, withCtx, valid], [203, 7, 77]);
});
