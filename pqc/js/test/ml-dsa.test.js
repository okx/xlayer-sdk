// Tests for xlayer-pqc/ml-dsa; mirrors ../../rust/ml-dsa/tests/{sdk,kat}.rs.
//
// Needs the WebAssembly build: `npm run build:ml-dsa`.
// All seeds in this file are TEST-ONLY fixtures, never use them for real keys.
//
// The known-answer vectors are PUBLIC TEST VECTORS — NOT SECRETS, shared with
// the Rust SDK: ../../rust/ml-dsa/tests/vectors/ (NIST ACVP-Server ML-DSA
// FIPS204 keyGen / sigGen / sigVer ML-DSA-65 subsets and C2SP Wycheproof
// mldsa_65_verify_test; each file records its source URL and the SHA-256 of
// the original download). The SDK only exposes pure ML-DSA with an empty
// context (what the precompile verifies): empty-context vectors must give the
// expected result, and every signature made with a non-empty context must be
// rejected.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { before, describe, test } from 'node:test';
import { inspect } from 'node:util';

import * as sdk from '../ml-dsa/index.js';
import {
  BASE_GAS,
  decodeOutput,
  decodeVerifyInput,
  encodeOutput,
  encodeVerifyInput,
  ErrorCode,
  estimateGas,
  ethCallRequest,
  fromHex,
  GAS_PER_WORD,
  generate,
  init,
  keygenFromSeed,
  MIN_INPUT_LEN,
  ML_DSA_PRECOMPILE_ADDRESS_HEX,
  MlDsaError,
  OUTPUT_LEN,
  PK_LEN,
  precompileAddress,
  SEED_LEN,
  SIG_LEN,
  sign,
  signDeterministic,
  SigningKey,
  SK_LEN,
  toHex,
  verify,
  verifyInput,
} from '../ml-dsa/index.js';
import { constants as wasmConstants } from '../ml-dsa/pkg/xlayer_ml_dsa_wasm.js';

/** TEST-ONLY seed: bytes 0x00..0x1f. */
const testSeed = () => Uint8Array.from({ length: SEED_LEN }, (_, i) => i);
/** TEST-ONLY message: bytes 0xa0..0xbf (a 32-byte "digest"). */
const testMsg = () => Uint8Array.from({ length: 32 }, (_, i) => 0xa0 + i);

let f;

function mlDsaError(code, extra = {}) {
  return (err) => {
    assert.ok(err instanceof MlDsaError, String(err));
    assert.equal(err.code, code);
    for (const [k, v] of Object.entries(extra)) assert.equal(err[k], v, k);
    return true;
  };
}

const load = (name) =>
  JSON.parse(readFileSync(new URL(`../../rust/ml-dsa/tests/vectors/${name}`, import.meta.url), 'utf8'));

const notReady = (err) => err instanceof MlDsaError && err.code === ErrorCode.NOT_INITIALIZED;

// Runs first: nothing has loaded the WebAssembly yet (node --test runs each
// file in its own process).
describe('before init()', () => {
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

  test('init() loads the bundled wasm in Node and is idempotent', async () => {
    // Both calls share one load; explicit bytes are covered by the failed-load test above.
    await Promise.all([init(), init()]);
    await init();
    assert.equal(estimateGas(32), 9006);
    assert.equal(keygenFromSeed(new Uint8Array(32)).publicKey.length, 1952);
  });
});

describe('SDK behaviour', () => {
  before(async () => {
    await init();
    await init(); // idempotent
    const { signingKey, publicKey } = keygenFromSeed(testSeed());
    f = { sk: signingKey, pk: publicKey, sig: signDeterministic(signingKey, testMsg()) };
  });

  test('constants match the Rust SDK', () => {
    assert.deepEqual(wasmConstants(), {
      PK_LEN,
      SK_LEN,
      SIG_LEN,
      SEED_LEN,
      MIN_INPUT_LEN,
      OUTPUT_LEN,
      BASE_GAS,
      GAS_PER_WORD,
      ML_DSA_PRECOMPILE_ADDRESS: ML_DSA_PRECOMPILE_ADDRESS_HEX,
    });
    assert.deepEqual(
      [PK_LEN, SK_LEN, SIG_LEN, SEED_LEN, MIN_INPUT_LEN, OUTPUT_LEN, BASE_GAS, GAS_PER_WORD],
      [1952, 4032, 3309, 32, 5261, 32, 9000, 6],
    );
    assert.equal(ML_DSA_PRECOMPILE_ADDRESS_HEX, '0x786c617965720000000000000000000000000100');
    const addr = precompileAddress();
    assert.equal(addr.length, 20);
    assert.equal(new TextDecoder().decode(addr.subarray(0, 6)), 'xlayer');
    addr[0] = 0;
    assert.equal(precompileAddress()[0], 0x78, 'fresh copy');
  });

  test('keygen is deterministic', () => {
    const a = keygenFromSeed(testSeed());
    const b = keygenFromSeed(testSeed());
    assert.deepEqual(a.publicKey, b.publicKey);
    assert.deepEqual(a.signingKey.toBytes(), b.signingKey.toBytes());
    assert.deepEqual(a.publicKey, f.pk);
    assert.equal(a.publicKey.length, PK_LEN);
    assert.equal(a.signingKey.toBytes().length, SK_LEN);
    // FIPS 204: PK and SK both start with rho.
    assert.deepEqual(a.signingKey.toBytes().subarray(0, 32), a.publicKey.subarray(0, 32));
    const other = testSeed();
    other[0] ^= 1;
    assert.notDeepEqual(keygenFromSeed(other).publicKey, f.pk);
  });

  test('keygen rejects a wrong seed length', () => {
    for (const len of [0, 1, 31, 33, 48]) {
      assert.throws(
        () => keygenFromSeed(new Uint8Array(len)),
        mlDsaError(ErrorCode.INVALID_LENGTH, { what: 'seed', expected: 32, actual: len }),
      );
    }
  });

  test('generate uses fresh randomness', () => {
    const a = generate();
    const b = generate();
    assert.notDeepEqual(a.publicKey, b.publicKey);
    assert.deepEqual(a.signingKey.publicKey, a.publicKey);
    assert.notDeepEqual(SigningKey.generate().publicKey, a.publicKey);
  });

  test('sign / verify round trip for any message length', () => {
    assert.equal(f.sig.length, SIG_LEN);
    assert.ok(verify(f.pk, testMsg(), f.sig));
    for (const len of [0, 1, 31, 32, 33, 1000, 4096]) {
      const msg = Uint8Array.from({ length: len }, (_, i) => (i * 7) & 0xff);
      const hedged = sign(f.sk, msg);
      const det = f.sk.signDeterministic(msg);
      assert.ok(verify(f.pk, msg, hedged), `hedged ${len}`);
      assert.ok(verify(f.pk, msg, det), `deterministic ${len}`);
      const longer = new Uint8Array(len + 1);
      longer.set(msg);
      assert.equal(verify(f.pk, longer, det), false, `appended ${len}`);
    }
  });

  test('deterministic signing is reproducible', () => {
    assert.deepEqual(f.sk.signDeterministic(testMsg()), f.sig);
    const { signingKey } = keygenFromSeed(testSeed());
    assert.deepEqual(signDeterministic(signingKey, testMsg()), f.sig);
  });

  test('hedged signatures differ and all verify', () => {
    const s1 = f.sk.sign(testMsg());
    const s2 = sign(f.sk, testMsg());
    assert.notDeepEqual(s1, s2);
    assert.notDeepEqual(s1, f.sig);
    assert.ok(verify(f.pk, testMsg(), s1));
    assert.ok(verify(f.pk, testMsg(), s2));
  });

  test('tampering fails', () => {
    for (const [i, bit] of [[0, 0], [15, 3], [31, 7]]) {
      const msg = testMsg();
      msg[i] ^= 1 << bit;
      assert.equal(verify(f.pk, msg, f.sig), false);
    }
    // Commitment hash c~, response z and hint h.
    for (const pos of [0, 47, 48, 1000, 3000, SIG_LEN - 62, SIG_LEN - 1]) {
      const sig = f.sig.slice();
      sig[pos] ^= 1;
      assert.equal(verify(f.pk, testMsg(), sig), false, `sig flip ${pos}`);
    }
    for (const pos of [0, 31, 32, 1000, PK_LEN - 1]) {
      const pk = f.pk.slice();
      pk[pos] ^= 0x80;
      assert.equal(verify(pk, testMsg(), f.sig), false, `pk flip ${pos}`);
    }
    const otherPk = keygenFromSeed(new Uint8Array(32).fill(0x55)).publicKey;
    assert.equal(verify(otherPk, testMsg(), f.sig), false);
  });

  test('malformed signatures are invalid, not a crash', () => {
    const sig = f.sig.slice();
    sig.fill(0xff, SIG_LEN - 61);
    assert.equal(verify(f.pk, testMsg(), sig), false);
    assert.equal(verify(f.pk, testMsg(), new Uint8Array(SIG_LEN)), false);
    assert.equal(verify(f.pk, testMsg(), new Uint8Array(SIG_LEN).fill(0xff)), false);
  });

  test('wrong lengths are typed errors', () => {
    assert.throws(
      () => verify(f.pk.subarray(1), testMsg(), f.sig),
      mlDsaError(ErrorCode.INVALID_LENGTH, { what: 'public key', expected: PK_LEN, actual: PK_LEN - 1 }),
    );
    assert.throws(
      () => verify(f.pk, testMsg(), f.sig.subarray(1)),
      mlDsaError(ErrorCode.INVALID_LENGTH, { what: 'signature', expected: SIG_LEN, actual: SIG_LEN - 1 }),
    );
    assert.throws(
      () => encodeVerifyInput(f.pk, new Uint8Array(SIG_LEN + 1), testMsg()),
      mlDsaError(ErrorCode.INVALID_LENGTH, { what: 'signature' }),
    );
    assert.throws(
      () => SigningKey.fromBytes(new Uint8Array(SK_LEN - 1), f.pk),
      mlDsaError(ErrorCode.INVALID_LENGTH, { what: 'signing key', expected: SK_LEN }),
    );
  });

  test('wrong types are INVALID_TYPE', () => {
    const invalidType = mlDsaError(ErrorCode.INVALID_TYPE);
    assert.throws(() => verify(Array.from(f.pk), testMsg(), f.sig), invalidType);
    assert.throws(() => f.sk.sign('hello'), invalidType);
    assert.throws(() => sign(f.sk.toBytes(), testMsg()), invalidType);
    assert.throws(() => keygenFromSeed(undefined), invalidType);
    assert.throws(() => estimateGas(-1), invalidType);
    assert.throws(() => estimateGas(1.5), invalidType);
    assert.throws(() => estimateGas(2 ** 32), invalidType);
    assert.throws(() => encodeOutput(1), invalidType);
    assert.throws(() => decodeOutput(null), invalidType);
    assert.throws(() => new SigningKey({}), invalidType);
    // Node Buffers are Uint8Arrays and are accepted.
    assert.ok(verify(Buffer.from(f.pk), Buffer.from(testMsg()), Buffer.from(f.sig)));
  });

  test('signing key import checks the public key', () => {
    const bytes = f.sk.toBytes();
    const parsed = SigningKey.fromBytes(bytes, f.pk);
    assert.deepEqual(parsed.toBytes(), bytes);
    assert.deepEqual(parsed.publicKey, f.pk);
    assert.deepEqual(parsed.signDeterministic(testMsg()), f.sig);
    // rho (0..32) or tr (64..128) no longer matches the public key.
    for (const pos of [0, 31, 64, 127]) {
      const bad = bytes.slice();
      bad[pos] ^= 1;
      assert.throws(() => SigningKey.fromBytes(bad, f.pk), mlDsaError(ErrorCode.INCONSISTENT_SIGNING_KEY));
    }
    const otherPk = keygenFromSeed(new Uint8Array(32).fill(0x55)).publicKey;
    assert.throws(() => SigningKey.fromBytes(bytes, otherPk), mlDsaError(ErrorCode.INCONSISTENT_SIGNING_KEY));
  });

  test('free() releases the key and further use throws', () => {
    const { signingKey } = keygenFromSeed(testSeed());
    signingKey.free();
    signingKey.free(); // idempotent
    assert.throws(() => signingKey.sign(testMsg()), mlDsaError(ErrorCode.INVALID_STATE));
    assert.throws(() => signingKey.publicKey, mlDsaError(ErrorCode.INVALID_STATE));
    const k = SigningKey.fromSeed(testSeed());
    assert.equal(typeof k[Symbol.dispose], 'function');
    k[Symbol.dispose]();
    assert.throws(() => k.toBytes(), mlDsaError(ErrorCode.INVALID_STATE));
  });

  test('string / JSON / inspect output contains no key material', () => {
    const skHex = toHex(f.sk.toBytes()).slice(2);
    for (const s of [String(f.sk), JSON.stringify(f.sk), inspect(f.sk), inspect({ k: f.sk })]) {
      assert.ok(s.length < 64, s);
      assert.ok(!s.includes(skHex.slice(64, 128)), s);
    }
  });

  test('hex helpers', () => {
    assert.equal(toHex(new Uint8Array([0x00, 0xab, 0xff])), '0x00abff');
    assert.deepEqual(fromHex('0xAAbb'), new Uint8Array([0xaa, 0xbb]));
    assert.deepEqual(fromHex('0Xab'), new Uint8Array([0xab]));
    assert.deepEqual(fromHex(''), new Uint8Array());
    assert.throws(() => fromHex('abc'), mlDsaError(ErrorCode.INVALID_HEX));
    assert.throws(() => fromHex('zz'), mlDsaError(ErrorCode.INVALID_HEX));
    assert.throws(() => fromHex(12), mlDsaError(ErrorCode.INVALID_TYPE));
    assert.throws(
      () => fromHex('0x0011', 3, 'thing'),
      mlDsaError(ErrorCode.INVALID_LENGTH, { what: 'thing', expected: 3, actual: 2 }),
    );
    assert.deepEqual(fromHex(toHex(f.sig), SIG_LEN), f.sig);
  });

  test('calldata layout pk || sig || msg', () => {
    const msg = testMsg();
    const input = encodeVerifyInput(f.pk, f.sig, msg);
    assert.equal(input.length, 5261 + 32);
    assert.deepEqual(input.subarray(0, PK_LEN), f.pk);
    assert.deepEqual(input.subarray(PK_LEN, MIN_INPUT_LEN), f.sig);
    assert.deepEqual(input.subarray(MIN_INPUT_LEN), msg);
    assert.deepEqual(decodeVerifyInput(input), { publicKey: f.pk, signature: f.sig, message: msg });
    assert.ok(verifyInput(input));
    for (const pos of [0, PK_LEN, MIN_INPUT_LEN, input.length - 1]) {
      const t = input.slice();
      t[pos] ^= 1;
      assert.equal(verifyInput(t), false, `flip ${pos}`);
    }
    for (const len of [0, 1, 33, 500]) {
      const m = new Uint8Array(len).fill(0x5a);
      const data = encodeVerifyInput(f.pk, f.sk.sign(m), m);
      assert.equal(data.length, 5261 + len);
      assert.ok(verifyInput(data), `len ${len}`);
    }
    for (const len of [0, PK_LEN, MIN_INPUT_LEN - 1]) {
      assert.throws(
        () => verifyInput(new Uint8Array(len)),
        mlDsaError(ErrorCode.INPUT_TOO_SHORT, { min: MIN_INPUT_LEN, actual: len }),
      );
    }
    assert.equal(verifyInput(new Uint8Array(MIN_INPUT_LEN)), false);
  });

  test('gas formula', () => {
    const cases = [[0, 9000], [1, 9006], [31, 9006], [32, 9006], [33, 9012], [64, 9012], [65, 9018], [1024, 9192]];
    for (const [len, gas] of cases) assert.equal(estimateGas(len), gas, `len ${len}`);
    assert.equal(estimateGas(0xffffffff), 9000 + 6 * 2 ** 27);
  });

  test('output word', () => {
    const valid = new Uint8Array(32);
    valid[31] = 1;
    assert.deepEqual(encodeOutput(true), valid);
    assert.deepEqual(encodeOutput(false), new Uint8Array(32));
    assert.equal(decodeOutput(valid), true);
    assert.equal(decodeOutput(new Uint8Array(32)), false);
    assert.equal(decodeOutput(toHex(valid)), true);
    const two = new Uint8Array(32);
    two[31] = 2;
    assert.throws(() => decodeOutput(two), mlDsaError(ErrorCode.INVALID_OUTPUT));
    const high = valid.slice();
    high[0] = 1;
    assert.throws(() => decodeOutput(high), mlDsaError(ErrorCode.INVALID_OUTPUT));
    for (const len of [0, 31, 33]) {
      assert.throws(
        () => decodeOutput(new Uint8Array(len)),
        mlDsaError(ErrorCode.INVALID_LENGTH, { what: 'precompile output', expected: 32, actual: len }),
      );
    }
    assert.throws(() => decodeOutput('0x'), mlDsaError(ErrorCode.INVALID_LENGTH));
    assert.throws(() => decodeOutput('0xzz'), mlDsaError(ErrorCode.INVALID_HEX));
  });

  test('eth_call request', () => {
    const data = encodeVerifyInput(f.pk, f.sig, testMsg());
    assert.deepEqual(ethCallRequest(data), { to: ML_DSA_PRECOMPILE_ADDRESS_HEX, data: toHex(data) });
    assert.throws(
      () => ethCallRequest(data.subarray(0, MIN_INPUT_LEN - 1)),
      mlDsaError(ErrorCode.INPUT_TOO_SHORT, { min: MIN_INPUT_LEN }),
    );
  });

  test('public API surface', () => {
    assert.deepEqual(Object.keys(sdk).sort(), [
      'BASE_GAS', 'ErrorCode', 'GAS_PER_WORD', 'MIN_INPUT_LEN', 'ML_DSA_PRECOMPILE_ADDRESS_HEX',
      'MlDsaError', 'OUTPUT_LEN', 'PK_LEN', 'SEED_LEN', 'SIG_LEN', 'SK_LEN', 'SigningKey',
      'decodeOutput', 'decodeVerifyInput', 'encodeOutput', 'encodeVerifyInput', 'estimateGas',
      'ethCallRequest', 'fromHex', 'generate', 'init', 'keygenFromSeed', 'precompileAddress',
      'sign', 'signDeterministic', 'toHex', 'verify', 'verifyInput',
    ]);
  });
});

describe('known-answer vectors', () => {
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
});
