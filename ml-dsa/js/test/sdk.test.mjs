// Behavioural tests for the public JS API.
//
// All seeds in this file are TEST-ONLY fixtures, never use them for real keys.

import { before, test } from 'node:test';
import assert from 'node:assert/strict';
import { inspect } from 'node:util';

import * as sdk from '../index.js';
import {
  BASE_GAS,
  GAS_PER_WORD,
  MIN_INPUT_LEN,
  ML_DSA_PRECOMPILE_ADDRESS,
  OUTPUT_LEN,
  PK_LEN,
  SEED_LEN,
  SIG_LEN,
  SK_LEN,
  SigningKey,
  decodeOutput,
  decodeVerifyInput,
  encodeOutput,
  encodeVerifyInput,
  estimateGas,
  ethCallRequest,
  fromHex,
  generateKeyPair,
  init,
  isMlDsaError,
  keygenFromSeed,
  sign,
  signDeterministic,
  toHex,
  verify,
  verifyInput,
  wasmConstants,
} from '../index.js';

/** TEST-ONLY seed: bytes 0x00..0x1f. */
const testSeed = () => Uint8Array.from({ length: SEED_LEN }, (_, i) => i);
/** TEST-ONLY message: bytes 0xa0..0xbf. */
const testMsg = () => Uint8Array.from({ length: 32 }, (_, i) => 0xa0 + i);

let f;

function mlDsaError(code, extra = {}) {
  return (err) => {
    assert.ok(isMlDsaError(err), String(err));
    assert.equal(err.code, code);
    for (const [k, v] of Object.entries(extra)) assert.equal(err[k], v, k);
    return true;
  };
}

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
    ML_DSA_PRECOMPILE_ADDRESS,
  });
  assert.deepEqual(
    [PK_LEN, SK_LEN, SIG_LEN, SEED_LEN, MIN_INPUT_LEN, OUTPUT_LEN, BASE_GAS, GAS_PER_WORD],
    [1952, 4032, 3309, 32, 5261, 32, 9000, 6],
  );
  assert.equal(ML_DSA_PRECOMPILE_ADDRESS, '0x786c617965720000000000000000000000000100');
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
      mlDsaError('InvalidLength', { what: 'seed', expected: 32, actual: len }),
    );
  }
});

test('generate uses fresh randomness', () => {
  const a = generateKeyPair();
  const b = generateKeyPair();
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
  assert.equal(verify(keygenFromSeed(new Uint8Array(32).fill(0x55)).publicKey, testMsg(), f.sig), false);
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
    mlDsaError('InvalidLength', { what: 'public key', expected: PK_LEN, actual: PK_LEN - 1 }),
  );
  assert.throws(
    () => verify(f.pk, testMsg(), f.sig.subarray(1)),
    mlDsaError('InvalidLength', { what: 'signature', expected: SIG_LEN, actual: SIG_LEN - 1 }),
  );
  assert.throws(
    () => encodeVerifyInput(f.pk, new Uint8Array(SIG_LEN + 1), testMsg()),
    mlDsaError('InvalidLength', { what: 'signature' }),
  );
  assert.throws(
    () => SigningKey.fromBytes(new Uint8Array(SK_LEN - 1), f.pk),
    mlDsaError('InvalidLength', { what: 'signing key', expected: SK_LEN }),
  );
});

test('non-Uint8Array input is a TypeError', () => {
  assert.throws(() => verify(Array.from(f.pk), testMsg(), f.sig), TypeError);
  assert.throws(() => f.sk.sign('hello'), TypeError);
  assert.throws(() => keygenFromSeed(undefined), TypeError);
  assert.throws(() => estimateGas(-1), RangeError);
  assert.throws(() => estimateGas(1.5), RangeError);
  assert.throws(() => encodeOutput(1), TypeError);
  // Node Buffers are Uint8Arrays and are accepted.
  assert.ok(verify(Buffer.from(f.pk), Buffer.from(testMsg()), Buffer.from(f.sig)));
});

test('signing key import checks the public key', () => {
  const bytes = f.sk.toBytes();
  const parsed = SigningKey.fromBytes(bytes, f.pk);
  assert.deepEqual(parsed.toBytes(), bytes);
  assert.deepEqual(parsed.signDeterministic(testMsg()), f.sig);
  for (const pos of [0, 31, 64, 127]) {
    const bad = bytes.slice();
    bad[pos] ^= 1;
    assert.throws(() => SigningKey.fromBytes(bad, f.pk), mlDsaError('InconsistentSigningKey'));
  }
  const otherPk = keygenFromSeed(new Uint8Array(32).fill(0x55)).publicKey;
  assert.throws(() => SigningKey.fromBytes(bytes, otherPk), mlDsaError('InconsistentSigningKey'));
});

test('free() releases the key and further use throws', () => {
  const { signingKey } = keygenFromSeed(testSeed());
  signingKey.free();
  signingKey.free(); // idempotent
  assert.throws(() => signingKey.sign(testMsg()), mlDsaError('InvalidState'));
  {
    using k = SigningKey.fromSeed(testSeed());
    assert.deepEqual(k.publicKey, f.pk);
  }
  assert.throws(() => new SigningKey({}), TypeError);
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
  assert.throws(() => fromHex('abc'), mlDsaError('InvalidHex'));
  assert.throws(() => fromHex('zz'), mlDsaError('InvalidHex'));
  assert.deepEqual(fromHex(toHex(f.sig)), f.sig);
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
      mlDsaError('InputTooShort', { min: MIN_INPUT_LEN, actual: len }),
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
  assert.throws(() => decodeOutput(two), mlDsaError('InvalidOutput'));
  for (const len of [0, 31, 33]) {
    assert.throws(
      () => decodeOutput(new Uint8Array(len)),
      mlDsaError('InvalidLength', { what: 'precompile output', expected: 32, actual: len }),
    );
  }
  assert.throws(() => decodeOutput('0x'), mlDsaError('InvalidLength'));
});

test('eth_call request', () => {
  const data = encodeVerifyInput(f.pk, f.sig, testMsg());
  const req = ethCallRequest(data);
  assert.deepEqual(req, {
    jsonrpc: '2.0',
    id: 1,
    method: 'eth_call',
    params: [{ to: ML_DSA_PRECOMPILE_ADDRESS, data: toHex(data) }, 'latest'],
  });
});

test('public API surface', () => {
  assert.deepEqual(Object.keys(sdk).sort(), [
    'BASE_GAS', 'GAS_PER_WORD', 'MIN_INPUT_LEN', 'ML_DSA_PRECOMPILE_ADDRESS', 'MlDsaError',
    'OUTPUT_LEN', 'PK_LEN', 'SEED_LEN', 'SIG_LEN', 'SK_LEN', 'SigningKey', 'decodeOutput',
    'decodeVerifyInput', 'encodeOutput', 'encodeVerifyInput', 'estimateGas', 'ethCallRequest',
    'fromHex', 'generateKeyPair', 'init', 'isMlDsaError', 'keygenFromSeed', 'sign',
    'signDeterministic', 'toHex', 'verify', 'verifyInput', 'wasmConstants',
  ]);
});
