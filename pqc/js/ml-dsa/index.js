/**
 * ML-DSA-65 (FIPS 204) SDK for the XLayer ML-DSA verifier precompile.
 *
 * WebAssembly build of the `xlayer-ml-dsa` Rust crate (`../../rust/ml-dsa`).
 * All cryptography runs in `libcrux-ml-dsa =0.0.12` (ML-DSA-65 only, portable
 * backend), the same version and code path as the chain-side precompile, so
 * keys, signatures and calldata are byte-for-byte identical to the Rust SDK.
 * The bindings are the Rust crate's `wasm` feature (`src/wasm.rs`), built into
 * `./pkg` by `npm run build:ml-dsa`; this module only adds WebAssembly
 * loading, input checks and hex helpers.
 *
 * - `await init()` once before anything else.
 * - `keygenFromSeed` / `generate` create a keypair.
 * - `sign` produces a 3309-byte signature over a message of any length using
 *   pure FIPS 204 `ML-DSA.Sign` with an empty context string and the hedged
 *   variant; `signDeterministic` is the deterministic variant (`rnd = 0^32`).
 * - `verify` is pure FIPS 204 `ML-DSA.Verify` with an empty context string.
 * - `encodeVerifyInput` builds the precompile calldata `pk || sig || msg`,
 *   `estimateGas` returns its gas cost and `decodeOutput` reads the
 *   precompile's 32-byte result word.
 *
 * Every function validates its inputs and throws `MlDsaError` on malformed
 * input. A well-formed but invalid signature makes `verify` return `false`.
 *
 * @module xlayer-pqc/ml-dsa
 */

import wasmInit, * as wasm from './pkg/xlayer_ml_dsa.js';

/** Length of an ML-DSA-65 public key `rho || t1`. */
export const PK_LEN = 1952;
/** Length of an ML-DSA-65 signing key `rho || K || tr || s1 || s2 || t0`. */
export const SK_LEN = 4032;
/** Length of an ML-DSA-65 signature. */
export const SIG_LEN = 3309;
/** Length of the FIPS 204 key generation seed ξ. */
export const SEED_LEN = 32;
/** Length of the precompile input with an empty message, `pk || sig`. */
export const MIN_INPUT_LEN = PK_LEN + SIG_LEN;
/** Length of the precompile output word. */
export const OUTPUT_LEN = 32;
/** Base gas charged by the precompile for every call. Not final. */
export const BASE_GAS = 9000;
/** Gas charged per 32-byte word of the message (rounded up). Not final. */
export const GAS_PER_WORD = 6;

/** Address of the XLayer ML-DSA-65 verifier precompile, as a `0x`-prefixed hex string. */
export const ML_DSA_PRECOMPILE_ADDRESS_HEX = '0x786c617965720000000000000000000000000100';

/** Error codes carried by `MlDsaError#code`. */
export const ErrorCode = Object.freeze({
  /** An input had the wrong number of bytes. */
  INVALID_LENGTH: 'INVALID_LENGTH',
  /** Precompile input shorter than `pk || sig`. */
  INPUT_TOO_SHORT: 'INPUT_TOO_SHORT',
  /** An input had the wrong type (or a number was out of range). */
  INVALID_TYPE: 'INVALID_TYPE',
  /** A hex string contained non-hex characters or an odd number of digits. */
  INVALID_HEX: 'INVALID_HEX',
  /** A signing key that does not belong to the given public key. */
  INCONSISTENT_SIGNING_KEY: 'INCONSISTENT_SIGNING_KEY',
  /** ML-DSA signing failed (practically never happens). */
  SIGNING_FAILED: 'SIGNING_FAILED',
  /** A precompile output word that is neither `0x..00` nor `0x..01`. */
  INVALID_OUTPUT: 'INVALID_OUTPUT',
  /** The platform random number generator failed. */
  RNG_FAILURE: 'RNG_FAILURE',
  /** `init()` has not completed yet. */
  NOT_INITIALIZED: 'NOT_INITIALIZED',
  /** The signing key has been freed. */
  INVALID_STATE: 'INVALID_STATE',
});

/**
 * Errors thrown by this SDK. Mirrors the Rust crate's `Error` enum; the
 * variant is in `code`. `INVALID_LENGTH` errors also carry `what`, `expected`
 * and `actual`, and `INPUT_TOO_SHORT` errors carry `min` and `actual`.
 */
export class MlDsaError extends Error {
  /**
   * @param {string} code one of `ErrorCode`
   * @param {string} message human readable description
   * @param {{ what?: string, expected?: number, actual?: number, min?: number }} [details]
   */
  constructor(code, message, details = {}) {
    super(message);
    this.name = 'MlDsaError';
    this.code = code;
    for (const key of ['what', 'expected', 'actual', 'min']) {
      if (details[key] !== undefined) this[key] = details[key];
    }
  }
}

let ready = false;
let loading;

/**
 * Loads the WebAssembly module. Safe to call more than once; a failed load
 * can be retried.
 *
 * In Node the bundled `.wasm` file is read from disk; in browsers it is
 * fetched relative to this module. Pass `module` (bytes, a `Response`, a URL
 * or a `WebAssembly.Module`) to load it another way.
 * @param {BufferSource | WebAssembly.Module | Response | Promise<Response> | URL | string} [module]
 * @returns {Promise<void>}
 */
export function init(module) {
  if (ready) return Promise.resolve();
  if (!loading) {
    loading = (async () => {
      let source = module;
      if (source === undefined && isNode()) {
        const { readFile } = await import('node:fs/promises');
        source = await readFile(new URL('./pkg/xlayer_ml_dsa_bg.wasm', import.meta.url));
      }
      await wasmInit(source === undefined ? undefined : { module_or_path: source });
      ready = true;
    })().catch((err) => {
      loading = undefined;
      throw err;
    });
  }
  return loading;
}

function isNode() {
  return typeof process !== 'undefined' && process.versions?.node != null;
}

/** Runs a WebAssembly call, rethrowing its errors as `MlDsaError`. */
function call(fn) {
  if (!ready) {
    throw new MlDsaError(ErrorCode.NOT_INITIALIZED, 'xlayer-pqc/ml-dsa: call `await init()` first');
  }
  try {
    return fn();
  } catch (err) {
    if (err instanceof Error && err.name === 'MlDsaError' && !(err instanceof MlDsaError)) {
      throw new MlDsaError(err.code, err.message, err);
    }
    throw err;
  }
}

function checkBytes(value, what) {
  if (!(value instanceof Uint8Array)) {
    throw new MlDsaError(ErrorCode.INVALID_TYPE, `${what} must be a Uint8Array`);
  }
  return value;
}

/** Address of the XLayer ML-DSA verifier precompile (20 bytes). Returns a fresh copy. */
export function precompileAddress() {
  return fromHex(ML_DSA_PRECOMPILE_ADDRESS_HEX, 20, 'precompile address');
}

/**
 * An ML-DSA-65 signing key, held in WebAssembly memory together with its
 * public key. `free()` zeroizes it (as does `[Symbol.dispose]`, so `using`
 * works, and eventually the garbage collector). Its string, JSON and
 * `util.inspect` forms never contain key material.
 */
export class SigningKey {
  #inner;

  /** @private Use `SigningKey.fromSeed`, `SigningKey.generate` or `SigningKey.fromBytes`. */
  constructor(inner) {
    if (!(inner instanceof wasm.SigningKey)) {
      throw new MlDsaError(ErrorCode.INVALID_TYPE, 'use SigningKey.fromSeed / generate / fromBytes');
    }
    this.#inner = inner;
  }

  /**
   * Derives the key from the 32-byte FIPS 204 seed ξ (`ML-DSA.KeyGen_internal`).
   * Deterministic. The seed is secret; keep it as protected as the key.
   * @param {Uint8Array} seed
   * @returns {SigningKey}
   */
  static fromSeed(seed) {
    checkBytes(seed, 'seed');
    return new SigningKey(call(() => wasm.SigningKey.fromSeed(seed)));
  }

  /**
   * A fresh key from the platform CSPRNG (`crypto.getRandomValues`).
   * @returns {SigningKey}
   */
  static generate() {
    return new SigningKey(call(() => wasm.SigningKey.generate()));
  }

  /**
   * Imports a 4032-byte FIPS 204 signing key belonging to `publicKey`. An
   * ML-DSA signing key does not contain its public key, so it must be
   * supplied; the key's `rho` and `tr = SHAKE256(pk, 64)` must match it.
   * Prefer storing the 32-byte seed.
   * @param {Uint8Array} secretKey
   * @param {Uint8Array} publicKey
   * @returns {SigningKey}
   */
  static fromBytes(secretKey, publicKey) {
    checkBytes(secretKey, 'signing key');
    checkBytes(publicKey, 'public key');
    return new SigningKey(call(() => wasm.SigningKey.fromBytes(secretKey, publicKey)));
  }

  #key() {
    if (this.#inner === undefined) {
      throw new MlDsaError(ErrorCode.INVALID_STATE, 'signing key has been freed');
    }
    return this.#inner;
  }

  /** The 1952-byte public key. */
  get publicKey() {
    return call(() => this.#key().publicKey());
  }

  /**
   * The 4032-byte signing key. The returned copy is not zeroized by this SDK;
   * call `.fill(0)` on it when done.
   * @returns {Uint8Array}
   */
  toBytes() {
    return call(() => this.#key().toBytes());
  }

  /**
   * Hedged pure ML-DSA signature over `msg` (any length, empty context).
   * @param {Uint8Array} msg
   * @returns {Uint8Array} 3309-byte signature
   */
  sign(msg) {
    checkBytes(msg, 'message');
    return call(() => this.#key().sign(msg));
  }

  /**
   * Deterministic pure ML-DSA signature (`rnd = 0^32`). Prefer `sign`.
   * @param {Uint8Array} msg
   * @returns {Uint8Array} 3309-byte signature
   */
  signDeterministic(msg) {
    checkBytes(msg, 'message');
    return call(() => this.#key().signDeterministic(msg));
  }

  /** Zeroizes and releases the key. Idempotent; further use throws `INVALID_STATE`. */
  free() {
    if (this.#inner !== undefined) {
      this.#inner.free();
      this.#inner = undefined;
    }
  }

  toJSON() {
    return { type: 'SigningKey' };
  }

  toString() {
    return '[SigningKey]';
  }

  [Symbol.for('nodejs.util.inspect.custom')]() {
    return this.toString();
  }
}

if (typeof Symbol.dispose === 'symbol') {
  SigningKey.prototype[Symbol.dispose] = SigningKey.prototype.free;
}

/**
 * Derives a keypair from the 32-byte seed ξ. Deterministic.
 * @param {Uint8Array} seed
 * @returns {{ signingKey: SigningKey, publicKey: Uint8Array }}
 * @throws {MlDsaError} `INVALID_TYPE` or `INVALID_LENGTH`
 */
export function keygenFromSeed(seed) {
  const signingKey = SigningKey.fromSeed(seed);
  return { signingKey, publicKey: signingKey.publicKey };
}

/**
 * Generates a fresh keypair from the platform CSPRNG.
 * @returns {{ signingKey: SigningKey, publicKey: Uint8Array }}
 */
export function generate() {
  const signingKey = SigningKey.generate();
  return { signingKey, publicKey: signingKey.publicKey };
}

/**
 * Hedged pure ML-DSA signature; same as `signingKey.sign(msg)`.
 * @param {SigningKey} signingKey
 * @param {Uint8Array} msg message of any length
 * @returns {Uint8Array} 3309-byte signature
 */
export function sign(signingKey, msg) {
  return checkSigningKey(signingKey).sign(msg);
}

/**
 * Deterministic pure ML-DSA signature; same as `signingKey.signDeterministic(msg)`.
 * @param {SigningKey} signingKey
 * @param {Uint8Array} msg message of any length
 * @returns {Uint8Array} 3309-byte signature
 */
export function signDeterministic(signingKey, msg) {
  return checkSigningKey(signingKey).signDeterministic(msg);
}

function checkSigningKey(signingKey) {
  if (!(signingKey instanceof SigningKey)) {
    throw new MlDsaError(ErrorCode.INVALID_TYPE, 'signingKey must be a SigningKey');
  }
  return signingKey;
}

/**
 * Verifies a signature with pure FIPS 204 `ML-DSA.Verify` and an empty
 * context string, matching the precompile. Malformed signatures (bad hint
 * encoding, norm violations) return `false`.
 * @param {Uint8Array} publicKey 1952-byte public key
 * @param {Uint8Array} msg message of any length
 * @param {Uint8Array} sig 3309-byte signature
 * @returns {boolean}
 * @throws {MlDsaError} `INVALID_TYPE` or `INVALID_LENGTH`
 */
export function verify(publicKey, msg, sig) {
  checkBytes(publicKey, 'public key');
  checkBytes(msg, 'message');
  checkBytes(sig, 'signature');
  return call(() => wasm.verify(publicKey, msg, sig));
}

/**
 * Builds the precompile calldata `pk(1952) || sig(3309) || msg`
 * (`MIN_INPUT_LEN + msg.length` bytes). Note the field order differs from the
 * SLH-DSA precompile (`pk || msg || sig`).
 * @param {Uint8Array} publicKey
 * @param {Uint8Array} sig
 * @param {Uint8Array} msg
 * @returns {Uint8Array}
 * @throws {MlDsaError} `INVALID_TYPE` or `INVALID_LENGTH`
 */
export function encodeVerifyInput(publicKey, sig, msg) {
  checkBytes(publicKey, 'public key');
  checkBytes(sig, 'signature');
  checkBytes(msg, 'message');
  return call(() => wasm.encodeVerifyInput(publicKey, sig, msg));
}

/**
 * Splits precompile calldata into its parts (copies, not views).
 * @param {Uint8Array} input
 * @returns {{ publicKey: Uint8Array, signature: Uint8Array, message: Uint8Array }}
 * @throws {MlDsaError} `INVALID_TYPE` or `INPUT_TOO_SHORT`
 */
export function decodeVerifyInput(input) {
  checkBytes(input, 'precompile input');
  return call(() => wasm.decodeVerifyInput(input));
}

/**
 * Verifies precompile calldata locally, mirroring the on-chain check.
 * @param {Uint8Array} input
 * @returns {boolean}
 * @throws {MlDsaError} `INVALID_TYPE` or `INPUT_TOO_SHORT`
 */
export function verifyInput(input) {
  checkBytes(input, 'precompile input');
  return call(() => wasm.verifyInput(input));
}

/**
 * Gas the precompile charges for a message of `msgLen` bytes:
 * `BASE_GAS + GAS_PER_WORD * ceil(msgLen / 32)`. The schedule is not final.
 * @param {number} msgLen integer in `[0, 2^32 - 1]`
 * @returns {number}
 * @throws {MlDsaError} `INVALID_TYPE`
 */
export function estimateGas(msgLen) {
  if (!Number.isSafeInteger(msgLen) || msgLen < 0 || msgLen > 0xffffffff) {
    throw new MlDsaError(ErrorCode.INVALID_TYPE, 'msgLen must be an integer in [0, 2^32 - 1]');
  }
  return call(() => wasm.estimateGas(msgLen));
}

/**
 * Encodes a verification result as the precompile's 32-byte output word.
 * @param {boolean} valid
 * @returns {Uint8Array}
 */
export function encodeOutput(valid) {
  if (typeof valid !== 'boolean') {
    throw new MlDsaError(ErrorCode.INVALID_TYPE, 'valid must be a boolean');
  }
  return call(() => wasm.encodeOutput(valid));
}

/**
 * Decodes the precompile's 32-byte output word: `0x..01` is `true`, `0x..00`
 * is `false`. Accepts raw bytes or the hex `result` string of an `eth_call`.
 * @param {Uint8Array | string} output
 * @returns {boolean}
 * @throws {MlDsaError} `INVALID_LENGTH` (e.g. the empty `0x` of a failed
 *   call), `INVALID_HEX`, `INVALID_TYPE` or `INVALID_OUTPUT`
 */
export function decodeOutput(output) {
  const word =
    typeof output === 'string' ? fromHex(output, undefined, 'precompile output') : output;
  checkBytes(word, 'precompile output');
  return call(() => wasm.decodeOutput(word));
}

/**
 * Builds the `eth_call` transaction object for the precompile.
 * @param {Uint8Array} input calldata from `encodeVerifyInput`
 * @returns {{ to: string, data: string }}
 * @throws {MlDsaError} `INVALID_TYPE` or `INPUT_TOO_SHORT`
 */
export function ethCallRequest(input) {
  checkBytes(input, 'precompile input');
  if (input.length < MIN_INPUT_LEN) {
    throw new MlDsaError(
      ErrorCode.INPUT_TOO_SHORT,
      `precompile input too short: expected at least ${MIN_INPUT_LEN} bytes, got ${input.length}`,
      { min: MIN_INPUT_LEN, actual: input.length },
    );
  }
  return { to: ML_DSA_PRECOMPILE_ADDRESS_HEX, data: toHex(input) };
}

const HEX_DIGITS = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));

/**
 * Encodes bytes as `0x`-prefixed lowercase hex.
 * @param {Uint8Array} bytes
 * @returns {string}
 * @throws {MlDsaError} `INVALID_TYPE`
 */
export function toHex(bytes) {
  checkBytes(bytes, 'bytes');
  let out = '0x';
  for (const b of bytes) out += HEX_DIGITS[b];
  return out;
}

/**
 * Decodes hex (optionally `0x`/`0X`-prefixed) into bytes.
 * @param {string} hex
 * @param {number} [expectedLen] if set, the decoded length must match
 * @param {string} [what] name used in error messages
 * @returns {Uint8Array}
 * @throws {MlDsaError} `INVALID_TYPE`, `INVALID_HEX` or `INVALID_LENGTH`
 */
export function fromHex(hex, expectedLen, what = 'hex input') {
  if (typeof hex !== 'string') {
    throw new MlDsaError(ErrorCode.INVALID_TYPE, `${what} must be a hex string`);
  }
  const s = hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
  if (s.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(s)) {
    throw new MlDsaError(ErrorCode.INVALID_HEX, 'invalid hex encoding');
  }
  if (expectedLen !== undefined && s.length / 2 !== expectedLen) {
    throw new MlDsaError(
      ErrorCode.INVALID_LENGTH,
      `invalid ${what} length: expected ${expectedLen} bytes, got ${s.length / 2}`,
      { what, expected: expectedLen, actual: s.length / 2 },
    );
  }
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(s.slice(2 * i, 2 * i + 2), 16);
  }
  return out;
}
