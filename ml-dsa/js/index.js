// ML-DSA-65 (FIPS 204) JS SDK for the XLayer ML-DSA verifier precompile.
//
// All cryptography runs in WebAssembly compiled from the Rust SDK in
// ../rust (libcrux-ml-dsa =0.0.12, portable backend — the same code path as
// the chain-side precompile). This module only adds input checks, hex helpers
// and WebAssembly loading. Call `await init()` once before anything else.

import wasmInit, * as wasm from './pkg/xlayer_ml_dsa_wasm.js';

/** Length of an ML-DSA-65 public key. */
export const PK_LEN = 1952;
/** Length of an ML-DSA-65 signing key. */
export const SK_LEN = 4032;
/** Length of an ML-DSA-65 signature. */
export const SIG_LEN = 3309;
/** Length of the FIPS 204 key generation seed ξ. */
export const SEED_LEN = 32;
/** Length of the precompile input with an empty message (`pk || sig`). */
export const MIN_INPUT_LEN = PK_LEN + SIG_LEN;
/** Length of the precompile output word. */
export const OUTPUT_LEN = 32;
/** Base gas of the precompile (not final). */
export const BASE_GAS = 9000;
/** Gas per 32-byte message word, rounded up (not final). */
export const GAS_PER_WORD = 6;
/** Address of the XLayer ML-DSA-65 verifier precompile. */
export const ML_DSA_PRECOMPILE_ADDRESS = '0x786c617965720000000000000000000000000100';

/**
 * Error thrown by this SDK. `code` is one of `InvalidLength`,
 * `InputTooShort`, `InvalidHex`, `InconsistentSigningKey`, `Signing`,
 * `InvalidOutput`, `Rng`, `NotInitialized`. Errors raised inside
 * WebAssembly carry the same `name` and `code` and also satisfy
 * `isMlDsaError`.
 */
export class MlDsaError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.name = 'MlDsaError';
    this.code = code;
    Object.assign(this, details);
  }
}

/** True for any error raised by this SDK (JS or WebAssembly side). */
export function isMlDsaError(err) {
  return err instanceof Error && err.name === 'MlDsaError' && typeof err.code === 'string';
}

let ready = false;
let loading;

/**
 * Loads the WebAssembly module. Safe to call more than once.
 *
 * In Node the bundled `.wasm` file is read from disk; in browsers it is
 * fetched relative to this module. Pass `module` (bytes, a `Response`, a URL
 * or a `WebAssembly.Module`) to override.
 */
export function init(module) {
  if (ready) return Promise.resolve();
  if (!loading) {
    loading = (async () => {
      let source = module;
      if (source === undefined && isNode()) {
        const { readFile } = await import('node:fs/promises');
        source = await readFile(new URL('./pkg/xlayer_ml_dsa_wasm_bg.wasm', import.meta.url));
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
  return typeof process !== 'undefined' && process.versions != null && process.versions.node != null;
}

function assertReady() {
  if (!ready) {
    throw new MlDsaError('NotInitialized', 'xlayer-ml-dsa: call `await init()` first');
  }
}

function bytes(value, name) {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(`${name} must be a Uint8Array`);
  }
  return value;
}

/** Lowercase `0x`-prefixed hex of `data`. */
export function toHex(data) {
  bytes(data, 'data');
  let s = '0x';
  for (const b of data) s += b.toString(16).padStart(2, '0');
  return s;
}

/** Parses hex (optional `0x`/`0X` prefix) into bytes. */
export function fromHex(hex) {
  if (typeof hex !== 'string') throw new TypeError('hex must be a string');
  const s = hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
  if (s.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(s)) {
    throw new MlDsaError('InvalidHex', 'invalid hex encoding');
  }
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(2 * i, 2 * i + 2), 16);
  return out;
}

/**
 * An ML-DSA-65 signing key. The key lives in WebAssembly memory and is
 * zeroized by `free()` (also called by `[Symbol.dispose]`, so `using` works,
 * and eventually by the garbage collector).
 */
export class SigningKey {
  #inner;

  /** @private Use the static constructors. */
  constructor(inner) {
    if (!(inner instanceof wasm.SigningKey)) {
      throw new TypeError('use SigningKey.fromSeed / generate / fromBytes');
    }
    this.#inner = inner;
  }

  /** Derives the key from a 32-byte FIPS 204 seed ξ (deterministic). */
  static fromSeed(seed) {
    assertReady();
    return new SigningKey(wasm.SigningKey.fromSeed(bytes(seed, 'seed')));
  }

  /** A fresh key from the platform CSPRNG (`crypto.getRandomValues`). */
  static generate() {
    assertReady();
    return new SigningKey(wasm.SigningKey.generate());
  }

  /**
   * Imports a 4032-byte signing key. ML-DSA signing keys do not contain
   * their public key, so it must be supplied; the key's `rho` and
   * `tr = SHAKE256(pk)` must match it. Prefer storing the seed.
   */
  static fromBytes(sk, publicKey) {
    assertReady();
    return new SigningKey(wasm.SigningKey.fromBytes(bytes(sk, 'sk'), bytes(publicKey, 'publicKey')));
  }

  #key() {
    if (this.#inner === undefined) {
      throw new MlDsaError('InvalidState', 'signing key has been freed');
    }
    return this.#inner;
  }

  /** The 1952-byte public key. */
  get publicKey() {
    return this.#key().publicKey();
  }

  /** The 4032-byte signing key. The returned copy is not zeroized by this SDK. */
  toBytes() {
    return this.#key().toBytes();
  }

  /** Hedged pure ML-DSA signature over `msg` (any length, empty context). */
  sign(msg) {
    return this.#key().sign(bytes(msg, 'msg'));
  }

  /** Deterministic pure ML-DSA signature (`rnd = 0^32`); prefer `sign`. */
  signDeterministic(msg) {
    return this.#key().signDeterministic(bytes(msg, 'msg'));
  }

  /** Zeroizes and releases the key. Further use throws. */
  free() {
    if (this.#inner !== undefined) {
      this.#inner.free();
      this.#inner = undefined;
    }
  }

  [Symbol.dispose]() {
    this.free();
  }

  /** Never prints key material. */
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

/** Derives a keypair from a 32-byte seed ξ: `{ signingKey, publicKey }`. */
export function keygenFromSeed(seed) {
  const signingKey = SigningKey.fromSeed(seed);
  return { signingKey, publicKey: signingKey.publicKey };
}

/** A fresh random keypair: `{ signingKey, publicKey }`. */
export function generateKeyPair() {
  const signingKey = SigningKey.generate();
  return { signingKey, publicKey: signingKey.publicKey };
}

/** Hedged signature; same as `signingKey.sign(msg)`. */
export function sign(signingKey, msg) {
  return signingKey.sign(msg);
}

/** Deterministic signature; same as `signingKey.signDeterministic(msg)`. */
export function signDeterministic(signingKey, msg) {
  return signingKey.signDeterministic(msg);
}

/**
 * Pure ML-DSA-65 verification with an empty context, matching the
 * precompile. Throws `InvalidLength` for a wrong-length key or signature;
 * malformed signatures return `false`.
 */
export function verify(publicKey, msg, signature) {
  assertReady();
  return wasm.verify(bytes(publicKey, 'publicKey'), bytes(msg, 'msg'), bytes(signature, 'signature'));
}

/** Precompile calldata `pk(1952) || sig(3309) || msg` (5261 + msg.length bytes). */
export function encodeVerifyInput(publicKey, signature, msg) {
  assertReady();
  return wasm.encodeVerifyInput(
    bytes(publicKey, 'publicKey'),
    bytes(signature, 'signature'),
    bytes(msg, 'msg'),
  );
}

/** Splits calldata into `{ publicKey, signature, message }`. */
export function decodeVerifyInput(input) {
  assertReady();
  return wasm.decodeVerifyInput(bytes(input, 'input'));
}

/** Verifies calldata locally, mirroring the on-chain check. */
export function verifyInput(input) {
  assertReady();
  return wasm.verifyInput(bytes(input, 'input'));
}

/** `9000 + 6 * ceil(msgLen / 32)`; the schedule is not final. */
export function estimateGas(msgLen) {
  if (!Number.isSafeInteger(msgLen) || msgLen < 0 || msgLen > 0xffffffff) {
    throw new RangeError('msgLen must be an integer in [0, 2^32 - 1]');
  }
  assertReady();
  return wasm.estimateGas(msgLen);
}

/** The 32-byte output word for a verification result. */
export function encodeOutput(valid) {
  if (typeof valid !== 'boolean') throw new TypeError('valid must be a boolean');
  assertReady();
  return wasm.encodeOutput(valid);
}

/**
 * Decodes the precompile result: `0x..01` → true, `0x..00` → false. Accepts
 * bytes or the hex `result` string of an `eth_call`. Anything else throws
 * `InvalidLength` / `InvalidOutput`.
 */
export function decodeOutput(output) {
  assertReady();
  return wasm.decodeOutput(typeof output === 'string' ? fromHex(output) : bytes(output, 'output'));
}

/** `eth_call` JSON-RPC request body for the precompile. */
export function ethCallRequest(calldata, { id = 1, block = 'latest' } = {}) {
  return {
    jsonrpc: '2.0',
    id,
    method: 'eth_call',
    params: [{ to: ML_DSA_PRECOMPILE_ADDRESS, data: toHex(bytes(calldata, 'calldata')) }, block],
  };
}

/** @internal Constants reported by the WebAssembly module (for tests). */
export function wasmConstants() {
  assertReady();
  return wasm.constants();
}
