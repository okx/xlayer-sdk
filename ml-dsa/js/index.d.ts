// Type declarations for xlayer-ml-dsa (ML-DSA-65 JS SDK).

export declare const PK_LEN: 1952;
export declare const SK_LEN: 4032;
export declare const SIG_LEN: 3309;
export declare const SEED_LEN: 32;
export declare const MIN_INPUT_LEN: 5261;
export declare const OUTPUT_LEN: 32;
export declare const BASE_GAS: 9000;
export declare const GAS_PER_WORD: 6;
export declare const ML_DSA_PRECOMPILE_ADDRESS: '0x786c617965720000000000000000000000000100';

export type MlDsaErrorCode =
  | 'InvalidLength'
  | 'InputTooShort'
  | 'InvalidHex'
  | 'InconsistentSigningKey'
  | 'Signing'
  | 'InvalidOutput'
  | 'Rng'
  | 'NotInitialized'
  | 'InvalidState';

export declare class MlDsaError extends Error {
  readonly name: 'MlDsaError';
  readonly code: MlDsaErrorCode;
  /** For `InvalidLength`: what was parsed, e.g. `"signature"`. */
  readonly what?: string;
  readonly expected?: number;
  readonly actual?: number;
  /** For `InputTooShort`. */
  readonly min?: number;
  constructor(code: MlDsaErrorCode, message: string, details?: object);
}

export declare function isMlDsaError(err: unknown): err is MlDsaError;

export type WasmSource =
  | BufferSource
  | WebAssembly.Module
  | Response
  | Promise<Response>
  | URL
  | string;

export declare function init(module?: WasmSource): Promise<void>;

export declare function toHex(data: Uint8Array): string;
export declare function fromHex(hex: string): Uint8Array;

export declare class SigningKey implements Disposable {
  private constructor();
  static fromSeed(seed: Uint8Array): SigningKey;
  static generate(): SigningKey;
  static fromBytes(sk: Uint8Array, publicKey: Uint8Array): SigningKey;
  readonly publicKey: Uint8Array;
  toBytes(): Uint8Array;
  sign(msg: Uint8Array): Uint8Array;
  signDeterministic(msg: Uint8Array): Uint8Array;
  free(): void;
  [Symbol.dispose](): void;
}

export interface KeyPair {
  signingKey: SigningKey;
  publicKey: Uint8Array;
}

export declare function keygenFromSeed(seed: Uint8Array): KeyPair;
export declare function generateKeyPair(): KeyPair;
export declare function sign(signingKey: SigningKey, msg: Uint8Array): Uint8Array;
export declare function signDeterministic(signingKey: SigningKey, msg: Uint8Array): Uint8Array;
export declare function verify(publicKey: Uint8Array, msg: Uint8Array, signature: Uint8Array): boolean;
export declare function encodeVerifyInput(publicKey: Uint8Array, signature: Uint8Array, msg: Uint8Array): Uint8Array;
export declare function decodeVerifyInput(input: Uint8Array): {
  publicKey: Uint8Array;
  signature: Uint8Array;
  message: Uint8Array;
};
export declare function verifyInput(input: Uint8Array): boolean;
export declare function estimateGas(msgLen: number): number;
export declare function encodeOutput(valid: boolean): Uint8Array;
export declare function decodeOutput(output: Uint8Array | string): boolean;
export declare function ethCallRequest(
  calldata: Uint8Array,
  options?: { id?: number | string; block?: string },
): {
  jsonrpc: '2.0';
  id: number | string;
  method: 'eth_call';
  params: [{ to: string; data: string }, string];
};
