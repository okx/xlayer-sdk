// Type declarations for xlayer-pqc/ml-dsa (ML-DSA-65, FIPS 204).

export declare const PK_LEN: 1952;
export declare const SK_LEN: 4032;
export declare const SIG_LEN: 3309;
export declare const SEED_LEN: 32;
export declare const MIN_INPUT_LEN: 5261;
export declare const OUTPUT_LEN: 32;
export declare const BASE_GAS: 9000;
export declare const GAS_PER_WORD: 6;
export declare const ML_DSA_PRECOMPILE_ADDRESS_HEX: '0x786c617965720000000000000000000000000100';

export declare const ErrorCode: Readonly<{
  INVALID_LENGTH: 'INVALID_LENGTH';
  INPUT_TOO_SHORT: 'INPUT_TOO_SHORT';
  INVALID_TYPE: 'INVALID_TYPE';
  INVALID_HEX: 'INVALID_HEX';
  INCONSISTENT_SIGNING_KEY: 'INCONSISTENT_SIGNING_KEY';
  SIGNING_FAILED: 'SIGNING_FAILED';
  INVALID_OUTPUT: 'INVALID_OUTPUT';
  RNG_FAILURE: 'RNG_FAILURE';
  NOT_INITIALIZED: 'NOT_INITIALIZED';
  INVALID_STATE: 'INVALID_STATE';
}>;

export type ErrorCodeValue = (typeof ErrorCode)[keyof typeof ErrorCode];

export declare class MlDsaError extends Error {
  readonly name: 'MlDsaError';
  readonly code: ErrorCodeValue;
  /** `INVALID_LENGTH`: what was parsed, e.g. `"signature"`. */
  readonly what?: string;
  readonly expected?: number;
  readonly actual?: number;
  /** `INPUT_TOO_SHORT`: minimum input length. */
  readonly min?: number;
  constructor(
    code: ErrorCodeValue,
    message: string,
    details?: { what?: string; expected?: number; actual?: number; min?: number },
  );
}

export type WasmSource =
  | BufferSource
  | WebAssembly.Module
  | Response
  | Promise<Response>
  | URL
  | string;

/** Loads the WebAssembly module; call once before anything else. */
export declare function init(module?: WasmSource): Promise<void>;

export declare function precompileAddress(): Uint8Array;

export declare class SigningKey {
  private constructor();
  static fromSeed(seed: Uint8Array): SigningKey;
  static generate(): SigningKey;
  static fromBytes(secretKey: Uint8Array, publicKey: Uint8Array): SigningKey;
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
export declare function generate(): KeyPair;
export declare function sign(signingKey: SigningKey, msg: Uint8Array): Uint8Array;
export declare function signDeterministic(signingKey: SigningKey, msg: Uint8Array): Uint8Array;
export declare function verify(publicKey: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean;
export declare function encodeVerifyInput(publicKey: Uint8Array, sig: Uint8Array, msg: Uint8Array): Uint8Array;
export declare function decodeVerifyInput(input: Uint8Array): {
  publicKey: Uint8Array;
  signature: Uint8Array;
  message: Uint8Array;
};
export declare function verifyInput(input: Uint8Array): boolean;
export declare function estimateGas(msgLen: number): number;
export declare function encodeOutput(valid: boolean): Uint8Array;
export declare function decodeOutput(output: Uint8Array | string): boolean;
export declare function ethCallRequest(input: Uint8Array): { to: string; data: string };
export declare function toHex(bytes: Uint8Array): string;
export declare function fromHex(hex: string, expectedLen?: number, what?: string): Uint8Array;
