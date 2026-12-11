# xlayer-pqc (JavaScript)

JavaScript SDK for the XLayer post-quantum verifier precompiles. Each scheme is a
subpath entry point of the `xlayer-pqc` package:

| Entry point | Scheme | Rust counterpart |
|---|---|---|
| `xlayer-pqc/slh-dsa` | SLH-DSA-SHA2-128s ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) | [`xlayer-slh-dsa`](../rust/slh-dsa) |
| `xlayer-pqc/ml-dsa` | ML-DSA-65 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) | [`xlayer-ml-dsa`](../rust/ml-dsa) |

- ESM only, Node.js >= 20.19 (also runs in browsers with WebCrypto).
- `xlayer-pqc/slh-dsa` is built on [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum)
  pinned to `0.7.1` (pure TypeScript, audited), the package's only runtime dependency.
- `xlayer-pqc/ml-dsa` is the Rust SDK compiled to WebAssembly (no npm dependency; see
  [below](#building-xlayer-pqcml-dsa)).
- TypeScript declarations included.

# `xlayer-pqc/slh-dsa`

SLH-DSA-SHA2-128s key generation, signing, verification and precompile calldata
encoding. Keys, deterministic signatures and calldata are **byte-for-byte
identical** to the Rust SDK, which uses the same `slh-dsa` version as the chain.
The tests pin the Rust SDK's signature digest and the NIST ACVP keyGen vectors.

## Precompile

| Item | Value |
|---|---|
| Address | `0x786c617965720000000000000000000000000101` (`SLH_DSA_PRECOMPILE_ADDRESS_HEX`) |
| Input | `pk(32) \|\| msg(32) \|\| sig(7856)` = 7920 bytes (`INPUT_LEN`) |
| Output | 32-byte word: `0x..01` valid, `0x..00` invalid |
| Gas | 30000 flat (`SLH_DSA_PRECOMPILE_GAS`); see the [Rust README](../rust/slh-dsa/README.md#why-this-gas-cost) |
| Scheme | pure FIPS 205 `slh-verify`, empty context string |

Constants: `PK_LEN = 32`, `SK_LEN = 64`, `MSG_LEN = 32`, `SEED_LEN = 48`,
`SIG_LEN = 7856`, `INPUT_LEN = 7920`, `OUTPUT_LEN = 32`.

## API

All byte inputs and outputs are `Uint8Array`. The argument order follows the
Rust SDK (`sign(secretKey, msg)`), not noble's (`sign(msg, secretKey)`).

| Function | Description | Rust equivalent |
|---|---|---|
| `keygenFromSeed(seed48) -> { secretKey, publicKey }` | FIPS 205 `slh_keygen_internal` from `sk_seed(16) \|\| sk_prf(16) \|\| pk_seed(16)`; deterministic | `keygen_from_seed` |
| `generate()` | random keypair from the platform CSPRNG | `generate` |
| `getPublicKey(secretKey)` | public key of a 64-byte signing key, consistency-checked | `SigningKey::from_bytes` + `verifying_key` |
| `sign(secretKey, msg32)` | pure `slh-sign`, empty context, deterministic variant | `sign` |
| `signHedged(secretKey, msg32)` | pure `slh-sign`, empty context, hedged (randomized) variant | `sign_hedged` |
| `verify(publicKey, msg32, sig) -> boolean` | pure `slh-verify`, empty context | `verify_bytes` |
| `encodeVerifyInput(publicKey, msg, sig)` | 7920-byte precompile calldata | `encode_verify_input` |
| `decodeVerifyInput(input)` / `verifyInput(input)` | split / locally verify calldata | `decode_verify_input` / `verify_input` |
| `encodeOutput(bool)` / `decodeOutput(bytes \| hex)` | 32-byte result word; `decodeOutput` also takes the `eth_call` hex `result` | `encode_output` / `decode_output` |
| `ethCallRequest(input) -> { to, data }` | `eth_call` transaction object for the precompile | — |
| `toHex(bytes)` / `fromHex(hex, expectedLen?)` | `0x`-prefixed hex helpers | `to_hex` / `from_hex` |

Errors: every malformed input throws `SlhDsaError` with a `code` that mirrors
the Rust `Error` enum: `INVALID_LENGTH` (with `what`, `expected`, `actual`),
`INVALID_TYPE`, `INVALID_HEX`, `INCONSISTENT_SIGNING_KEY` and `INVALID_OUTPUT`.
A well-formed but invalid signature makes `verify` return `false`; it never
throws for that.

Security notes:

- `sign`, `signHedged` and `getPublicKey` recompute the public key from the
  seeds and reject a signing key whose embedded `pk_root` does not match, as
  the Rust SDK's `SigningKey::from_bytes` does. noble alone would sign with a
  bad key and produce signatures that never verify. The check costs one keygen
  (~120 ms) per call.
- The SDK zeroes its own temporary copies of seeds and randomness. JS cannot
  guarantee memory wiping; call `secretKey.fill(0)` when you no longer need a key.
- Never hardcode or commit seeds or signing keys. Load the 48-byte seed (or
  64-byte signing key) from a secret manager or environment variable.

## Usage

The package is not published to npm. Install it from a checkout of this repo:

```sh
npm install /path/to/xlayer-sdk/pqc/js
```

```js
import { createHash } from 'node:crypto';
import { decodeOutput, encodeVerifyInput, ethCallRequest, generate, sign, verify } from 'xlayer-pqc/slh-dsa';

// keygen (or `keygenFromSeed(seed)` with a stored 48-byte seed)
const { secretKey, publicKey } = generate();

// sign a 32-byte digest
const msg = new Uint8Array(createHash('sha256').update('hello xlayer').digest());
const sig = sign(secretKey, msg);
console.log(verify(publicKey, msg, sig)); // true

// precompile calldata, sent via eth_call
const calldata = encodeVerifyInput(publicKey, msg, sig); // 7920 bytes
const result = await provider.send('eth_call', [ethCallRequest(calldata), 'latest']);
console.log(decodeOutput(result)); // true
```

Smart contracts can call the precompile with
`staticcall(gas, 0x786c617965720000000000000000000000000101, ...)` using the
same 7920-byte input. Forward at least 30,000 gas.

### Verify against a node (e.g. devnet)

The example signs with the JS SDK and writes the `eth_call` body for the
precompile; the node's answer is the real end-to-end check:

```sh
node examples/slh-dsa-precompile-call.mjs call.json
curl -s -X POST "$XLAYER_RPC_URL" -H 'Content-Type: application/json' -d @call.json
# {"jsonrpc":"2.0","id":1,"result":"0x0000000000000000000000000000000000000000000000000000000000000001"}
```

A `result` of `0x…01` means the chain accepted the JS signature. `0x…00` means
it was rejected. An empty `0x` usually means the precompile is not active on
that node.

# `xlayer-pqc/ml-dsa`

ML-DSA-65 key generation, signing, verification, precompile calldata encoding
and gas estimation. This entry point is a thin wrapper over the
[Rust SDK](../rust/ml-dsa) compiled to WebAssembly: all cryptography runs in
Cryspen `libcrux-ml-dsa` pinned to `=0.0.12` (ML-DSA-65 only, portable
backend), the same version and code path as the chain-side precompile. The
wasm-bindgen bindings are the Rust crate's own `wasm` feature
([`src/wasm.rs`](../rust/ml-dsa/src/wasm.rs), no cryptography of their own);
`ml-dsa/index.js` only adds WebAssembly loading, input checks and hex helpers. Keys,
signatures and calldata are **byte-for-byte identical** to the Rust SDK.

> `libcrux-ml-dsa` is a pre-release and has not been independently audited.
> Re-evaluate the pinned version before mainnet use. The precompile requires
> the `xlayer-mldsa65` feature and the Karst hardfork; it is not yet active on
> testnet or mainnet.

## Precompile

| Item | Value |
|---|---|
| Address | `0x786c617965720000000000000000000000000100` (`ML_DSA_PRECOMPILE_ADDRESS_HEX`) |
| Input | `pk(1952) \|\| sig(3309) \|\| msg`, `5261 + msg.length` bytes (`MIN_INPUT_LEN = 5261`) |
| Message | any length (a 32-byte digest is recommended) |
| Output | 32-byte word: `0x..01` valid, `0x..00` invalid |
| Gas | `9000 + 6 × ceil(msg.length / 32)` (`BASE_GAS`, `GAS_PER_WORD`, `estimateGas`; not final) |
| Scheme | pure FIPS 204 `ML-DSA.Verify`, empty context string |

Note the field order `pk || sig || msg` differs from SLH-DSA (`pk || msg || sig`).

Constants: `PK_LEN = 1952`, `SK_LEN = 4032`, `SIG_LEN = 3309`, `SEED_LEN = 32`,
`MIN_INPUT_LEN = 5261`, `OUTPUT_LEN = 32`, `BASE_GAS = 9000`, `GAS_PER_WORD = 6`.

## API

Call `await init()` once first; it loads the WebAssembly. In Node it reads the
bundled `.wasm` from disk. In browsers it is fetched relative to the module
(`new URL(..., import.meta.url)`, which Vite and webpack 5 handle). You can also
pass the bytes, a `Response`, a URL or a `WebAssembly.Module` to `init(...)`.
All byte inputs and outputs are `Uint8Array`.

| Function | Description | Rust equivalent |
|---|---|---|
| `init(module?)` | load the WebAssembly; idempotent, a failed load can be retried | — |
| `keygenFromSeed(seed32) -> { signingKey, publicKey }` | FIPS 204 `ML-DSA.KeyGen_internal` from the seed ξ; deterministic | `keygen_from_seed` |
| `generate()` | random keypair from the platform CSPRNG | `generate` |
| `SigningKey.fromSeed(seed)` / `.generate()` / `.fromBytes(sk, publicKey)` | constructors; `fromBytes` checks `rho` and `tr = SHAKE256(pk)` | `SigningKey::from_seed` / `from_bytes` |
| `sign(signingKey, msg)` / `signingKey.sign(msg)` | pure `ML-DSA.Sign`, empty context, **hedged** (32-byte `rnd` from the CSPRNG) | `sign` |
| `signDeterministic(signingKey, msg)` | pure `ML-DSA.Sign`, empty context, deterministic (`rnd = 0^32`) | `sign_deterministic` |
| `signingKey.publicKey` / `.toBytes()` / `.free()` | public key, 4032-byte export, zeroize and release | `verifying_key` / `to_bytes` / `Drop` |
| `verify(publicKey, msg, sig) -> boolean` | pure `ML-DSA.Verify`, empty context | `verify_bytes` |
| `encodeVerifyInput(publicKey, sig, msg)` | `5261 + msg.length`-byte precompile calldata | `encode_verify_input` |
| `decodeVerifyInput(input)` / `verifyInput(input)` | split / locally verify calldata | `decode_verify_input` / `verify_input` |
| `estimateGas(msgLen)` | precompile gas (not final) | `estimate_gas` |
| `encodeOutput(bool)` / `decodeOutput(bytes \| hex)` | 32-byte result word; `decodeOutput` also takes the `eth_call` hex `result` | `encode_output` / `decode_output` |
| `ethCallRequest(input) -> { to, data }` | `eth_call` transaction object for the precompile | — |
| `precompileAddress()`, `toHex(bytes)` / `fromHex(hex, expectedLen?)` | address bytes, `0x`-prefixed hex helpers | — |

Messages have any length. The context string is always empty and is not exposed.

Errors: every malformed input throws `MlDsaError` with a `code` that mirrors
the Rust `Error` enum:

- `INVALID_LENGTH`, with `what`, `expected` and `actual`
- `INPUT_TOO_SHORT`, with `min` and `actual`
- `INVALID_TYPE`, `INVALID_HEX`, `INCONSISTENT_SIGNING_KEY`, `SIGNING_FAILED`, `INVALID_OUTPUT`, `RNG_FAILURE`
- JS-only: `NOT_INITIALIZED` (called before `init()`) and `INVALID_STATE` (the key was freed)

Malformed signatures (bad hint encoding, norm violations) make `verify` return
`false`; it never throws for that.

Security notes:

- The signing key lives in WebAssembly memory and is zeroized by `free()`
  (also `[Symbol.dispose]`, so `using` works on runtimes that support it), or
  eventually by the garbage collector. `toBytes()` returns a JS copy that this
  SDK cannot wipe; avoid it, and store the 32-byte seed in a secret manager
  instead.
- `String(key)`, `JSON.stringify(key)` and `util.inspect(key)` never print key
  material.
- Random seeds and hedged signing randomness come only from
  `crypto.getRandomValues`.
- Never hardcode or commit seeds or signing keys.

## Usage

```js
import { createHash } from 'node:crypto';
import { decodeOutput, encodeVerifyInput, estimateGas, ethCallRequest, generate, init, verify } from 'xlayer-pqc/ml-dsa';

await init();

// keygen (or `keygenFromSeed(seed)` with a stored 32-byte seed)
const { signingKey, publicKey } = generate();

// sign any message; a 32-byte digest keeps the gas at 9006
const msg = new Uint8Array(createHash('sha3-256').update('hello xlayer').digest());
const sig = signingKey.sign(msg); // hedged; signDeterministic for reproducible output
console.log(verify(publicKey, msg, sig)); // true
signingKey.free();

// precompile calldata, sent via eth_call
const calldata = encodeVerifyInput(publicKey, sig, msg); // 5293 bytes
console.log(estimateGas(msg.length)); // 9006
const result = await provider.send('eth_call', [ethCallRequest(calldata), 'latest']);
console.log(decodeOutput(result)); // true
```

Smart contracts can call the precompile with
`staticcall(gas, 0x786c617965720000000000000000000000000100, ...)` using the
same `pk || sig || msg` input.

### Verify against a node (e.g. devnet)

```sh
npm run build:ml-dsa
node examples/ml-dsa-precompile-call.mjs --json > call.json
curl -s -X POST "$XLAYER_RPC_URL" -H 'Content-Type: application/json' -d @call.json
```

A `result` of `0x…01` means the chain accepted the signature.

## Building `xlayer-pqc/ml-dsa`

The WebAssembly in `ml-dsa/pkg/` is built from [`../rust/ml-dsa`](../rust/ml-dsa)
(its `wasm` feature) by `scripts/build-ml-dsa.sh` and is not committed.
Building it needs Rust 1.94 or newer, the `wasm32-unknown-unknown` target and
`wasm-bindgen-cli` at the version pinned in `../rust/ml-dsa/Cargo.toml`:

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version =0.2.130 --locked
npm run build:ml-dsa   # -> ml-dsa/pkg/ (~270 KB of wasm)
```

`npm pack` runs the build (`prepack`), so a packed tarball contains the
WebAssembly and installing it needs no Rust toolchain.

## Development

```sh
npm ci
npm run build:ml-dsa   # needed by the ML-DSA tests
npm test               # all tests; `npm run test:slh-dsa` needs no Rust toolchain
```

The ML-DSA tests reuse the public vectors of the Rust SDK
(`../rust/ml-dsa/tests/vectors`):

- NIST ACVP ML-DSA-65 keyGen: all 25 vectors.
- ACVP sigGen / sigVer, external pure interface. Empty-context vectors give the expected result, including a byte-exact deterministic signature. Signatures made with a non-empty context are rejected.
- Wycheproof `mldsa_65_verify_test`: 203 empty-context vectors, and the 7 with a context are rejected.

`test/ml-dsa.test.js` also covers the same behaviour as `tests/sdk.rs`, plus `free()`, typed errors and `init()` behaviour.
