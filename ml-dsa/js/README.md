# xlayer-ml-dsa (JS)

JavaScript / TypeScript SDK for the XLayer ML-DSA verifier precompile:
ML-DSA-65 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) key
generation, signing, verification, precompile calldata encoding and gas
estimation.

This is a thin wrapper over the [Rust SDK](../rust) compiled to WebAssembly.
All cryptography runs in Cryspen `libcrux-ml-dsa` pinned to `=0.0.12`
(ML-DSA-65 only, portable backend), the same version and code path as the
chain-side precompile. The Rust bindings in `src/lib.rs` contain no
cryptography; `index.js` only adds WebAssembly loading, input checks and hex
helpers. JS and Rust produce byte-identical keys and signatures.

> `libcrux-ml-dsa` is a pre-release and has not been independently audited.
> Re-evaluate the pinned version before mainnet use. The precompile requires
> the `xlayer-mldsa65` feature and the Karst hardfork; it is not yet active on
> testnet or mainnet.

## Precompile

| Item | Value |
|---|---|
| Address | `0x786c617965720000000000000000000000000100` (`ML_DSA_PRECOMPILE_ADDRESS`) |
| Input | `pk(1952) \|\| sig(3309) \|\| msg`, `5261 + msg.length` bytes (`MIN_INPUT_LEN = 5261`) |
| Message | any length (a 32-byte digest is recommended) |
| Output | 32-byte word: `0x..01` valid, `0x..00` invalid |
| Gas | `9000 + 6 × ceil(msg.length / 32)` (`estimateGas`; not final) |
| Scheme | pure FIPS 204 `ML-DSA.Verify`, empty context string |

## Build

The WebAssembly in `pkg/` is generated, not committed. Building needs Rust
1.94 or newer, the `wasm32-unknown-unknown` target and `wasm-bindgen-cli` at
the version pinned in `Cargo.toml`:

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version =0.2.130 --locked
npm run build   # -> pkg/xlayer_ml_dsa_wasm.js + pkg/xlayer_ml_dsa_wasm_bg.wasm (~270 KB)
npm test
```

`npm pack` builds `pkg/` automatically (`prepack`), so a packed or published
tarball contains the WebAssembly and needs no Rust toolchain.

Runtime: Node.js 18+ or any modern browser (ES modules, WebAssembly,
`crypto.getRandomValues`).

## Usage

```js
import {
  init, generateKeyPair, keygenFromSeed, verify,
  encodeVerifyInput, estimateGas, ethCallRequest, decodeOutput,
} from 'xlayer-ml-dsa';

await init(); // once; loads the WebAssembly

// keygen (or keygenFromSeed(seed) with a stored 32-byte seed)
const { signingKey, publicKey } = generateKeyPair();

// sign any message; a 32-byte digest keeps the gas at 9006
const msg = new Uint8Array(32).fill(0x42);
const sig = signingKey.sign(msg); // hedged; signDeterministic(msg) for reproducible output
console.log(verify(publicKey, msg, sig)); // true

// precompile calldata and the eth_call body
const data = encodeVerifyInput(publicKey, sig, msg); // 5293 bytes
console.log(estimateGas(msg.length)); // 9006
const body = ethCallRequest(data); // POST to your RPC endpoint

// decode the eth_call result (hex string or bytes)
// decodeOutput(response.result) -> true / false

signingKey.free(); // zeroize the key now instead of waiting for the GC
```

In Node, `init()` reads the bundled `.wasm` from disk. In browsers it is
fetched relative to the module (`new URL(..., import.meta.url)`), which
Vite/webpack 5 handle. Pass the bytes, a `Response`, a URL or a
`WebAssembly.Module` to `init(...)` to load it another way.

## API

| Function | Description |
|---|---|
| `init(module?)` | load the WebAssembly; idempotent, call before anything else |
| `keygenFromSeed(seed)` → `{ signingKey, publicKey }` | FIPS 204 `ML-DSA.KeyGen_internal` from the 32-byte seed ξ; deterministic |
| `generateKeyPair()` | random keypair from `crypto.getRandomValues` |
| `SigningKey.fromSeed(seed)` / `.generate()` / `.fromBytes(sk, publicKey)` | constructors |
| `signingKey.sign(msg)` / `sign(signingKey, msg)` | pure `ML-DSA.Sign`, empty context, **hedged** (32-byte `rnd` from the CSPRNG) |
| `signingKey.signDeterministic(msg)` / `signDeterministic(...)` | deterministic (`rnd = 0^32`) |
| `signingKey.publicKey`, `.toBytes()`, `.free()` | public key, 4032-byte export, zeroize + release |
| `verify(publicKey, msg, signature)` → `boolean` | pure `ML-DSA.Verify`, empty context |
| `encodeVerifyInput(publicKey, signature, msg)` | `5261 + msg.length`-byte calldata |
| `decodeVerifyInput(input)` / `verifyInput(input)` | split / locally verify calldata |
| `estimateGas(msgLen)` → `number` | precompile gas (not final) |
| `encodeOutput(valid)` / `decodeOutput(bytes \| hex)` | 32-byte result word |
| `ethCallRequest(calldata, { id, block }?)` | `eth_call` JSON-RPC body for the precompile |
| `toHex(bytes)` / `fromHex(hex)` | `0x`-prefixed hex helpers |

All byte arguments must be `Uint8Array` (Node `Buffer` works). The context
string is always empty and is not exposed. Constants: `PK_LEN`, `SK_LEN`,
`SIG_LEN`, `SEED_LEN`, `MIN_INPUT_LEN`, `OUTPUT_LEN`, `BASE_GAS`,
`GAS_PER_WORD`, `ML_DSA_PRECOMPILE_ADDRESS`. Type declarations are in
`index.d.ts`.

Errors are `MlDsaError` with a `code` (`InvalidLength`, `InputTooShort`,
`InvalidHex`, `InconsistentSigningKey`, `Signing`, `InvalidOutput`, `Rng`,
`NotInitialized`, `InvalidState`) plus `what` / `expected` / `actual` / `min`
where they apply. Use `isMlDsaError(err)`; errors raised inside WebAssembly
have the same shape. Wrong argument types throw `TypeError` / `RangeError`.
Malformed signatures (bad hint encoding, norm violations) verify as `false`.

## Security notes

- The signing key lives in WebAssembly memory and is zeroized when you call
  `free()` (or `using key = ...`), or later by the garbage collector.
  `toBytes()` returns a JS copy that this SDK cannot zeroize; avoid it, and
  store the 32-byte seed in a secret manager instead.
- `String(key)`, `JSON.stringify(key)` and `util.inspect(key)` never print key
  material.
- Random seeds and hedged signing randomness come only from
  `crypto.getRandomValues`.
- Never hardcode or commit seeds or signing keys.

## Example

```sh
npm run build
node examples/precompile_call.mjs --json > call.json
curl -s -X POST "$XLAYER_RPC_URL" -H 'Content-Type: application/json' -d @call.json
```

## Tests

`npm test` (Node's built-in test runner) covers:

- The public vectors shared with the Rust SDK (`../rust/tests/vectors`):
  - NIST ACVP ML-DSA-65 keyGen: all 25 vectors.
  - ACVP sigGen / sigVer, external pure interface. Empty-context vectors give the expected result, and signatures made with a non-empty context are rejected.
  - Wycheproof `mldsa_65_verify_test`: 203 empty-context vectors, plus the 7 non-empty-context ones rejected.
- Round trips, determinism, hedged randomness, tampering, typed length errors, key import checks, `free()`, the calldata layout, the gas formula, the output word, the init behaviour, and that no secrets appear in string output.
