# xlayer-pqc (JavaScript)

JavaScript SDK for the XLayer post-quantum verifier precompiles. Each scheme is a
subpath entry point of the `xlayer-pqc` package:

| Entry point | Scheme | Rust counterpart |
|---|---|---|
| `xlayer-pqc/slh-dsa` | SLH-DSA-SHA2-128s ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) | [`xlayer-slh-dsa`](../rust/slh-dsa) |

ML-DSA-65 is only in Rust for now ([`xlayer-ml-dsa`](../rust/ml-dsa)).

- ESM only, Node.js >= 20.19 (also runs in browsers with WebCrypto).
- One runtime dependency: [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum)
  pinned to `0.7.1` (pure TypeScript, audited).
- TypeScript declarations included.

# `xlayer-pqc/slh-dsa`

SLH-DSA-SHA2-128s key generation, signing, verification and precompile calldata
encoding. Keys, deterministic signatures and calldata are **byte-for-byte
identical** to the Rust SDK, which uses the same `slh-dsa` version as the chain.
The shared [cross-implementation vectors](#cross-verification-with-rust) check this.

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

### Runnable example

```sh
node examples/slh-dsa-precompile-call.mjs call.json
curl -s -X POST "$XLAYER_RPC_URL" -H 'Content-Type: application/json' -d @call.json
# {"jsonrpc":"2.0","id":1,"result":"0x0000000000000000000000000000000000000000000000000000000000000001"}
```

## Cross-verification with Rust

`pqc/vectors/slh-dsa/` holds TEST-ONLY vectors generated by each SDK from the same fixed
seeds and messages. Each vector has keys, a deterministic signature, a hedged
signature and the calldata SHA-256.

| File | Generated by | Checked by |
|---|---|---|
| `rust.json` | `cargo run --release --example cross_vectors -- ../../vectors/slh-dsa/rust.json` (in `pqc/rust/slh-dsa`) | `test/slh-dsa-cross-rust.test.js` (part of `npm test`) |
| `js.json` | `npm run vectors:slh-dsa` | `pqc/rust/slh-dsa/tests/js_vectors.rs` (part of `cargo test`) |

Each side checks the other's vectors. It re-derives the keys from the seed and
reproduces the deterministic signature byte-for-byte. It also verifies both
signatures, rejects tampered ones and checks the calldata hash. The JS test
additionally asserts that the two committed files agree on every deterministic
field. The JS tests also pin the Rust SDK's regression digest and the NIST ACVP
keyGen vectors.

To cross-verify with **fresh random keys** in both directions as well (needs
`cargo` and Node):

```sh
npm run cross-verify      # runs ../scripts/cross-verify.sh
```

Regenerate the committed vectors (both files) only when the vector format
changes. A change in a deterministic field means the implementations diverged.

## Development

```sh
npm ci
npm test                  # SDK behaviour + Rust cross-vectors
npm run cross-verify      # live random round trip against the Rust SDK
```
