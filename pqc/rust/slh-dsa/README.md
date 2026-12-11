# xlayer-slh-dsa

Rust SDK for the XLayer SLH-DSA verifier precompile: SLH-DSA-SHA2-128s
([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) key generation, signing,
verification and precompile calldata encoding.

Built on RustCrypto [`slh-dsa`](https://crates.io/crates/slh-dsa) pinned to
`=0.2.0-rc.5`, the same version the chain-side precompile uses, so SDK
signatures and verification results match the precompile byte-for-byte.

## Precompile

| Item | Value |
|---|---|
| Address | `0x786c617965720000000000000000000000000101` (`SLH_DSA_PRECOMPILE_ADDRESS`) |
| Input | `pk(32) \|\| msg(32) \|\| sig(7856)` = 7920 bytes (`INPUT_LEN`) |
| Output | 32-byte word: `0x..01` valid, `0x..00` invalid |
| Gas | 30000 flat (`SLH_DSA_PRECOMPILE_GAS`), charged on every call; see [Why this gas cost](#why-this-gas-cost) |
| Scheme | pure FIPS 205 `slh-verify`, empty context string |

Constants: `PK_LEN = 32`, `SK_LEN = 64`, `MSG_LEN = 32`, `SEED_LEN = 48`,
`SIG_LEN = 7856`, `INPUT_LEN = 7920`, `OUTPUT_LEN = 32`.

## Why this gas cost

The precompile charges a flat **30,000 gas** per call, regardless of input or
whether the signature is valid. The number comes from a benchmark, not a guess:

| Operation | Time (AWS Linux, release build) |
|---|---|
| SLH-DSA-SHA2-128s verify | ~193 us |
| `ecrecover` (3000 gas) | ~31.7 us |

- **Priced relative to `ecrecover`.** Gas should track the compute a node spends.
  Verify takes ~6.2x as long as `ecrecover`, which is ~18,600 gas at the
  `ecrecover` price (3000 gas / 31.7 us).
- **~1.6x safety margin.** 30,000 rounds that up so validators on slower
  hardware are not under-charged. Under-pricing a precompile is a DoS vector:
  a block full of cheap-but-slow verifications would stall block processing.
- **Flat, not metered.** The input is always exactly 7920 bytes and verification
  cost does not depend on its contents, so a fixed price is simple and
  predictable. The precompile never reverts; running out of gas is its only
  failure mode, so callers should forward at least 30,000 gas.

## API

| Function | Description |
|---|---|
| `keygen_from_seed(&[u8; 48]) -> (SigningKey, VerifyingKey)` | FIPS 205 `slh_keygen_internal` from `sk_seed(16) \|\| sk_prf(16) \|\| pk_seed(16)`; deterministic |
| `keygen_from_seed_slice(&[u8])` | same, returns `Error::InvalidLength` on a wrong seed length |
| `generate()` | random keypair from the OS CSPRNG (`getrandom`) |
| `sign(&sk, &[u8; 32]) -> Signature` | pure `slh-sign`, empty context, deterministic variant |
| `sign_hedged(&sk, &[u8; 32])` | pure `slh-sign`, empty context, hedged (randomized) variant |
| `verify(&pk, &[u8; 32], &sig) -> bool` | pure `slh-verify`, empty context |
| `verify_bytes(&[u8], &[u8], &[u8]) -> Result<bool>` | `verify` on raw bytes with length checks |
| `encode_verify_input(&pk, &msg, &sig) -> Vec<u8>` | 7920-byte precompile calldata |
| `decode_verify_input` / `verify_input` | split / locally verify calldata |
| `decode_output(&[u8]) -> Result<bool>` | decode the 32-byte result word |

`SigningKey`, `VerifyingKey` and `Signature` support `from_bytes`, `from_hex`
(optional `0x` prefix), `to_bytes`/`as_bytes` and `to_hex`.

Security properties:

- Signing keys are zeroized on drop; `SigningKey::to_bytes`/`to_hex` return
  `Zeroizing` buffers. `Debug` for `SigningKey` prints only the public key.
- `SigningKey::from_bytes` recomputes the public key from the seeds and rejects
  mismatching keys.
- Every bad input returns a typed `Error`; nothing panics on malformed input.
- Never hardcode or commit seeds or signing keys. Store the 48-byte seed (or
  64-byte signing key) in a secret manager.

## Usage

```toml
[dependencies]
xlayer-slh-dsa = { git = "https://gitlab.okg.com/github/xlayer-sdk" }
```

```rust
use xlayer_slh_dsa::{decode_output, encode_verify_input, generate, sign, verify};

fn main() -> Result<(), xlayer_slh_dsa::Error> {
    // keygen (or `keygen_from_seed(&seed)` with a stored 48-byte seed)
    let (sk, pk) = generate()?;

    // sign a 32-byte digest
    let msg = [0x42u8; 32];
    let sig = sign(&sk, &msg);
    assert!(verify(&pk, &msg, &sig));

    // precompile calldata: send to SLH_DSA_PRECOMPILE_ADDRESS via eth_call
    let calldata = encode_verify_input(&pk, &msg, &sig);
    assert_eq!(calldata.len(), 7920);

    // decode the eth_call result
    let mut result = [0u8; 32];
    result[31] = 1;
    assert!(decode_output(&result)?);
    Ok(())
}
```

### Sign and verify with a private key

`examples/sign_verify.rs` wraps `slh-dsa` (pure FIPS 205, empty context) in
two hex-based helpers you can copy into an application:

```rust
use xlayer_slh_dsa::{Error, Signature, SigningKey, VerifyingKey, MSG_LEN};

/// Sign a 32-byte message with a hex private key (64-byte signing key).
fn sign_with_private_key(private_key_hex: &str, msg: &[u8; MSG_LEN]) -> Result<Signature, Error> {
    Ok(SigningKey::from_hex(private_key_hex)?.sign(msg))
}

/// Verify a hex signature with a hex public key (same check as the precompile).
fn verify_signature(public_key_hex: &str, msg: &[u8; MSG_LEN], signature_hex: &str) -> Result<bool, Error> {
    let pk = VerifyingKey::from_hex(public_key_hex)?;
    Ok(pk.verify(msg, &Signature::from_hex(signature_hex)?))
}
```

The example also accepts the 48-byte key generation seed as the private key
and doubles as a small CLI:

```sh
cargo run --example sign_verify                                  # in-memory demo
cargo run --example sign_verify -- keygen sk.hex                 # private key -> sk.hex (0600), prints public key
export SLH_DSA_PRIVATE_KEY="$(cat sk.hex)"                       # private key only via env var, never argv
cargo run --example sign_verify -- sign <MSG_HEX_32> sig.hex     # writes signature hex
cargo run --example sign_verify -- verify <PK_HEX> <MSG_HEX_32> sig.hex   # prints valid / invalid
```

### eth_call

The runnable example generates a keypair, signs, builds the calldata and writes
an `eth_call` JSON-RPC body:

```sh
cargo run --example slh_dsa_precompile_call -- call.json
curl -s -X POST "$XLAYER_RPC_URL" -H 'Content-Type: application/json' -d @call.json
# {"jsonrpc":"2.0","id":1,"result":"0x0000000000000000000000000000000000000000000000000000000000000001"}
```

Pass the hex-decoded `result` to `decode_output`. Smart contracts can call the
precompile with `staticcall(gas, 0x786c617965720000000000000000000000000101, ...)`
using the same 7920-byte input.

## Development

```sh
cargo +nightly fmt --all
cargo +nightly clippy --all-features --all-targets -- -D warnings
cargo test
```

`cargo test` includes `tests/js_vectors.rs`, which checks vectors produced by
the [JS SDK](../../js) (`pqc/vectors/slh-dsa/js.json`). It requires byte-identical
keys, deterministic signatures and calldata, and checks that the JS signatures
verify. `examples/cross_vectors.rs` writes the matching Rust vectors
(`pqc/vectors/slh-dsa/rust.json`) that the JS tests check. For a live round trip
with fresh random keys in both directions, run `sh pqc/scripts/cross-verify.sh`.
