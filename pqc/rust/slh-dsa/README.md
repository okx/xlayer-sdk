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

## Activation

The precompile is not tied to a hardfork or a node build feature. Whether it
is callable is decided per block by the XLayer config precompile
(`0x786c617965720000000000000000000000000000`): feature bit 3 enables ML-DSA
and feature bit 4 enables SLH-DSA (this precompile is bit 4). The node reads
this config only on XLayer devnet, testnet and mainnet.

- While the config's global switch (bit 0) is off, the node applies its
  legacy defaults, which enable both precompiles.
- Once the global switch is on, each feature bit decides on its own. The
  config owner can enable or disable the precompile at any time, so treat
  availability as runtime state, not a constant.
- While the precompile is disabled its address has no code: a call
  **succeeds and returns empty data** instead of reverting. See
  [Calling from a contract](#calling-from-a-contract).

This describes the current chain-side implementation (XLayer `optimism`
repository, branch `xl/dev-pq`). Confirm the node version deployed on your
target network, and before relying on it check that the
[eth_call example](#eth_call) returns a 32-byte word.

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
  predictable. The precompile never reverts: invalid input returns `0x..00`
  and running out of gas is the only failing outcome, so callers should
  forward at least 30,000 gas. A disabled precompile returns empty data
  instead; see [Calling from a contract](#calling-from-a-contract).

## API

| Function | Description |
|---|---|
| `keygen_from_seed(&[u8; 48]) -> (SigningKey, VerifyingKey)` | FIPS 205 `slh_keygen_internal` from `sk_seed(16) \|\| sk_prf(16) \|\| pk_seed(16)`; deterministic |
| `keygen_from_seed_slice(&[u8])` | same, returns `Error::InvalidLength` on a wrong seed length |
| `generate()` | random keypair from the OS CSPRNG (`getrandom`) |
| `sign(&sk, &[u8; 32]) -> Result<Signature>` | pure `slh-sign`, empty context, **hedged** (16-byte `addrnd` from the OS CSPRNG, the FIPS 205 default) |
| `sign_deterministic(&sk, &[u8; 32]) -> Signature` | pure `slh-sign`, empty context, deterministic (`opt_rand = pk_seed`) |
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
- `sign` (and `SigningKey::sign` / `try_sign`) uses the hedged variant, as
  FIPS 205 recommends: fresh randomness per signature makes fault and
  side-channel attacks harder. Use `sign_deterministic` only for tests and
  reproducible output. Both variants verify the same way on chain.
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
    let sig = sign(&sk, &msg)?; // hedged; `sign_deterministic` for reproducible output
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
    SigningKey::from_hex(private_key_hex)?.sign(msg) // hedged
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

Pass the hex-decoded `result` to `decode_output`. An empty `0x` result means
the precompile is disabled at that block; `decode_output` reports it as
`Error::InvalidLength`.

## Calling from a contract

The precompile never reverts on bad input: an invalid signature or a malformed
input returns the `0x..00` word. A call still has four possible outcomes, and
a contract must tell them apart:

| Outcome | `success` | Return data |
|---|---|---|
| Valid signature | `true` | 32 bytes, `0x..01` |
| Invalid signature or malformed input | `true` | 32 bytes, `0x..00` |
| Precompile disabled at this block (see [Activation](#activation)) | `true` | empty |
| Not enough gas forwarded | `false` | empty |

Checking `success` alone accepts every signature while the precompile is
disabled. Accept a signature only if the call succeeded, returned exactly
32 bytes and the word equals 1:

```solidity
address constant SLH_DSA_VERIFIER = 0x786C617965720000000000000000000000000101;

function verifySlhDsa(bytes32 pk, bytes32 digest, bytes memory sig) internal view returns (bool) {
    (bool ok, bytes memory ret) = SLH_DSA_VERIFIER.staticcall(abi.encodePacked(pk, digest, sig));
    return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
}
```

- In assembly, check `returndatasize() == 32` before reading the result. With
  `staticcall(gas(), addr, in, len, out, 32)` an empty return leaves the `out`
  buffer unchanged, so `mload(out)` reads whatever was there before.
- Compare the word with `1` exactly, not with `!= 0`.
- Forward at least 30,000 gas. With less, the call fails with
  `success = false`, which the check above treats as invalid.

## Development

```sh
cargo +nightly fmt --all
cargo +nightly clippy --all-features --all-targets -- -D warnings
cargo test
```
