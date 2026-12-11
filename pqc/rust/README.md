# XLayer PQC Rust SDKs

A Cargo workspace with one crate per XLayer post-quantum verifier precompile:

| Crate | Directory | Scheme | MSRV |
|---|---|---|---|
| [`xlayer-slh-dsa`](./slh-dsa) | `slh-dsa/` | SLH-DSA-SHA2-128s (FIPS 205) | 1.85 |
| [`xlayer-ml-dsa`](./ml-dsa) | `ml-dsa/` | ML-DSA-65 (FIPS 204) | 1.94 |

Each crate pins the exact signature library version that the chain-side
precompile uses. See each crate's README for its API, precompile address and gas.

## Usage

Cargo finds a crate by name anywhere in the repository, so depend on each crate
separately:

```toml
[dependencies]
xlayer-slh-dsa = { git = "https://gitlab.okg.com/github/xlayer-sdk" }
xlayer-ml-dsa = { git = "https://gitlab.okg.com/github/xlayer-sdk" }
```

## Development

Run from `pqc/rust`. The workspace shares one `Cargo.lock` and one `target/`.
`xlayer-ml-dsa` needs Rust 1.94+, so use a toolchain at least that new when
building the whole workspace.

```sh
cargo +nightly fmt --all
cargo clippy --workspace --all-features --all-targets -- -D warnings
cargo test --workspace --release
cargo test -p xlayer-slh-dsa          # one crate
```

The SLH-DSA crate is cross-verified against the [JS SDK](../js): see
`slh-dsa/tests/js_vectors.rs` and `sh ../scripts/cross-verify.sh`.
