# xlayer-sdk

Client-side SDKs for working with the XLayer chain. Each feature lives in its own
top-level directory, with one subdirectory per language. Every language SDK has
its own build, tests and README.

| Feature | Directory | Languages |
|---|---|---|
| `XKO`-prefixed address conversion | [`address/`](./address) | JS, TS, Python, Go, Rust, Java |
| Post-quantum signatures for the XLayer verifier precompiles | [`pqc/`](./pqc) | Rust, JS |

## Repository layout

```
xlayer-sdk/
├── address/                 # XKO address <-> EVM address conversion (spec: address/README.md)
│   ├── js/                  #   JavaScript
│   ├── ts/                  #   TypeScript
│   ├── py/                  #   Python
│   ├── go/                  #   Go
│   ├── rust/                #   Rust
│   └── java/                #   Java (Maven + Gradle); the only artifact CI publishes
├── pqc/                     # Post-quantum signature SDKs, one per verifier precompile
│   ├── rust/                #   Cargo workspace, one shared Cargo.lock
│   │   ├── slh-dsa/         #     crate xlayer-slh-dsa: SLH-DSA-SHA2-128s (FIPS 205)
│   │   └── ml-dsa/          #     crate xlayer-ml-dsa:  ML-DSA-65 (FIPS 204)
│   └── js/                  #   npm package xlayer-pqc
│       ├── slh-dsa/         #     entry point xlayer-pqc/slh-dsa
│       └── ml-dsa/          #     entry point xlayer-pqc/ml-dsa
├── .okone-cicd/compile/     # CI build script: deploys address/java with Maven
├── build_java.sh            # Same as above, for running locally
└── pom.xml                  # CI-only root POM for the Sonar scan; builds nothing
```

## `address/`: XKO address conversion

XLayer accepts both standard `0x` EVM addresses and `XKO`-prefixed addresses
(case-insensitive), for example `XKO70586BeEB7b7Aa2e7966DF9c8493C6CbFd75C625`.
Every language provides the same two functions:

- `toEvmAddress`: `XKO…`, `0x…` or bare hex to an EIP-55 checksummed `0x` address.
- `fromEvmAddress`: `0x…` address to `XKO…`.

See [address/README.md](./address/README.md) for the input rules, errors, RPC
support and how the chain rejects raw transactions that carry `XKO` addresses.

## `pqc/`: post-quantum signatures

SDKs for the XLayer post-quantum signature verifier precompiles. Each SDK covers
key generation, signing, local verification and precompile calldata encoding.
Each SDK pins the exact signature library version the chain-side precompile
uses, so its signatures and verification results match the chain byte-for-byte.

| Scheme | Precompile address | Rust | JS |
|---|---|---|---|
| SLH-DSA-SHA2-128s (FIPS 205) | `0x786c617965720000000000000000000000000101` | [`pqc/rust/slh-dsa`](./pqc/rust/slh-dsa) | [`pqc/js`](./pqc/js) (`xlayer-pqc/slh-dsa`) |
| ML-DSA-65 (FIPS 204) | `0x786c617965720000000000000000000000000100` | [`pqc/rust/ml-dsa`](./pqc/rust/ml-dsa) | [`pqc/js`](./pqc/js) (`xlayer-pqc/ml-dsa`) |

Both precompiles are available on **testnet** but not yet on **mainnet**, so
every SDK above (Rust and JS, SLH-DSA and ML-DSA) can only be used on testnet
for now.

On a network where a precompile is not available, a call to its address
succeeds with empty data instead of reverting. Read the "Calling from a
contract" section of the SDK READMEs before calling them from a contract.

Input format, gas and API are in each SDK's README. The workspace-level docs
are [pqc/rust/README.md](./pqc/rust/README.md) and
[pqc/js/README.md](./pqc/js/README.md).

## Development

Run commands inside the SDK's own directory:

| SDK | Directory | Test |
|---|---|---|
| PQC Rust | `pqc/rust` | `cargo test --workspace --release` (Rust 1.94+) |
| PQC JS | `pqc/js` | `npm ci && npm test` (Node.js 20.19+) |
| Address | `address/<lang>` | see `address/<lang>/README.md` |
