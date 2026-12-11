# description

this project contains all utilities for client interacting with xlayer chain. supported features are listed as below
- [XKO address conversion](./address)
- Post-quantum signatures for the XLayer verifier precompiles ([pqc](./pqc)):
  - SLH-DSA-SHA2-128s (FIPS 205): [rust](./pqc/rust/slh-dsa), [js](./pqc/js) (cross-verified against each other)
  - ML-DSA-65 (FIPS 204): [rust](./pqc/rust/ml-dsa)
