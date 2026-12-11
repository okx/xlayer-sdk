use thiserror::Error;

/// Errors returned by this crate. Every fallible operation fails closed with a
/// typed error instead of panicking.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum Error {
    /// An input had the wrong number of bytes.
    #[error("invalid {what} length: expected {expected} bytes, got {actual}")]
    InvalidLength {
        /// What was being parsed (e.g. `"seed"`, `"signature"`).
        what: &'static str,
        /// Required length in bytes.
        expected: usize,
        /// Length that was supplied in bytes.
        actual: usize,
    },
    /// A hex string contained non-hex characters or an odd number of digits.
    #[error("invalid hex encoding")]
    InvalidHex,
    /// A serialized signing key whose embedded public key does not match the
    /// key derived from its seeds.
    #[error("invalid signing key: embedded public key does not match its seeds")]
    InconsistentSigningKey,
    /// A precompile output word that is neither `0x..00` nor `0x..01`.
    #[error("invalid precompile output word")]
    InvalidOutput,
    /// The operating system random number generator failed.
    #[error("operating system random number generator failure")]
    Rng,
}
