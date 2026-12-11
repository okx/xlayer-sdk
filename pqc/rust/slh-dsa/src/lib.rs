//! SLH-DSA-SHA2-128s (FIPS 205) SDK for the XLayer SLH-DSA verifier precompile.
//!
//! - [`keygen_from_seed`] / [`generate`] create a keypair.
//! - [`sign`] produces a 7856-byte signature over a 32-byte message using pure
//!   FIPS 205 `slh-sign` with an empty context string and the hedged variant
//!   (fresh randomness per signature); [`sign_deterministic`] is the
//!   deterministic variant (`opt_rand = pk_seed`).
//! - [`verify`] is pure FIPS 205 `slh-verify` with an empty context string.
//! - [`encode_verify_input`] builds the precompile calldata and
//!   [`decode_output`] reads the precompile's 32-byte result word.
//!
//! ```
//! use xlayer_slh_dsa::{decode_output, encode_verify_input, generate, sign, verify, INPUT_LEN};
//!
//! let (sk, pk) = generate()?;
//! let msg = [0x42u8; 32]; // usually a 32-byte digest
//! let sig = sign(&sk, &msg)?;
//! assert!(verify(&pk, &msg, &sig));
//!
//! let calldata = encode_verify_input(&pk, &msg, &sig);
//! assert_eq!(calldata.len(), INPUT_LEN);
//! // send `calldata` to SLH_DSA_PRECOMPILE_ADDRESS via eth_call, then:
//! let mut word = [0u8; 32];
//! word[31] = 1;
//! assert!(decode_output(&word)?);
//! # Ok::<(), xlayer_slh_dsa::Error>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod error;
mod precompile;

use core::fmt;

use slh_dsa::Sha2_128s;
use zeroize::{Zeroize, Zeroizing};

pub use error::Error;
pub use precompile::{
    decode_output, decode_verify_input, encode_output, encode_verify_input, verify_input,
    INPUT_LEN, OUTPUT_LEN, SLH_DSA_PRECOMPILE_ADDRESS, SLH_DSA_PRECOMPILE_ADDRESS_HEX,
    SLH_DSA_PRECOMPILE_GAS,
};

/// Security parameter `n` of SLH-DSA-SHA2-128s, in bytes.
const N: usize = 16;

/// Length of the FIPS 205 key generation seed `sk_seed || sk_prf || pk_seed`.
pub const SEED_LEN: usize = 3 * N;
/// Length of a serialized public key `pk_seed || pk_root`.
pub const PK_LEN: usize = 2 * N;
/// Length of a serialized signing key `sk_seed || sk_prf || pk_seed || pk_root`.
pub const SK_LEN: usize = 4 * N;
/// Length of the message accepted by the precompile (a 32-byte digest).
pub const MSG_LEN: usize = 32;
/// Length of an SLH-DSA-SHA2-128s signature.
pub const SIG_LEN: usize = 7856;

/// FIPS 205 Algorithm 22 message prefix for pure signing with an empty
/// context: `M' = toByte(0, 1) || toByte(|ctx|, 1) || ctx || M`.
const PURE_EMPTY_CONTEXT_PREFIX: [u8; 2] = [0x00, 0x00];

/// An SLH-DSA-SHA2-128s signing key.
///
/// Secret material is zeroized on drop and never printed by `Debug`.
pub struct SigningKey(slh_dsa::SigningKey<Sha2_128s>);

/// An SLH-DSA-SHA2-128s public (verifying) key.
#[derive(Clone, PartialEq, Eq)]
pub struct VerifyingKey(slh_dsa::VerifyingKey<Sha2_128s>);

/// An SLH-DSA-SHA2-128s signature (always exactly [`SIG_LEN`] bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct Signature(Box<[u8; SIG_LEN]>);

/// Derives a keypair from the raw FIPS 205 key generation input
/// `sk_seed(16) || sk_prf(16) || pk_seed(16)` (`slh_keygen_internal`).
///
/// Deterministic: the same seed always yields the same keypair. The seed is
/// secret; keep it as protected as the signing key itself.
pub fn keygen_from_seed(seed: &[u8; SEED_LEN]) -> (SigningKey, VerifyingKey) {
    let (sk_seed, rest) = seed.split_at(N);
    let (sk_prf, pk_seed) = rest.split_at(N);
    let sk = SigningKey(slh_dsa::SigningKey::slh_keygen_internal(
        sk_seed, sk_prf, pk_seed,
    ));
    let pk = sk.verifying_key();
    (sk, pk)
}

/// Same as [`keygen_from_seed`] for a seed of unchecked length.
///
/// # Errors
/// [`Error::InvalidLength`] if `seed` is not exactly [`SEED_LEN`] bytes.
pub fn keygen_from_seed_slice(seed: &[u8]) -> Result<(SigningKey, VerifyingKey), Error> {
    let seed: &[u8; SEED_LEN] = seed
        .try_into()
        .map_err(|_| invalid_length("seed", SEED_LEN, seed.len()))?;
    Ok(keygen_from_seed(seed))
}

/// Generates a fresh keypair from a seed drawn from the operating system
/// CSPRNG.
///
/// # Errors
/// [`Error::Rng`] if the operating system random number generator fails.
pub fn generate() -> Result<(SigningKey, VerifyingKey), Error> {
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    getrandom::fill(seed.as_mut()).map_err(|_| Error::Rng)?;
    Ok(keygen_from_seed(&seed))
}

/// Signs a 32-byte message with pure FIPS 205 `slh-sign`, an empty context
/// string and the hedged variant (`opt_rand` drawn from the operating system
/// CSPRNG). Signatures differ between calls but all verify. This is the
/// recommended default; [`sign_deterministic`] gives reproducible output.
///
/// # Errors
/// [`Error::Rng`] if the operating system random number generator fails.
pub fn sign(sk: &SigningKey, msg: &[u8; MSG_LEN]) -> Result<Signature, Error> {
    let mut opt_rand = Zeroizing::new([0u8; N]);
    getrandom::fill(opt_rand.as_mut()).map_err(|_| Error::Rng)?;
    Ok(sign_internal(sk, msg, Some(&opt_rand)))
}

/// Signs a 32-byte message with pure FIPS 205 `slh-sign`, an empty context
/// string and the deterministic variant (`opt_rand = pk_seed`). The same key
/// and message always give the same signature; prefer [`sign`] in production.
pub fn sign_deterministic(sk: &SigningKey, msg: &[u8; MSG_LEN]) -> Signature {
    sign_internal(sk, msg, None)
}

/// Verifies a signature with pure FIPS 205 `slh-verify` and an empty context
/// string, matching the XLayer precompile.
pub fn verify(pk: &VerifyingKey, msg: &[u8; MSG_LEN], sig: &Signature) -> bool {
    let Ok(sig) = slh_dsa::Signature::<Sha2_128s>::try_from(sig.0.as_slice()) else {
        return false;
    };
    pk.0.try_verify_with_context(msg, &[], &sig).is_ok()
}

/// Same as [`verify`] for raw byte inputs of unchecked length.
///
/// # Errors
/// [`Error::InvalidLength`] if any input has the wrong length. A well-formed
/// but invalid signature returns `Ok(false)`.
pub fn verify_bytes(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, Error> {
    let pk = VerifyingKey::from_bytes(pk)?;
    let msg = message_from_slice(msg)?;
    let sig = Signature::from_bytes(sig)?;
    Ok(verify(&pk, &msg, &sig))
}

fn sign_internal(sk: &SigningKey, msg: &[u8; MSG_LEN], addrnd: Option<&[u8; N]>) -> Signature {
    let sig = sk.0.slh_sign_internal(
        &[&PURE_EMPTY_CONTEXT_PREFIX, msg],
        addrnd.map(|r| r.as_slice()),
    );
    let mut out = Box::new([0u8; SIG_LEN]);
    out.copy_from_slice(&sig.to_bytes());
    Signature(out)
}

fn message_from_slice(msg: &[u8]) -> Result<[u8; MSG_LEN], Error> {
    msg.try_into()
        .map_err(|_| invalid_length("message", MSG_LEN, msg.len()))
}

fn invalid_length(what: &'static str, expected: usize, actual: usize) -> Error {
    Error::InvalidLength {
        what,
        expected,
        actual,
    }
}

fn strip_hex_prefix(s: &str) -> &str {
    s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s)
}

fn decode_hex_into(s: &str, out: &mut [u8], what: &'static str) -> Result<(), Error> {
    let s = strip_hex_prefix(s);
    if s.len() % 2 != 0 {
        return Err(Error::InvalidHex);
    }
    if s.len() / 2 != out.len() {
        return Err(invalid_length(what, out.len(), s.len() / 2));
    }
    hex::decode_to_slice(s, out).map_err(|_| Error::InvalidHex)
}

/// Appends `0x`-prefixed lowercase hex without intermediate allocations, so
/// secret bytes only ever live in the caller-provided buffer.
fn push_hex(out: &mut String, bytes: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    out.push_str("0x");
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(2 + 2 * bytes.len());
    push_hex(&mut s, bytes);
    s
}

impl SigningKey {
    /// See [`keygen_from_seed`].
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        keygen_from_seed(seed).0
    }

    /// See [`generate`].
    ///
    /// # Errors
    /// [`Error::Rng`] if the operating system random number generator fails.
    pub fn generate() -> Result<Self, Error> {
        generate().map(|(sk, _)| sk)
    }

    /// Parses a [`SK_LEN`]-byte signing key `sk_seed || sk_prf || pk_seed || pk_root`.
    ///
    /// The embedded public key is recomputed from the seeds and must match.
    ///
    /// # Errors
    /// [`Error::InvalidLength`] on a wrong length,
    /// [`Error::InconsistentSigningKey`] if `pk_root` does not match the seeds.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != SK_LEN {
            return Err(invalid_length("signing key", SK_LEN, bytes.len()));
        }
        let (seed, pk_root) = bytes.split_at(SEED_LEN);
        let derived = slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(
            &seed[..N],
            &seed[N..2 * N],
            &seed[2 * N..],
        );
        let derived_vk: &slh_dsa::VerifyingKey<Sha2_128s> = derived.as_ref();
        if derived_vk.to_bytes()[N..] != *pk_root {
            return Err(Error::InconsistentSigningKey);
        }
        Ok(Self(derived))
    }

    /// Parses a hex (optionally `0x`-prefixed) signing key. See [`Self::from_bytes`].
    ///
    /// # Errors
    /// [`Error::InvalidHex`], [`Error::InvalidLength`] or
    /// [`Error::InconsistentSigningKey`].
    pub fn from_hex(s: &str) -> Result<Self, Error> {
        let mut bytes = Zeroizing::new([0u8; SK_LEN]);
        decode_hex_into(s, bytes.as_mut(), "signing key")?;
        Self::from_bytes(bytes.as_ref())
    }

    /// Serializes the signing key; the returned buffer is zeroized on drop.
    pub fn to_bytes(&self) -> Zeroizing<[u8; SK_LEN]> {
        let mut raw = self.0.to_bytes();
        let mut out = Zeroizing::new([0u8; SK_LEN]);
        out.copy_from_slice(&raw);
        raw.zeroize();
        out
    }

    /// Serializes the signing key as `0x`-prefixed lowercase hex; the returned
    /// string is zeroized on drop.
    pub fn to_hex(&self) -> Zeroizing<String> {
        let bytes = self.to_bytes();
        let mut s = Zeroizing::new(String::with_capacity(2 + 2 * SK_LEN));
        push_hex(&mut s, bytes.as_ref());
        s
    }

    /// Returns the matching public key.
    pub fn verifying_key(&self) -> VerifyingKey {
        let vk: &slh_dsa::VerifyingKey<Sha2_128s> = self.0.as_ref();
        VerifyingKey(vk.clone())
    }

    /// See [`sign`].
    ///
    /// # Errors
    /// [`Error::Rng`] if the operating system random number generator fails.
    pub fn sign(&self, msg: &[u8; MSG_LEN]) -> Result<Signature, Error> {
        sign(self, msg)
    }

    /// See [`sign_deterministic`].
    pub fn sign_deterministic(&self, msg: &[u8; MSG_LEN]) -> Signature {
        sign_deterministic(self, msg)
    }

    /// Hedged signature over a message of unchecked length. See [`sign`].
    ///
    /// # Errors
    /// [`Error::InvalidLength`] if `msg` is not exactly [`MSG_LEN`] bytes,
    /// [`Error::Rng`] if the operating system random number generator fails.
    pub fn try_sign(&self, msg: &[u8]) -> Result<Signature, Error> {
        sign(self, &message_from_slice(msg)?)
    }

    /// Deterministic signature over a message of unchecked length. See
    /// [`sign_deterministic`].
    ///
    /// # Errors
    /// [`Error::InvalidLength`] if `msg` is not exactly [`MSG_LEN`] bytes.
    pub fn try_sign_deterministic(&self, msg: &[u8]) -> Result<Signature, Error> {
        Ok(sign_deterministic(self, &message_from_slice(msg)?))
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("verifying_key", &self.verifying_key())
            .finish_non_exhaustive()
    }
}

impl VerifyingKey {
    /// Parses a [`PK_LEN`]-byte public key `pk_seed || pk_root`.
    ///
    /// # Errors
    /// [`Error::InvalidLength`] on a wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        slh_dsa::VerifyingKey::try_from(bytes)
            .map(Self)
            .map_err(|_| invalid_length("public key", PK_LEN, bytes.len()))
    }

    /// Parses a hex (optionally `0x`-prefixed) public key.
    ///
    /// # Errors
    /// [`Error::InvalidHex`] or [`Error::InvalidLength`].
    pub fn from_hex(s: &str) -> Result<Self, Error> {
        let mut bytes = [0u8; PK_LEN];
        decode_hex_into(s, &mut bytes, "public key")?;
        Self::from_bytes(&bytes)
    }

    /// Serializes the public key.
    pub fn to_bytes(&self) -> [u8; PK_LEN] {
        let mut out = [0u8; PK_LEN];
        out.copy_from_slice(&self.0.to_bytes());
        out
    }

    /// Serializes the public key as `0x`-prefixed lowercase hex.
    pub fn to_hex(&self) -> String {
        to_hex(&self.to_bytes())
    }

    /// See [`verify`].
    pub fn verify(&self, msg: &[u8; MSG_LEN], sig: &Signature) -> bool {
        verify(self, msg, sig)
    }
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VerifyingKey({})", self.to_hex())
    }
}

impl fmt::Display for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl Signature {
    /// Parses a [`SIG_LEN`]-byte signature.
    ///
    /// # Errors
    /// [`Error::InvalidLength`] on a wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != SIG_LEN {
            return Err(invalid_length("signature", SIG_LEN, bytes.len()));
        }
        let mut out = Box::new([0u8; SIG_LEN]);
        out.copy_from_slice(bytes);
        Ok(Self(out))
    }

    /// Parses a hex (optionally `0x`-prefixed) signature.
    ///
    /// # Errors
    /// [`Error::InvalidHex`] or [`Error::InvalidLength`].
    pub fn from_hex(s: &str) -> Result<Self, Error> {
        let mut out = Box::new([0u8; SIG_LEN]);
        decode_hex_into(s, out.as_mut_slice(), "signature")?;
        Ok(Self(out))
    }

    /// Returns the raw signature bytes.
    pub fn as_bytes(&self) -> &[u8; SIG_LEN] {
        &self.0
    }

    /// Serializes the signature as `0x`-prefixed lowercase hex.
    pub fn to_hex(&self) -> String {
        to_hex(self.0.as_slice())
    }
}

impl AsRef<[u8]> for Signature {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({}.., {SIG_LEN} bytes)", to_hex(&self.0[..8]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_key_debug_hides_secret() {
        let seed: [u8; SEED_LEN] = core::array::from_fn(|i| i as u8);
        let (sk, pk) = keygen_from_seed(&seed);
        let debug = format!("{sk:?}");
        let secret_hex = hex::encode(&sk.to_bytes()[..2 * N]);
        assert!(!debug.contains(&secret_hex));
        assert!(debug.contains(&pk.to_hex()));
    }

    #[test]
    fn hex_helpers() {
        assert_eq!(to_hex(&[0x00, 0xab, 0xff]), "0x00abff");
        assert_eq!(strip_hex_prefix("0Xab"), "ab");
        let mut buf = [0u8; 2];
        assert_eq!(
            decode_hex_into("abc", &mut buf, "x"),
            Err(Error::InvalidHex)
        );
        assert_eq!(
            decode_hex_into("zzzz", &mut buf, "x"),
            Err(Error::InvalidHex)
        );
        assert_eq!(
            decode_hex_into("0xaabbcc", &mut buf, "x"),
            Err(invalid_length("x", 2, 3))
        );
        assert_eq!(decode_hex_into("0xAAbb", &mut buf, "x"), Ok(()));
        assert_eq!(buf, [0xaa, 0xbb]);
    }
}
