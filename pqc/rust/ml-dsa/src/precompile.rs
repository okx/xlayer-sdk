//! Helpers for the XLayer ML-DSA-65 verifier precompile.
//!
//! Input: `pk(1952) || sig(3309) || msg` = [`MIN_INPUT_LEN`] + `len(msg)`
//! bytes; the message has any length.
//! Output: one 32-byte word, `0x..01` if the signature is valid and `0x..00`
//! otherwise.
//! Gas: [`BASE_GAS`] + [`GAS_PER_WORD`] × ⌈`len(msg)` / 32⌉ ([`estimate_gas`]).

use crate::{verify, Error, Signature, VerifyingKey, PK_LEN, SIG_LEN};

/// Address of the XLayer ML-DSA-65 verifier precompile.
pub const ML_DSA_PRECOMPILE_ADDRESS: [u8; 20] = [
    0x78, 0x6c, 0x61, 0x79, 0x65, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x00,
];

/// [`ML_DSA_PRECOMPILE_ADDRESS`] as a `0x`-prefixed hex string.
pub const ML_DSA_PRECOMPILE_ADDRESS_HEX: &str = "0x786c617965720000000000000000000000000100";

/// Base gas charged by the precompile for every call. Note: not final and may
/// change on chain.
pub const BASE_GAS: u64 = 9_000;

/// Gas charged per 32-byte word of the message (rounded up). Note: not final
/// and may change on chain.
pub const GAS_PER_WORD: u64 = 6;

/// Length of the precompile input with an empty message, `pk || sig`.
pub const MIN_INPUT_LEN: usize = PK_LEN + SIG_LEN;

/// Length of the precompile output word.
pub const OUTPUT_LEN: usize = 32;

/// Gas the precompile charges for a message of `msg_len` bytes:
/// `BASE_GAS + GAS_PER_WORD * ceil(msg_len / 32)`.
///
/// A 32-byte digest costs 9006 and an empty message 9000. The schedule is not
/// final; treat the result as an estimate.
pub fn estimate_gas(msg_len: usize) -> u64 {
    let words = u64::try_from(msg_len.div_ceil(32)).unwrap_or(u64::MAX);
    BASE_GAS.saturating_add(GAS_PER_WORD.saturating_mul(words))
}

/// Builds the precompile calldata `pk(1952) || sig(3309) || msg`
/// ([`MIN_INPUT_LEN`] + `msg.len()` bytes).
///
/// Note the field order differs from the SLH-DSA precompile
/// (`pk || msg || sig`).
pub fn encode_verify_input(pk: &VerifyingKey, sig: &Signature, msg: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(MIN_INPUT_LEN + msg.len());
    input.extend_from_slice(pk.as_bytes());
    input.extend_from_slice(sig.as_bytes());
    input.extend_from_slice(msg);
    input
}

/// Splits precompile calldata back into public key, signature and message.
///
/// # Errors
/// [`Error::InputTooShort`] if `input` is shorter than [`MIN_INPUT_LEN`].
pub fn decode_verify_input(input: &[u8]) -> Result<(VerifyingKey, Signature, &[u8]), Error> {
    if input.len() < MIN_INPUT_LEN {
        return Err(Error::InputTooShort {
            min: MIN_INPUT_LEN,
            actual: input.len(),
        });
    }
    let (pk, rest) = input.split_at(PK_LEN);
    let (sig, msg) = rest.split_at(SIG_LEN);
    Ok((
        VerifyingKey::from_bytes(pk)?,
        Signature::from_bytes(sig)?,
        msg,
    ))
}

/// Verifies precompile calldata locally, mirroring the on-chain check.
///
/// # Errors
/// [`Error::InputTooShort`] if `input` is shorter than [`MIN_INPUT_LEN`].
pub fn verify_input(input: &[u8]) -> Result<bool, Error> {
    let (pk, sig, msg) = decode_verify_input(input)?;
    Ok(verify(&pk, msg, &sig))
}

/// Encodes a verification result as the precompile's 32-byte output word.
pub fn encode_output(valid: bool) -> [u8; OUTPUT_LEN] {
    let mut word = [0u8; OUTPUT_LEN];
    word[OUTPUT_LEN - 1] = u8::from(valid);
    word
}

/// Decodes the precompile's 32-byte output word: `0x..01` is `true`,
/// `0x..00` is `false`.
///
/// # Errors
/// [`Error::InvalidLength`] if `output` is not exactly [`OUTPUT_LEN`] bytes
/// (e.g. the empty output of a call where the precompile is not available,
/// or of a failed call),
/// [`Error::InvalidOutput`] for any other 32-byte value.
pub fn decode_output(output: &[u8]) -> Result<bool, Error> {
    let word: &[u8; OUTPUT_LEN] = output
        .try_into()
        .map_err(|_| crate::invalid_length("precompile output", OUTPUT_LEN, output.len()))?;
    if *word == encode_output(true) {
        Ok(true)
    } else if *word == encode_output(false) {
        Ok(false)
    } else {
        Err(Error::InvalidOutput)
    }
}
