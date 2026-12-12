//! Helpers for the XLayer SLH-DSA-SHA2-128s verifier precompile.
//!
//! Input: `pk(32) || msg(32) || sig(7856)` = [`INPUT_LEN`] bytes.
//! Output: one 32-byte word, `0x..01` if the signature is valid and `0x..00`
//! otherwise.

use crate::{invalid_length, verify, Error, Signature, VerifyingKey, MSG_LEN, PK_LEN, SIG_LEN};

/// Address of the XLayer SLH-DSA verifier precompile.
pub const SLH_DSA_PRECOMPILE_ADDRESS: [u8; 20] = [
    0x78, 0x6c, 0x61, 0x79, 0x65, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x01, 0x01,
];

/// [`SLH_DSA_PRECOMPILE_ADDRESS`] as a `0x`-prefixed hex string.
pub const SLH_DSA_PRECOMPILE_ADDRESS_HEX: &str = "0x786c617965720000000000000000000000000101";

/// Flat gas cost charged by the precompile on every call. Calibrated against
/// `ecrecover` with a ~1.6x margin (see the README); may still change on chain.
pub const SLH_DSA_PRECOMPILE_GAS: u64 = 30_000;

/// Length of the precompile input `pk || msg || sig`.
pub const INPUT_LEN: usize = PK_LEN + MSG_LEN + SIG_LEN;

/// Length of the precompile output word.
pub const OUTPUT_LEN: usize = 32;

/// Builds the precompile calldata `pk(32) || msg(32) || sig(7856)`
/// ([`INPUT_LEN`] bytes).
pub fn encode_verify_input(pk: &VerifyingKey, msg: &[u8; MSG_LEN], sig: &Signature) -> Vec<u8> {
    let mut input = Vec::with_capacity(INPUT_LEN);
    input.extend_from_slice(&pk.to_bytes());
    input.extend_from_slice(msg);
    input.extend_from_slice(sig.as_bytes());
    input
}

/// Splits precompile calldata back into its parts.
///
/// # Errors
/// [`Error::InvalidLength`] if `input` is not exactly [`INPUT_LEN`] bytes.
pub fn decode_verify_input(
    input: &[u8],
) -> Result<(VerifyingKey, [u8; MSG_LEN], Signature), Error> {
    if input.len() != INPUT_LEN {
        return Err(invalid_length("precompile input", INPUT_LEN, input.len()));
    }
    let (pk, rest) = input.split_at(PK_LEN);
    let (msg, sig) = rest.split_at(MSG_LEN);
    let mut msg_arr = [0u8; MSG_LEN];
    msg_arr.copy_from_slice(msg);
    Ok((
        VerifyingKey::from_bytes(pk)?,
        msg_arr,
        Signature::from_bytes(sig)?,
    ))
}

/// Verifies precompile calldata locally, mirroring the on-chain check.
///
/// # Errors
/// [`Error::InvalidLength`] if `input` is not exactly [`INPUT_LEN`] bytes.
pub fn verify_input(input: &[u8]) -> Result<bool, Error> {
    let (pk, msg, sig) = decode_verify_input(input)?;
    Ok(verify(&pk, &msg, &sig))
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
        .map_err(|_| invalid_length("precompile output", OUTPUT_LEN, output.len()))?;
    if *word == encode_output(true) {
        Ok(true)
    } else if *word == encode_output(false) {
        Ok(false)
    } else {
        Err(Error::InvalidOutput)
    }
}
