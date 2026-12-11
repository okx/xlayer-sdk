//! Behavioural tests for the public SDK API.
//!
//! All seeds in this file are TEST-ONLY fixtures, never use them for real keys.

use std::sync::OnceLock;

use sha2::{Digest, Sha256};
use slh_dsa::signature::{Signer, Verifier};
use slh_dsa::Sha2_128s;
use xlayer_slh_dsa::{
    decode_output, decode_verify_input, encode_output, encode_verify_input, generate,
    keygen_from_seed, keygen_from_seed_slice, sign, sign_deterministic, verify, verify_bytes,
    verify_input, Error, Signature, SigningKey, VerifyingKey, INPUT_LEN, MSG_LEN, OUTPUT_LEN,
    PK_LEN, SEED_LEN, SIG_LEN, SK_LEN, SLH_DSA_PRECOMPILE_ADDRESS, SLH_DSA_PRECOMPILE_ADDRESS_HEX,
    SLH_DSA_PRECOMPILE_GAS,
};

/// TEST-ONLY seed: bytes 0x00..0x2f.
fn test_seed() -> [u8; SEED_LEN] {
    core::array::from_fn(|i| i as u8)
}

/// TEST-ONLY message: bytes 0xa0..0xbf.
fn test_msg() -> [u8; MSG_LEN] {
    core::array::from_fn(|i| 0xa0 + i as u8)
}

struct Fixture {
    sk: SigningKey,
    pk: VerifyingKey,
    sig: Signature,
}

/// SLH-DSA-SHA2-128s signing is slow, so share one deterministic signature.
fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let (sk, pk) = keygen_from_seed(&test_seed());
        let sig = sign_deterministic(&sk, &test_msg());
        Fixture { sk, pk, sig }
    })
}

fn len_err(what: &'static str, expected: usize, actual: usize) -> Error {
    Error::InvalidLength {
        what,
        expected,
        actual,
    }
}

#[test]
fn constants() {
    assert_eq!(PK_LEN, 32);
    assert_eq!(SK_LEN, 64);
    assert_eq!(MSG_LEN, 32);
    assert_eq!(SEED_LEN, 48);
    assert_eq!(SIG_LEN, 7856);
    assert_eq!(INPUT_LEN, 7920);
    assert_eq!(OUTPUT_LEN, 32);
    assert_eq!(SLH_DSA_PRECOMPILE_GAS, 30_000);
    assert_eq!(
        format!("0x{}", hex::encode(SLH_DSA_PRECOMPILE_ADDRESS)),
        SLH_DSA_PRECOMPILE_ADDRESS_HEX
    );
    assert_eq!(&SLH_DSA_PRECOMPILE_ADDRESS[..6], b"xlayer");
}

#[test]
fn keygen_is_deterministic() {
    let (sk1, pk1) = keygen_from_seed(&test_seed());
    let (sk2, pk2) = keygen_from_seed(&test_seed());
    assert_eq!(pk1, pk2);
    assert_eq!(*sk1.to_bytes(), *sk2.to_bytes());
    assert_eq!(sk1.verifying_key(), pk1);

    let (sk3, pk3) = keygen_from_seed_slice(&test_seed()).unwrap();
    assert_eq!(pk3, pk1);
    assert_eq!(*sk3.to_bytes(), *sk1.to_bytes());

    // FIPS 205 layout: SK = sk_seed || sk_prf || pk_seed || pk_root, PK = pk_seed || pk_root.
    let sk_bytes = sk1.to_bytes();
    assert_eq!(&sk_bytes[..SEED_LEN], &test_seed());
    assert_eq!(&sk_bytes[SEED_LEN - 16..], &pk1.to_bytes());

    let mut other = test_seed();
    other[0] ^= 1;
    assert_ne!(keygen_from_seed(&other).1, pk1);
}

#[test]
fn keygen_rejects_wrong_seed_length() {
    for len in [0, 16, SEED_LEN - 1, SEED_LEN + 1, 64] {
        let err = keygen_from_seed_slice(&vec![7u8; len]).unwrap_err();
        assert_eq!(err, len_err("seed", SEED_LEN, len));
    }
}

#[test]
fn generate_uses_fresh_randomness() {
    let (sk1, pk1) = generate().unwrap();
    let (_, pk2) = generate().unwrap();
    assert_ne!(pk1, pk2);
    assert_eq!(sk1.verifying_key(), pk1);
    assert_ne!(SigningKey::generate().unwrap().verifying_key(), pk1);
}

#[test]
fn sign_verify_round_trip() {
    let f = fixture();
    assert_eq!(f.sig.as_bytes().len(), SIG_LEN);
    assert!(verify(&f.pk, &test_msg(), &f.sig));
    assert!(f.pk.verify(&test_msg(), &f.sig));
    assert!(verify_bytes(&f.pk.to_bytes(), &test_msg(), f.sig.as_ref()).unwrap());
}

#[test]
fn deterministic_signing_is_reproducible() {
    let f = fixture();
    assert_eq!(sign_deterministic(&f.sk, &test_msg()), f.sig);
    assert_eq!(f.sk.sign_deterministic(&test_msg()), f.sig);
    assert_eq!(f.sk.try_sign_deterministic(&test_msg()).unwrap(), f.sig);
}

#[test]
fn matches_upstream_pure_slh_dsa_with_empty_context() {
    let f = fixture();
    let upstream_sk = slh_dsa::SigningKey::<Sha2_128s>::try_from(&f.sk.to_bytes()[..]).unwrap();
    let upstream_pk = slh_dsa::VerifyingKey::<Sha2_128s>::try_from(&f.pk.to_bytes()[..]).unwrap();

    // Deterministic pure slh-sign with an empty context, via two upstream entry points.
    let via_context = upstream_sk
        .try_sign_with_context(&test_msg(), &[], None)
        .unwrap();
    assert_eq!(via_context.to_vec(), f.sig.as_bytes().to_vec());
    let via_signer: slh_dsa::Signature<Sha2_128s> = upstream_sk.sign(&test_msg());
    assert_eq!(via_signer.to_vec(), f.sig.as_bytes().to_vec());

    // Upstream `Verifier::verify` (pure, empty context) accepts the SDK signature.
    let parsed = slh_dsa::Signature::<Sha2_128s>::try_from(f.sig.as_ref()).unwrap();
    assert!(upstream_pk.verify(&test_msg(), &parsed).is_ok());
}

#[test]
fn deterministic_signature_regression() {
    // Self-generated regression value (NOT a NIST vector): SHA-256 of the
    // deterministic signature for the TEST-ONLY seed and message above. A change
    // means the signing output drifted from the pinned slh-dsa version.
    let f = fixture();
    let digest = Sha256::digest(f.sig.as_bytes());
    assert_eq!(
        hex::encode(digest),
        "a4b640c33b2d10b8eb8a2b78761fc0706b79d4a0cc01419e98c64e0a18cefd44"
    );
}

#[test]
fn hedged_signing_verifies_and_is_randomized() {
    let f = fixture();
    // `sign` is hedged by default: every call gives a different signature.
    let s1 = sign(&f.sk, &test_msg()).unwrap();
    let s2 = f.sk.sign(&test_msg()).unwrap();
    let s3 = f.sk.try_sign(&test_msg()).unwrap();
    assert_ne!(s1, s2);
    assert_ne!(s1, s3);
    assert_ne!(s1, f.sig);
    assert!(verify(&f.pk, &test_msg(), &s1));
    assert!(verify(&f.pk, &test_msg(), &s2));
    assert!(verify(&f.pk, &test_msg(), &s3));
}

#[test]
fn tampered_message_fails() {
    let f = fixture();
    for (byte, bit) in [(0, 0), (15, 3), (31, 7)] {
        let mut msg = test_msg();
        msg[byte] ^= 1 << bit;
        assert!(!verify(&f.pk, &msg, &f.sig));
    }
}

#[test]
fn tampered_signature_fails() {
    let f = fixture();
    // Randomizer R, FORS signature, hypertree signature (first and last byte).
    for pos in [0, 15, 16, 2000, 3000, SIG_LEN - 1] {
        let mut bytes = *f.sig.as_bytes();
        bytes[pos] ^= 0x01;
        let sig = Signature::from_bytes(&bytes).unwrap();
        assert!(!verify(&f.pk, &test_msg(), &sig), "flip at {pos}");
    }
}

#[test]
fn tampered_public_key_fails() {
    let f = fixture();
    // pk_seed and pk_root halves.
    for pos in [0, 15, 16, PK_LEN - 1] {
        let mut bytes = f.pk.to_bytes();
        bytes[pos] ^= 0x80;
        let pk = VerifyingKey::from_bytes(&bytes).unwrap();
        assert!(!verify(&pk, &test_msg(), &f.sig), "flip at {pos}");
    }
    let (_, other_pk) = keygen_from_seed(&[0x55; SEED_LEN]);
    assert!(!verify(&other_pk, &test_msg(), &f.sig));
}

#[test]
fn wrong_lengths_are_typed_errors() {
    let f = fixture();
    let pk = f.pk.to_bytes();
    let msg = test_msg();
    let sig = f.sig.as_bytes();

    assert_eq!(
        verify_bytes(&pk[..31], &msg, sig),
        Err(len_err("public key", PK_LEN, 31))
    );
    assert_eq!(
        verify_bytes(&pk, &msg[..31], sig),
        Err(len_err("message", MSG_LEN, 31))
    );
    assert_eq!(
        verify_bytes(&pk, &[0u8; 33], sig),
        Err(len_err("message", MSG_LEN, 33))
    );
    assert_eq!(
        verify_bytes(&pk, &msg, &sig[..SIG_LEN - 1]),
        Err(len_err("signature", SIG_LEN, SIG_LEN - 1))
    );
    assert_eq!(
        f.sk.try_sign(&[0u8; 31]).unwrap_err(),
        len_err("message", MSG_LEN, 31)
    );
    assert_eq!(
        f.sk.try_sign_deterministic(&[0u8; 33]).unwrap_err(),
        len_err("message", MSG_LEN, 33)
    );
    assert_eq!(
        Signature::from_bytes(&[]).unwrap_err(),
        len_err("signature", SIG_LEN, 0)
    );
    assert_eq!(
        VerifyingKey::from_bytes(&[0u8; 33]).unwrap_err(),
        len_err("public key", PK_LEN, 33)
    );
    assert_eq!(
        SigningKey::from_bytes(&[0u8; 63]).unwrap_err(),
        len_err("signing key", SK_LEN, 63)
    );
}

#[test]
fn signing_key_bytes_round_trip_and_consistency_check() {
    let f = fixture();
    let bytes = f.sk.to_bytes();
    let parsed = SigningKey::from_bytes(bytes.as_ref()).unwrap();
    assert_eq!(*parsed.to_bytes(), *bytes);

    let mut corrupted = *bytes;
    corrupted[SK_LEN - 1] ^= 1; // pk_root no longer matches the seeds
    assert_eq!(
        SigningKey::from_bytes(&corrupted).unwrap_err(),
        Error::InconsistentSigningKey
    );
}

#[test]
fn hex_round_trips() {
    let f = fixture();

    let pk_hex = f.pk.to_hex();
    assert!(pk_hex.starts_with("0x") && pk_hex.len() == 2 + 2 * PK_LEN);
    assert_eq!(VerifyingKey::from_hex(&pk_hex).unwrap(), f.pk);
    assert_eq!(
        VerifyingKey::from_hex(&pk_hex[2..].to_uppercase()).unwrap(),
        f.pk
    );
    assert_eq!(f.pk.to_string(), pk_hex);

    let sk_hex = f.sk.to_hex();
    assert_eq!(sk_hex.len(), 2 + 2 * SK_LEN);
    assert_eq!(
        *SigningKey::from_hex(&sk_hex).unwrap().to_bytes(),
        *f.sk.to_bytes()
    );

    let sig_hex = f.sig.to_hex();
    assert_eq!(sig_hex.len(), 2 + 2 * SIG_LEN);
    assert_eq!(Signature::from_hex(&sig_hex).unwrap(), f.sig);

    assert_eq!(
        VerifyingKey::from_hex(&"zz".repeat(PK_LEN)).unwrap_err(),
        Error::InvalidHex
    );
    assert_eq!(
        Signature::from_hex("0x00").unwrap_err(),
        len_err("signature", SIG_LEN, 1)
    );
}

#[test]
fn debug_output_contains_no_key_material() {
    let f = fixture();
    let debug = format!("{:?}", f.sk);
    let sk_bytes = f.sk.to_bytes();
    let sk_seed_hex = hex::encode(&sk_bytes[..16]);
    let sk_prf_hex = hex::encode(&sk_bytes[16..32]);
    assert!(!debug.contains(&sk_seed_hex));
    assert!(!debug.contains(&sk_prf_hex));
    assert!(debug.starts_with("SigningKey {"));

    let sig_debug = format!("{:?}", f.sig);
    assert!(sig_debug.len() < 64, "{sig_debug}");
}

#[test]
fn encode_verify_input_layout() {
    let f = fixture();
    let msg = test_msg();
    let input = encode_verify_input(&f.pk, &msg, &f.sig);
    assert_eq!(input.len(), INPUT_LEN);
    assert_eq!(&input[..PK_LEN], &f.pk.to_bytes());
    assert_eq!(&input[PK_LEN..PK_LEN + MSG_LEN], &msg);
    assert_eq!(&input[PK_LEN + MSG_LEN..], f.sig.as_bytes());

    let (pk, decoded_msg, sig) = decode_verify_input(&input).unwrap();
    assert_eq!((pk, decoded_msg, sig), (f.pk.clone(), msg, f.sig.clone()));

    assert!(verify_input(&input).unwrap());
    let mut tampered = input.clone();
    tampered[PK_LEN] ^= 1;
    assert!(!verify_input(&tampered).unwrap());

    assert_eq!(
        verify_input(&input[..INPUT_LEN - 1]),
        Err(len_err("precompile input", INPUT_LEN, INPUT_LEN - 1))
    );
}

#[test]
fn decode_output_word() {
    let mut valid = [0u8; 32];
    valid[31] = 1;
    assert_eq!(encode_output(true), valid);
    assert_eq!(encode_output(false), [0u8; 32]);
    assert_eq!(decode_output(&valid), Ok(true));
    assert_eq!(decode_output(&[0u8; 32]), Ok(false));

    let mut two = [0u8; 32];
    two[31] = 2;
    assert_eq!(decode_output(&two), Err(Error::InvalidOutput));
    let mut high = valid;
    high[0] = 1;
    assert_eq!(decode_output(&high), Err(Error::InvalidOutput));

    for len in [0, 1, 31, 33] {
        assert_eq!(
            decode_output(&vec![0u8; len]),
            Err(len_err("precompile output", OUTPUT_LEN, len))
        );
    }
}
