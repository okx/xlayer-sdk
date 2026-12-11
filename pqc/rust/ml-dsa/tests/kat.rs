//! Known-answer tests against public ML-DSA-65 test vectors.
//!
//! PUBLIC TEST VECTORS — NOT SECRETS. The files in `tests/vectors/` are the
//! ML-DSA-65 subsets of:
//!
//! - NIST ACVP-Server `gen-val/json-files/ML-DSA-{keyGen,sigGen,sigVer}-FIPS204/internalProjection.json`
//!   (vsId 42, revision FIPS204), <https://github.com/usnistgov/ACVP-Server>.
//!   keyGen: all ML-DSA-65 groups. sigGen / sigVer: the ML-DSA-65
//!   `signatureInterface = external`, `preHash = pure` groups.
//! - C2SP Wycheproof `testvectors_v1/mldsa_65_verify_test.json`,
//!   <https://github.com/C2SP/wycheproof> (`publicKeyDer` dropped).
//!
//! Values are copied verbatim; each file records its source URL and the
//! SHA-256 of the original download.
//!
//! The SDK only exposes pure ML-DSA with an empty context (what the precompile
//! verifies), so vectors with a non-empty context are checked against the
//! pinned `libcrux-ml-dsa` portable backend directly, and the empty-context
//! subset additionally goes through the SDK API.

use libcrux_ml_dsa::ml_dsa_65::{
    portable, MLDSA65Signature, MLDSA65SigningKey, MLDSA65VerificationKey,
};
use serde::Deserialize;
use xlayer_ml_dsa::{
    encode_verify_input, keygen_from_seed, sign_deterministic, verify, verify_bytes, verify_input,
    Signature, SigningKey, VerifyingKey, SEED_LEN,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct File<G> {
    algorithm: String,
    test_groups: Vec<G>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AcvpGroup<T> {
    tg_id: u32,
    parameter_set: String,
    #[serde(default)]
    deterministic: Option<bool>,
    tests: Vec<T>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyGenTest {
    tc_id: u32,
    seed: String,
    pk: String,
    sk: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigGenTest {
    tc_id: u32,
    message: String,
    #[serde(default)]
    rnd: Option<String>,
    pk: String,
    sk: String,
    context: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigVerTest {
    tc_id: u32,
    test_passed: bool,
    pk: String,
    message: String,
    context: String,
    signature: String,
    reason: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WycheproofGroup {
    public_key: String,
    tests: Vec<WycheproofTest>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WycheproofTest {
    tc_id: u32,
    comment: String,
    msg: String,
    sig: String,
    #[serde(default)]
    ctx: Option<String>,
    result: String,
}

fn load<G: for<'de> Deserialize<'de>>(json: &str) -> Vec<G> {
    serde_json::from_str::<File<G>>(json).unwrap().test_groups
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    unhex(s).try_into().unwrap()
}

#[test]
fn acvp_keygen() {
    let groups: Vec<AcvpGroup<KeyGenTest>> = load(include_str!("vectors/acvp_mldsa65_keygen.json"));
    let mut n = 0;
    for g in &groups {
        assert_eq!(g.parameter_set, "ML-DSA-65");
        for t in &g.tests {
            let seed: [u8; SEED_LEN] = arr(&t.seed);
            let (sk, pk) = keygen_from_seed(&seed);
            assert_eq!(
                pk.to_hex(),
                format!("0x{}", t.pk.to_lowercase()),
                "tcId {}",
                t.tc_id
            );
            assert_eq!(
                *sk.to_hex(),
                format!("0x{}", t.sk.to_lowercase()),
                "tcId {}",
                t.tc_id
            );

            // The serialized key round-trips and passes the pk binding check.
            let parsed = SigningKey::from_hex(&t.sk, &pk).unwrap();
            assert_eq!(*parsed.to_bytes(), *sk.to_bytes(), "tcId {}", t.tc_id);
            n += 1;
        }
    }
    assert_eq!(n, 25);
}

#[test]
fn acvp_siggen_external_pure() {
    let groups: Vec<AcvpGroup<SigGenTest>> = load(include_str!("vectors/acvp_mldsa65_siggen.json"));
    let (mut backend, mut sdk_det, mut sdk_verify) = (0, 0, 0);
    for g in &groups {
        assert_eq!(g.parameter_set, "ML-DSA-65");
        let deterministic = g.deterministic.unwrap();
        for t in &g.tests {
            let msg = unhex(&t.message);
            let ctx = unhex(&t.context);
            let expected = unhex(&t.signature);
            let rnd: [u8; 32] = match (&t.rnd, deterministic) {
                (None, true) => [0u8; 32],
                (Some(r), false) => arr(r),
                _ => panic!("tgId {} tcId {}: unexpected rnd", g.tg_id, t.tc_id),
            };

            // Pinned backend, with the vector's own context and randomness.
            let sk = MLDSA65SigningKey::new(arr(&t.sk));
            let sig = portable::sign(&sk, &msg, &ctx, rnd).unwrap();
            assert_eq!(sig.as_slice(), expected.as_slice(), "tcId {}", t.tc_id);
            backend += 1;

            let pk = VerifyingKey::from_hex(&t.pk).unwrap();
            let sig = Signature::from_bytes(&expected).unwrap();
            if ctx.is_empty() {
                // SDK API: verification, and deterministic signing.
                assert!(verify(&pk, &msg, &sig), "tcId {}", t.tc_id);
                assert!(verify_input(&encode_verify_input(&pk, &sig, &msg)).unwrap());
                sdk_verify += 1;
                if deterministic {
                    let sdk_sk = SigningKey::from_hex(&t.sk, &pk).unwrap();
                    assert_eq!(sign_deterministic(&sdk_sk, &msg).unwrap(), sig);
                    sdk_det += 1;
                }
            } else {
                // Precompile semantics: a non-empty context never verifies.
                assert!(!verify(&pk, &msg, &sig), "tcId {}", t.tc_id);
            }
        }
    }
    assert_eq!((backend, sdk_det, sdk_verify), (30, 1, 2));
}

#[test]
fn acvp_sigver_external_pure() {
    let groups: Vec<AcvpGroup<SigVerTest>> = load(include_str!("vectors/acvp_mldsa65_sigver.json"));
    let (mut n, mut sdk) = (0, 0);
    for g in &groups {
        assert_eq!(g.parameter_set, "ML-DSA-65");
        for t in &g.tests {
            let msg = unhex(&t.message);
            let ctx = unhex(&t.context);
            let pk = MLDSA65VerificationKey::new(arr(&t.pk));
            let sig = MLDSA65Signature::new(arr(&t.signature));
            let ok = portable::verify(&pk, &msg, &ctx, &sig).is_ok();
            assert_eq!(ok, t.test_passed, "tcId {} ({})", t.tc_id, t.reason);
            n += 1;

            let sdk_ok = verify_bytes(&unhex(&t.pk), &msg, &unhex(&t.signature)).unwrap();
            if ctx.is_empty() {
                assert_eq!(sdk_ok, t.test_passed, "tcId {} ({})", t.tc_id, t.reason);
                sdk += 1;
            } else {
                assert!(!sdk_ok, "tcId {}", t.tc_id);
            }
        }
    }
    assert_eq!((n, sdk), (15, 1));
}

#[test]
fn wycheproof_verify() {
    let json = include_str!("vectors/wycheproof_mldsa_65_verify_test.json");
    let file: File<WycheproofGroup> = serde_json::from_str(json).unwrap();
    assert_eq!(file.algorithm, "ML-DSA-65");
    let (mut sdk, mut with_ctx, mut valid) = (0, 0, 0);
    for g in &file.test_groups {
        let pk = unhex(&g.public_key);
        for t in &g.tests {
            let msg = unhex(&t.msg);
            let sig = unhex(&t.sig);
            let expected = match t.result.as_str() {
                "valid" => true,
                "invalid" => false,
                other => panic!("tcId {}: unexpected result {other}", t.tc_id),
            };
            match t.ctx.as_deref() {
                None | Some("") => {
                    // Wrong-length keys / signatures are typed errors, i.e. invalid.
                    let got = verify_bytes(&pk, &msg, &sig).unwrap_or(false);
                    assert_eq!(got, expected, "tcId {} ({})", t.tc_id, t.comment);
                    if let (Ok(vk), Ok(s)) =
                        (VerifyingKey::from_bytes(&pk), Signature::from_bytes(&sig))
                    {
                        let input = encode_verify_input(&vk, &s, &msg);
                        assert_eq!(verify_input(&input), Ok(expected), "tcId {}", t.tc_id);
                    }
                    sdk += 1;
                    valid += usize::from(expected);
                }
                Some(ctx) => {
                    // Non-empty context: pinned backend only.
                    let ctx = unhex(ctx);
                    let got = match (
                        <[u8; 1952]>::try_from(pk.as_slice()),
                        <[u8; 3309]>::try_from(sig.as_slice()),
                    ) {
                        (Ok(pk), Ok(sig)) => portable::verify(
                            &MLDSA65VerificationKey::new(pk),
                            &msg,
                            &ctx,
                            &MLDSA65Signature::new(sig),
                        )
                        .is_ok(),
                        _ => false,
                    };
                    assert_eq!(got, expected, "tcId {} ({})", t.tc_id, t.comment);
                    with_ctx += 1;
                }
            }
        }
    }
    assert_eq!((sdk, with_ctx, valid), (203, 7, 77));
}
