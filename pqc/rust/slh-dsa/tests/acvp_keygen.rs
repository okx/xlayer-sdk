//! NIST ACVP known-answer tests for SLH-DSA-SHA2-128s key generation.
//!
//! PUBLIC TEST VECTORS — NOT SECRETS. Copied verbatim from the NIST ACVP-Server
//! sample vector set `gen-val/json-files/SLH-DSA-keyGen-FIPS205/internalProjection.json`
//! (vsId 53, revision FIPS205, test group 1 `SLH-DSA-SHA2-128s`, AFT).
//! <https://github.com/usnistgov/ACVP-Server>

use xlayer_slh_dsa::{keygen_from_seed, SigningKey, SEED_LEN};

struct KeyGenVector {
    tc_id: u32,
    sk_seed: &'static str,
    sk_prf: &'static str,
    pk_seed: &'static str,
    pk: &'static str,
}

const VECTORS: &[KeyGenVector] = &[
    KeyGenVector {
        tc_id: 1,
        sk_seed: "1010A04FBDBBE331EF54E52B4E58BCB0",
        sk_prf: "0A7334AC5998AF386CD155D989D6246C",
        pk_seed: "50DB57E8F03F02B7C670E4611F07C8CF",
        pk: "50DB57E8F03F02B7C670E4611F07C8CF3C91E93CD3E8586312337465D64B2056",
    },
    KeyGenVector {
        tc_id: 2,
        sk_seed: "B7B737F12B3126A62C1AB73D2CA01ADE",
        sk_prf: "C2167A2459932E6FF8F10367F8467F46",
        pk_seed: "9F564C6AB55A5F663F8BC049666EFC89",
        pk: "9F564C6AB55A5F663F8BC049666EFC896B21ACB2ABF1D74E993FC76E06DB1962",
    },
    KeyGenVector {
        tc_id: 3,
        sk_seed: "B5115CE989668E700771AB7FE5B8F3E1",
        sk_prf: "AC448A60890EBB7A2335FB38DB696E17",
        pk_seed: "8096548A91C3A0F686BA9ACFBC0D06A8",
        pk: "8096548A91C3A0F686BA9ACFBC0D06A81F878F269B0687BE4FA53264A8556C85",
    },
    KeyGenVector {
        tc_id: 4,
        sk_seed: "6B2D67CDB05FA1A24FF5DD4881509C48",
        sk_prf: "D1D9D7721D5C9FD194AA18FF1F1C6572",
        pk_seed: "95D6A52C52D83790DF43608E80F6D4F7",
        pk: "95D6A52C52D83790DF43608E80F6D4F7DAC02EA78453B5F6247F9157A32C941A",
    },
    KeyGenVector {
        tc_id: 5,
        sk_seed: "2DBCE5D1E318E5CE6532261D1D48F628",
        sk_prf: "B42FBB71BD91AE7136909FEA9FB8F9BA",
        pk_seed: "DDB5ACC575C0D719A20F7A74716492F4",
        pk: "DDB5ACC575C0D719A20F7A74716492F4EB19252B42A79B6F5A097A7CAF3BBFD4",
    },
    KeyGenVector {
        tc_id: 6,
        sk_seed: "5F670F5ED1EA84DF38F472C16A2DF47A",
        sk_prf: "E2E626BC95F5ABC2472FDA2051063ABF",
        pk_seed: "0186B4F35049F19613B975A21A53F026",
        pk: "0186B4F35049F19613B975A21A53F02662F148777EDA8E24D7379ED05FDB4B88",
    },
    KeyGenVector {
        tc_id: 7,
        sk_seed: "B39A3CD38B5DD5BCF49C5F8BB8FBE4E1",
        sk_prf: "271CA546A348E3080A031F38A98CCA2B",
        pk_seed: "89DA51CFC0296D914AFAF6EBB243A379",
        pk: "89DA51CFC0296D914AFAF6EBB243A379EE3E53BD7AF18F9FADC6F7D50E4F53A9",
    },
    KeyGenVector {
        tc_id: 8,
        sk_seed: "B70D688A79CFCD4E8708DAE5B995F0CF",
        sk_prf: "18AC1F21211479405E4AE74AF51918AA",
        pk_seed: "5082C529A72E7025135C6997A390937F",
        pk: "5082C529A72E7025135C6997A390937FB512C9C07AC3D32C1128BE8D0AD92BCF",
    },
    KeyGenVector {
        tc_id: 9,
        sk_seed: "CF53E7C99A05550D921DFEF36CBFFDDC",
        sk_prf: "B571C81A1E418B06C9DE24FF61B783C7",
        pk_seed: "71D24843953E52386EAE2E0E3F2011A5",
        pk: "71D24843953E52386EAE2E0E3F2011A5692D0044FD3A6A200E310E12A057DE4D",
    },
    KeyGenVector {
        tc_id: 10,
        sk_seed: "EC0FD3237800BC3E1E2A496B9FF25604",
        sk_prf: "15265542E0F79C100199CEB733A47F5A",
        pk_seed: "C394A5D365287FFE3ACDC4A28C582F64",
        pk: "C394A5D365287FFE3ACDC4A28C582F648BA6FE906FA909E8A7775BEAFB966F2D",
    },
];

#[test]
fn acvp_keygen_sha2_128s() {
    for v in VECTORS {
        let seed_hex = format!("{}{}{}", v.sk_seed, v.sk_prf, v.pk_seed);
        let mut seed = [0u8; SEED_LEN];
        hex::decode_to_slice(&seed_hex, &mut seed).unwrap();

        let (sk, pk) = keygen_from_seed(&seed);
        assert_eq!(
            pk.to_hex(),
            format!("0x{}", v.pk.to_lowercase()),
            "tcId {}",
            v.tc_id
        );

        // FIPS 205 SK = sk_seed || sk_prf || pk_seed || pk_root.
        let expected_sk = format!("0x{}{}", seed_hex.to_lowercase(), v.pk[32..].to_lowercase());
        assert_eq!(*sk.to_hex(), expected_sk, "tcId {}", v.tc_id);

        // The serialized signing key round-trips and passes the consistency check.
        let parsed = SigningKey::from_hex(&expected_sk).unwrap();
        assert_eq!(parsed.verifying_key(), pk, "tcId {}", v.tc_id);
    }
}
