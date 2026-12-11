//! WebAssembly bindings of [`xlayer_ml_dsa`] for the JS SDK.
//!
//! This crate contains no cryptography of its own: every call forwards to the
//! Rust SDK in `../ml-dsa` (pinned `libcrux-ml-dsa =0.0.12`, portable backend),
//! so the JS SDK produces and accepts exactly the same bytes. The public JS API
//! is `xlayer-pqc/ml-dsa` (`pqc/js/ml-dsa/index.js`); these bindings are an
//! implementation detail. Build them with `build-js.sh`.
//!
//! Errors are thrown as JS `Error` objects with `name = "MlDsaError"` and a
//! `code` property (plus `what` / `expected` / `actual` / `min` where they
//! apply), mirroring the Rust [`xlayer_ml_dsa::Error`] variants; `index.js`
//! rethrows them as `MlDsaError` instances.

#![forbid(unsafe_code)]

use js_sys::{Object, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;
use xlayer_ml_dsa as sdk;

fn set(obj: &Object, key: &str, value: impl Into<JsValue>) {
    // Setting a property on a fresh plain object cannot fail.
    let _ = Reflect::set(obj, &JsValue::from_str(key), &value.into());
}

fn to_js_error(err: sdk::Error) -> JsValue {
    let js = js_sys::Error::new(&err.to_string());
    js.set_name("MlDsaError");
    let code = match err {
        sdk::Error::InvalidLength {
            what,
            expected,
            actual,
        } => {
            set(&js, "what", what);
            set(&js, "expected", expected as f64);
            set(&js, "actual", actual as f64);
            "INVALID_LENGTH"
        }
        sdk::Error::InputTooShort { min, actual } => {
            set(&js, "min", min as f64);
            set(&js, "actual", actual as f64);
            "INPUT_TOO_SHORT"
        }
        sdk::Error::InvalidHex => "INVALID_HEX",
        sdk::Error::InconsistentSigningKey => "INCONSISTENT_SIGNING_KEY",
        sdk::Error::Signing => "SIGNING_FAILED",
        sdk::Error::InvalidOutput => "INVALID_OUTPUT",
        sdk::Error::Rng => "RNG_FAILURE",
        _ => "UNKNOWN",
    };
    set(&js, "code", code);
    js.into()
}

/// An ML-DSA-65 signing key held in WebAssembly memory.
///
/// The key is zeroized when the object is freed (`free()`, or by the
/// garbage-collection finalizer).
#[wasm_bindgen(js_name = SigningKey)]
pub struct WasmSigningKey(sdk::SigningKey);

#[wasm_bindgen(js_class = SigningKey)]
impl WasmSigningKey {
    /// `keygen_from_seed` from a 32-byte FIPS 204 seed ξ.
    #[wasm_bindgen(js_name = fromSeed)]
    pub fn from_seed(seed: &[u8]) -> Result<WasmSigningKey, JsValue> {
        let (sk, _) = sdk::keygen_from_seed_slice(seed).map_err(to_js_error)?;
        Ok(Self(sk))
    }

    /// `generate`: a fresh key from the platform CSPRNG
    /// (`crypto.getRandomValues`).
    pub fn generate() -> Result<WasmSigningKey, JsValue> {
        let (sk, _) = sdk::generate().map_err(to_js_error)?;
        Ok(Self(sk))
    }

    /// Imports a 4032-byte signing key that belongs to `pk`.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(sk: &[u8], pk: &[u8]) -> Result<WasmSigningKey, JsValue> {
        let pk = sdk::VerifyingKey::from_bytes(pk).map_err(to_js_error)?;
        sdk::SigningKey::from_bytes(sk, &pk)
            .map(Self)
            .map_err(to_js_error)
    }

    /// The 1952-byte public key.
    #[wasm_bindgen(js_name = publicKey)]
    pub fn public_key(&self) -> Uint8Array {
        Uint8Array::from(self.0.verifying_key().as_bytes().as_slice())
    }

    /// The 4032-byte signing key. The copy returned to JS cannot be zeroized
    /// by this library.
    #[wasm_bindgen(js_name = toBytes)]
    pub fn to_bytes(&self) -> Uint8Array {
        Uint8Array::from(self.0.to_bytes().as_slice())
    }

    /// Hedged pure ML-DSA signature (empty context).
    pub fn sign(&self, msg: &[u8]) -> Result<Uint8Array, JsValue> {
        let sig = sdk::sign(&self.0, msg).map_err(to_js_error)?;
        Ok(Uint8Array::from(sig.as_bytes().as_slice()))
    }

    /// Deterministic pure ML-DSA signature (empty context, `rnd = 0^32`).
    #[wasm_bindgen(js_name = signDeterministic)]
    pub fn sign_deterministic(&self, msg: &[u8]) -> Result<Uint8Array, JsValue> {
        let sig = sdk::sign_deterministic(&self.0, msg).map_err(to_js_error)?;
        Ok(Uint8Array::from(sig.as_bytes().as_slice()))
    }
}

/// `verify_bytes`: pure ML-DSA verification with an empty context.
#[wasm_bindgen]
pub fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, JsValue> {
    sdk::verify_bytes(pk, msg, sig).map_err(to_js_error)
}

/// `encode_verify_input` after checking the key and signature lengths.
#[wasm_bindgen(js_name = encodeVerifyInput)]
pub fn encode_verify_input(pk: &[u8], sig: &[u8], msg: &[u8]) -> Result<Uint8Array, JsValue> {
    let pk = sdk::VerifyingKey::from_bytes(pk).map_err(to_js_error)?;
    let sig = sdk::Signature::from_bytes(sig).map_err(to_js_error)?;
    Ok(Uint8Array::from(
        sdk::encode_verify_input(&pk, &sig, msg).as_slice(),
    ))
}

/// `decode_verify_input` as `{ publicKey, signature, message }`.
#[wasm_bindgen(js_name = decodeVerifyInput)]
pub fn decode_verify_input(input: &[u8]) -> Result<Object, JsValue> {
    let (pk, sig, msg) = sdk::decode_verify_input(input).map_err(to_js_error)?;
    let out = Object::new();
    set(
        &out,
        "publicKey",
        Uint8Array::from(pk.as_bytes().as_slice()),
    );
    set(
        &out,
        "signature",
        Uint8Array::from(sig.as_bytes().as_slice()),
    );
    set(&out, "message", Uint8Array::from(msg));
    Ok(out)
}

/// `verify_input`: local mirror of the precompile check.
#[wasm_bindgen(js_name = verifyInput)]
pub fn verify_input(input: &[u8]) -> Result<bool, JsValue> {
    sdk::verify_input(input).map_err(to_js_error)
}

/// `estimate_gas` for a message length (the JS wrapper range-checks it).
#[wasm_bindgen(js_name = estimateGas)]
pub fn estimate_gas(msg_len: u32) -> f64 {
    // At most 9000 + 6 * 2^27, exactly representable as f64.
    sdk::estimate_gas(msg_len as usize) as f64
}

/// `encode_output`.
#[wasm_bindgen(js_name = encodeOutput)]
pub fn encode_output(valid: bool) -> Uint8Array {
    Uint8Array::from(sdk::encode_output(valid).as_slice())
}

/// `decode_output`.
#[wasm_bindgen(js_name = decodeOutput)]
pub fn decode_output(output: &[u8]) -> Result<bool, JsValue> {
    sdk::decode_output(output).map_err(to_js_error)
}

/// The Rust SDK constants, so the JS wrapper's copies can be checked.
#[wasm_bindgen]
pub fn constants() -> Object {
    let out = Object::new();
    set(&out, "PK_LEN", sdk::PK_LEN as f64);
    set(&out, "SK_LEN", sdk::SK_LEN as f64);
    set(&out, "SIG_LEN", sdk::SIG_LEN as f64);
    set(&out, "SEED_LEN", sdk::SEED_LEN as f64);
    set(&out, "MIN_INPUT_LEN", sdk::MIN_INPUT_LEN as f64);
    set(&out, "OUTPUT_LEN", sdk::OUTPUT_LEN as f64);
    set(&out, "BASE_GAS", sdk::BASE_GAS as f64);
    set(&out, "GAS_PER_WORD", sdk::GAS_PER_WORD as f64);
    set(
        &out,
        "ML_DSA_PRECOMPILE_ADDRESS",
        sdk::ML_DSA_PRECOMPILE_ADDRESS_HEX,
    );
    out
}
