//! keygen -> sign -> encode precompile calldata -> eth_call request.
//!
//! ```sh
//! cargo run --example slh_dsa_precompile_call               # prints a summary
//! cargo run --example slh_dsa_precompile_call -- call.json  # also writes the eth_call JSON-RPC body
//! curl -s -X POST "$XLAYER_RPC_URL" -H 'Content-Type: application/json' -d @call.json
//! ```
//!
//! The `result` of that call is the 32-byte output word; decode it with
//! `xlayer_slh_dsa::decode_output`.

use std::{env, fs, process::ExitCode};

use sha2::{Digest, Sha256};
use xlayer_slh_dsa::{
    decode_output, encode_output, encode_verify_input, generate, sign, verify_input, INPUT_LEN,
    SLH_DSA_PRECOMPILE_ADDRESS_HEX, SLH_DSA_PRECOMPILE_GAS,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Fresh keypair from the OS CSPRNG. Use `keygen_from_seed` to restore a
    //    keypair from a stored 48-byte seed instead.
    let (sk, pk) = generate()?;

    // 2. The precompile verifies a 32-byte message, typically a digest.
    let msg: [u8; 32] = Sha256::digest(b"hello xlayer").into();
    let sig = sign(&sk, &msg)?;

    // 3. Calldata for the precompile: pk(32) || msg(32) || sig(7856).
    let calldata = encode_verify_input(&pk, &msg, &sig);
    assert_eq!(calldata.len(), INPUT_LEN);
    // Local mirror of the on-chain check.
    assert!(verify_input(&calldata)?);

    println!("public key      : {pk}");
    println!("message         : 0x{}", hex::encode(msg));
    println!("signature bytes : {}", sig.as_bytes().len());
    println!("calldata bytes  : {}", calldata.len());
    println!("precompile      : {SLH_DSA_PRECOMPILE_ADDRESS_HEX} (gas {SLH_DSA_PRECOMPILE_GAS})");

    // 4. eth_call request body.
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{{"to":"{}","data":"0x{}"}},"latest"]}}"#,
        SLH_DSA_PRECOMPILE_ADDRESS_HEX,
        hex::encode(&calldata)
    );
    match env::args().nth(1) {
        Some(path) => {
            fs::write(&path, body)?;
            println!("eth_call body   : written to {path}");
        }
        None => println!("eth_call body   : pass an output path to write it to a file"),
    }

    // 5. Decoding the precompile's 32-byte result word.
    let expected = format!("0x{}", hex::encode(encode_output(true)));
    println!("expected result : {expected}");
    assert!(decode_output(&encode_output(true))?);
    Ok(())
}
