//! keygen -> sign -> encode precompile calldata -> eth_call request.
//!
//! ```sh
//! cargo run --example ml_dsa_precompile_call               # prints a summary
//! cargo run --example ml_dsa_precompile_call -- call.json  # also writes the eth_call JSON-RPC body
//! curl -s -X POST "$XLAYER_RPC_URL" -H 'Content-Type: application/json' -d @call.json
//! ```
//!
//! The `result` of that call is the 32-byte output word; decode it with
//! `xlayer_ml_dsa::decode_output`. The precompile only exists on networks
//! where it is enabled.

use std::{env, fs, process::ExitCode};

use xlayer_ml_dsa::{
    decode_output, encode_output, encode_verify_input, estimate_gas, generate, sign, verify_input,
    MIN_INPUT_LEN, ML_DSA_PRECOMPILE_ADDRESS_HEX,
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
    //    keypair from a stored 32-byte seed instead.
    let (sk, pk) = generate()?;

    // 2. Any message length works; a 32-byte digest (here SHA3-256) keeps the
    //    gas at 9006.
    let msg = libcrux_sha3::sha256(b"hello xlayer");
    let sig = sign(&sk, &msg)?;

    // 3. Calldata for the precompile: pk(1952) || sig(3309) || msg.
    let calldata = encode_verify_input(&pk, &sig, &msg);
    assert_eq!(calldata.len(), MIN_INPUT_LEN + msg.len());
    // Local mirror of the on-chain check.
    assert!(verify_input(&calldata)?);

    let pk_hex = pk.to_hex();
    println!(
        "public key      : {}.. ({} bytes)",
        &pk_hex[..18],
        pk.as_bytes().len()
    );
    println!("message         : 0x{}", hex::encode(msg));
    println!("signature bytes : {}", sig.as_bytes().len());
    println!("calldata bytes  : {}", calldata.len());
    println!(
        "precompile      : {ML_DSA_PRECOMPILE_ADDRESS_HEX} (gas {}, not final)",
        estimate_gas(msg.len())
    );

    // 4. eth_call request body.
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"eth_call","params":[{{"to":"{}","data":"0x{}"}},"latest"]}}"#,
        ML_DSA_PRECOMPILE_ADDRESS_HEX,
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
