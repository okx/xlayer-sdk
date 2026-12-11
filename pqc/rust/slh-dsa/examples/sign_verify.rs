//! Basic SLH-DSA-SHA2-128s private-key signing and signature verification.
//!
//! `sign_with_private_key` and `verify_signature` below are thin wrappers over
//! `slh-dsa` (pure FIPS 205, empty context) that work on hex strings, so they
//! can be copied into an application as-is.
//!
//! ```sh
//! # self-contained demo (fresh key, sign, verify, tamper check)
//! cargo run --example sign_verify
//!
//! # 1. create a key: writes the private key hex to a file (mode 0600), prints the public key
//! cargo run --example sign_verify -- keygen sk.hex
//!
//! # 2. sign a 32-byte message (hex) with the private key taken from an env var
//! export SLH_DSA_PRIVATE_KEY="$(cat sk.hex)"
//! cargo run --example sign_verify -- sign <MSG_HEX_32_BYTES> sig.hex
//!
//! # 3. verify with the public key
//! cargo run --example sign_verify -- verify <PUBLIC_KEY_HEX> <MSG_HEX_32_BYTES> sig.hex
//! ```
//!
//! The private key is accepted either as the 64-byte FIPS 205 signing key
//! (`sk_seed || sk_prf || pk_seed || pk_root`) or as the 48-byte key generation
//! seed (`sk_seed || sk_prf || pk_seed`). Never hardcode it or pass it on the
//! command line.

use std::{env, fs, process::ExitCode};

use sha2::{Digest, Sha256};
use xlayer_slh_dsa::{
    generate, keygen_from_seed, Error, Signature, SigningKey, VerifyingKey, MSG_LEN, SEED_LEN,
    SK_LEN,
};
use zeroize::Zeroizing;

/// Environment variable holding the hex private key for `sign`.
const PRIVATE_KEY_ENV: &str = "SLH_DSA_PRIVATE_KEY";

/// Loads a signing key from hex: a 64-byte signing key or a 48-byte seed.
fn load_private_key(private_key_hex: &str) -> Result<SigningKey, Error> {
    let hex = private_key_hex.trim();
    let digits = hex
        .strip_prefix("0x")
        .or_else(|| hex.strip_prefix("0X"))
        .unwrap_or(hex);
    if digits.len() == 2 * SEED_LEN {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        hex::decode_to_slice(digits, seed.as_mut()).map_err(|_| Error::InvalidHex)?;
        Ok(keygen_from_seed(&seed).0)
    } else {
        // Validates length (SK_LEN), hex, and that pk_root matches the seeds.
        SigningKey::from_hex(digits)
    }
}

/// Signs a 32-byte message with a hex private key.
/// Pure FIPS 205 `slh-sign`, empty context, hedged (randomized).
fn sign_with_private_key(private_key_hex: &str, msg: &[u8; MSG_LEN]) -> Result<Signature, Error> {
    let sk = load_private_key(private_key_hex)?;
    sk.sign(msg)
}

/// Verifies a hex signature over a 32-byte message with a hex public key.
/// Pure FIPS 205 `slh-verify`, empty context — the same check as the
/// XLayer precompile.
///
/// Returns `Ok(false)` for a well-formed but invalid signature and an error
/// for malformed input (bad hex or wrong length).
fn verify_signature(
    public_key_hex: &str,
    msg: &[u8; MSG_LEN],
    signature_hex: &str,
) -> Result<bool, Error> {
    let pk = VerifyingKey::from_hex(public_key_hex.trim())?;
    let sig = Signature::from_hex(signature_hex.trim())?;
    Ok(pk.verify(msg, &sig))
}

/// Parses a 32-byte message from hex.
fn parse_message(msg_hex: &str) -> Result<[u8; MSG_LEN], Error> {
    let digits = msg_hex
        .strip_prefix("0x")
        .or_else(|| msg_hex.strip_prefix("0X"))
        .unwrap_or(msg_hex);
    if digits.len() != 2 * MSG_LEN {
        return Err(Error::InvalidLength {
            what: "message",
            expected: MSG_LEN,
            actual: digits.len() / 2,
        });
    }
    let mut msg = [0u8; MSG_LEN];
    hex::decode_to_slice(digits, &mut msg).map_err(|_| Error::InvalidHex)?;
    Ok(msg)
}

/// Writes secret material to a new file readable only by the owner (on Unix).
fn write_secret_file(path: &str, contents: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)?.write_all(contents.as_bytes())
}

fn demo() -> Result<(), Box<dyn std::error::Error>> {
    // A fresh key from the OS CSPRNG; in an application the private key comes
    // from a secret store or environment variable instead.
    let (sk, pk) = generate()?;
    let private_key_hex = sk.to_hex();
    let public_key_hex = pk.to_hex();

    // Messages are 32 bytes; hash arbitrary data first.
    let msg: [u8; MSG_LEN] = Sha256::digest(b"hello xlayer").into();

    let sig = sign_with_private_key(&private_key_hex, &msg)?;
    let sig_hex = sig.to_hex();
    let valid = verify_signature(&public_key_hex, &msg, &sig_hex)?;

    let mut tampered = msg;
    tampered[0] ^= 1;
    let tampered_valid = verify_signature(&public_key_hex, &tampered, &sig_hex)?;

    println!("public key       : {public_key_hex}");
    println!("message          : 0x{}", hex::encode(msg));
    println!("signature bytes  : {}", sig.as_bytes().len());
    println!("verify           : {valid}");
    println!("verify (tampered): {tampered_valid}");
    if !valid || tampered_valid {
        return Err("unexpected verification result".into());
    }
    Ok(())
}

fn run(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    match args {
        [] => demo(),
        [cmd, sk_out] if cmd == "keygen" => {
            let (sk, pk) = generate()?;
            write_secret_file(sk_out, &sk.to_hex())?;
            println!("private key ({SK_LEN} bytes) written to {sk_out}");
            println!("public key: {pk}");
            Ok(())
        }
        [cmd, msg_hex, sig_out] if cmd == "sign" => {
            let private_key_hex = Zeroizing::new(
                env::var(PRIVATE_KEY_ENV).map_err(|_| format!("{PRIVATE_KEY_ENV} is not set"))?,
            );
            let msg = parse_message(msg_hex)?;
            let sig = sign_with_private_key(&private_key_hex, &msg)?;
            fs::write(sig_out, sig.to_hex())?;
            println!(
                "signature ({} bytes) written to {sig_out}",
                sig.as_bytes().len()
            );
            println!(
                "public key: {}",
                load_private_key(&private_key_hex)?.verifying_key()
            );
            Ok(())
        }
        [cmd, pk_hex, msg_hex, sig_file] if cmd == "verify" => {
            let msg = parse_message(msg_hex)?;
            let sig_hex = fs::read_to_string(sig_file)?;
            let valid = verify_signature(pk_hex, &msg, &sig_hex)?;
            println!("{}", if valid { "valid" } else { "invalid" });
            if valid {
                Ok(())
            } else {
                Err("signature is invalid".into())
            }
        }
        _ => Err(
            "usage: sign_verify [keygen <SK_OUT> | sign <MSG_HEX> <SIG_OUT> | \
                  verify <PK_HEX> <MSG_HEX> <SIG_FILE>]"
                .into(),
        ),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
