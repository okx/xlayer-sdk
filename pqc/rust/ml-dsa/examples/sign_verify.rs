//! Basic ML-DSA-65 private-key signing and signature verification.
//!
//! `sign_with_private_key` and `verify_signature` below are thin wrappers over
//! `libcrux-ml-dsa` (pure FIPS 204, empty context) that work on hex strings, so
//! they can be copied into an application as-is.
//!
//! ```sh
//! # self-contained demo (fresh key, sign, verify, tamper check)
//! cargo run --example sign_verify
//!
//! # 1. create a key: writes the 32-byte seed hex to a file (mode 0600), prints the public key
//! cargo run --example sign_verify -- keygen seed.hex
//!
//! # 2. sign a message (hex, any length) with the private key taken from an env var
//! export ML_DSA_PRIVATE_KEY="$(cat seed.hex)"
//! cargo run --example sign_verify -- sign <MSG_HEX> sig.hex
//!
//! # 3. verify with the public key
//! cargo run --example sign_verify -- verify <PUBLIC_KEY_HEX> <MSG_HEX> sig.hex
//! ```
//!
//! The private key is accepted either as the 32-byte FIPS 204 key generation
//! seed `ξ` (recommended) or as the 4032-byte signing key. An ML-DSA signing
//! key does not contain its public key, so the 4032-byte form also needs the
//! public key: `sign <MSG_HEX> <SIG_OUT> <PUBLIC_KEY_HEX>`. Never hardcode the
//! private key or pass it on the command line.

use std::{env, fs, process::ExitCode};

use xlayer_ml_dsa::{
    keygen_from_seed, Error, Signature, SigningKey, VerifyingKey, SEED_LEN, SK_LEN,
};
use zeroize::Zeroizing;

/// Environment variable holding the hex private key for `sign`.
const PRIVATE_KEY_ENV: &str = "ML_DSA_PRIVATE_KEY";

/// Strips an optional `0x` / `0X` prefix and surrounding whitespace.
fn strip_hex_prefix(s: &str) -> &str {
    let s = s.trim();
    s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s)
}

/// Loads a signing key from hex: a 32-byte seed, or a 4032-byte signing key
/// together with its public key.
fn load_private_key(
    private_key_hex: &str,
    public_key_hex: Option<&str>,
) -> Result<SigningKey, Error> {
    let digits = strip_hex_prefix(private_key_hex);
    if digits.len() == 2 * SEED_LEN {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        hex::decode_to_slice(digits, seed.as_mut()).map_err(|_| Error::InvalidHex)?;
        return Ok(keygen_from_seed(&seed).0);
    }
    let Some(public_key_hex) = public_key_hex else {
        // A 4032-byte key cannot be imported without its public key.
        return Err(Error::InvalidLength {
            what: "private key seed",
            expected: SEED_LEN,
            actual: digits.len() / 2,
        });
    };
    let pk = VerifyingKey::from_hex(strip_hex_prefix(public_key_hex))?;
    // Validates length (SK_LEN), hex, and that rho / tr = SHAKE256(pk) match.
    SigningKey::from_hex(digits, &pk)
}

/// Signs a message with a hex private key.
/// Pure FIPS 204 `ML-DSA.Sign`, empty context, hedged.
fn sign_with_private_key(
    private_key_hex: &str,
    public_key_hex: Option<&str>,
    msg: &[u8],
) -> Result<Signature, Error> {
    let sk = load_private_key(private_key_hex, public_key_hex)?;
    sk.sign(msg)
}

/// Verifies a hex signature over a message with a hex public key.
/// Pure FIPS 204 `ML-DSA.Verify`, empty context — the same check as the
/// XLayer precompile.
///
/// Returns `Ok(false)` for a well-formed but invalid signature and an error
/// for malformed input (bad hex or wrong length).
fn verify_signature(public_key_hex: &str, msg: &[u8], signature_hex: &str) -> Result<bool, Error> {
    let pk = VerifyingKey::from_hex(strip_hex_prefix(public_key_hex))?;
    let sig = Signature::from_hex(strip_hex_prefix(signature_hex))?;
    Ok(pk.verify(msg, &sig))
}

/// Parses a message of any length from hex.
fn parse_message(msg_hex: &str) -> Result<Vec<u8>, Error> {
    hex::decode(strip_hex_prefix(msg_hex)).map_err(|_| Error::InvalidHex)
}

/// A fresh 32-byte key generation seed from the OS CSPRNG.
fn random_seed() -> Result<Zeroizing<[u8; SEED_LEN]>, Error> {
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    getrandom::fill(seed.as_mut()).map_err(|_| Error::Rng)?;
    Ok(seed)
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
    // A fresh seed from the OS CSPRNG; in an application the private key comes
    // from a secret store or environment variable instead.
    let seed = random_seed()?;
    let private_key_hex = Zeroizing::new(hex::encode(seed.as_ref()));
    let public_key_hex = keygen_from_seed(&seed).1.to_hex();

    // Any message length works; a 32-byte digest keeps the gas at 9006.
    let msg = libcrux_sha3::sha256(b"hello xlayer");

    let sig = sign_with_private_key(&private_key_hex, None, &msg)?;
    let sig_hex = sig.to_hex();
    let valid = verify_signature(&public_key_hex, &msg, &sig_hex)?;

    // The 4032-byte signing key form needs the public key to import.
    let signing_key_hex = keygen_from_seed(&seed).0.to_hex();
    let sig2 = sign_with_private_key(&signing_key_hex, Some(&public_key_hex), &msg)?;
    let valid_from_sk = verify_signature(&public_key_hex, &msg, &sig2.to_hex())?;

    let mut tampered = msg;
    tampered[0] ^= 1;
    let tampered_valid = verify_signature(&public_key_hex, &tampered, &sig_hex)?;

    println!("public key       : {}...", &public_key_hex[..18]);
    println!("message          : 0x{}", hex::encode(msg));
    println!("signature bytes  : {}", sig.as_bytes().len());
    println!("verify           : {valid}");
    println!("verify (sk + pk) : {valid_from_sk}");
    println!("verify (tampered): {tampered_valid}");
    if !valid || !valid_from_sk || tampered_valid {
        return Err("unexpected verification result".into());
    }
    Ok(())
}

fn sign_command(
    msg_hex: &str,
    sig_out: &str,
    public_key_hex: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let private_key_hex = Zeroizing::new(
        env::var(PRIVATE_KEY_ENV).map_err(|_| format!("{PRIVATE_KEY_ENV} is not set"))?,
    );
    let msg = parse_message(msg_hex)?;
    let sk = load_private_key(&private_key_hex, public_key_hex)?;
    let sig = sk.sign(&msg)?;
    fs::write(sig_out, sig.to_hex())?;
    println!(
        "signature ({} bytes) written to {sig_out}",
        sig.as_bytes().len()
    );
    println!("public key: {}", sk.verifying_key());
    Ok(())
}

fn run(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    match args {
        [] => demo(),
        [cmd, seed_out] if cmd == "keygen" => {
            let seed = random_seed()?;
            write_secret_file(seed_out, &hex::encode(seed.as_ref()))?;
            println!("private key seed ({SEED_LEN} bytes) written to {seed_out}");
            println!("public key: {}", keygen_from_seed(&seed).1);
            Ok(())
        }
        [cmd, msg_hex, sig_out] if cmd == "sign" => sign_command(msg_hex, sig_out, None),
        [cmd, msg_hex, sig_out, pk_hex] if cmd == "sign" => {
            sign_command(msg_hex, sig_out, Some(pk_hex))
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
        _ => Err(format!(
            "usage: sign_verify [keygen <SEED_OUT> | sign <MSG_HEX> <SIG_OUT> [PK_HEX] | \
             verify <PK_HEX> <MSG_HEX> <SIG_FILE>]\n\
             {PRIVATE_KEY_ENV} holds a {SEED_LEN}-byte seed, or a {SK_LEN}-byte signing key \
             (then PK_HEX is required)"
        )
        .into()),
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
