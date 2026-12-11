//! Writes SLH-DSA-SHA2-128s cross-implementation vectors produced by the Rust SDK.
//! The JS SDK checks them in `pqc/js/test/slh-dsa-cross-rust.test.js`; the JS
//! generator (`pqc/js/scripts/gen-slh-dsa-vectors.mjs`) writes the same format.
//!
//! ```sh
//! # from pqc/rust/slh-dsa
//! cargo run --release --example cross_vectors -- ../../vectors/slh-dsa/rust.json  # fixed TEST-ONLY seeds (committed)
//! cargo run --release --example cross_vectors -- --random /tmp/rust-random.json  # fresh random keys and messages
//! ```
//!
//! Every seed and secret key in the output is a TEST-ONLY fixture: never use
//! them for real keys. Random-mode files hold throwaway keys; delete them after use.

use std::{env, fmt::Write as _, fs, process::ExitCode};

use sha2::{Digest, Sha256};
use xlayer_slh_dsa::{encode_verify_input, keygen_from_seed, sign, sign_hedged, MSG_LEN, SEED_LEN};

const FIXED_COUNT: usize = 4;
const RANDOM_COUNT: usize = 3;

/// TEST-ONLY seed for fixed vector `i`: byte j = (48 * i + j) mod 256. Vector 0 is 0x00..0x2f.
fn fixed_seed(i: usize) -> [u8; SEED_LEN] {
    core::array::from_fn(|j| ((SEED_LEN * i + j) & 0xff) as u8)
}

/// TEST-ONLY message for fixed vector `i`; must match `fixedMessage` in the JS generator.
fn fixed_message(i: usize) -> [u8; MSG_LEN] {
    core::array::from_fn(|j| match i {
        0 => 0xa0 + j as u8,
        1 => 0x00,
        2 => 0xff,
        _ => ((13 * j + 101) & 0xff) as u8,
    })
}

fn random_bytes<const L: usize>() -> Result<[u8; L], getrandom::Error> {
    let mut out = [0u8; L];
    getrandom::fill(&mut out)?;
    Ok(out)
}

fn hex0x(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

fn vector_json(
    id: usize,
    seed: &[u8; SEED_LEN],
    msg: &[u8; MSG_LEN],
) -> Result<String, Box<dyn std::error::Error>> {
    let (sk, pk) = keygen_from_seed(seed);
    let sig = sign(&sk, msg);
    let hedged = sign_hedged(&sk, msg)?;
    let calldata = encode_verify_input(&pk, msg, &sig);
    let mut s = String::new();
    write!(
        s,
        concat!(
            "    {{\n",
            "      \"id\": {},\n",
            "      \"seed\": \"{}\",\n",
            "      \"secretKey\": \"{}\",\n",
            "      \"publicKey\": \"{}\",\n",
            "      \"message\": \"{}\",\n",
            "      \"signature\": \"{}\",\n",
            "      \"hedgedSignature\": \"{}\",\n",
            "      \"calldataSha256\": \"{}\"\n",
            "    }}"
        ),
        id,
        hex0x(seed),
        sk.to_hex().as_str(),
        pk.to_hex(),
        hex0x(msg),
        sig.to_hex(),
        hedged.to_hex(),
        hex0x(&Sha256::digest(&calldata)),
    )?;
    Ok(s)
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    let (random, out) = match args.as_slice() {
        [flag, out] if flag == "--random" => (true, out),
        [out] if out != "--random" => (false, out),
        _ => return Err("usage: cross_vectors [--random] <out.json>".into()),
    };
    let count = if random { RANDOM_COUNT } else { FIXED_COUNT };
    let mut vectors = Vec::with_capacity(count);
    for i in 0..count {
        let (seed, msg) = if random {
            (random_bytes::<SEED_LEN>()?, random_bytes::<MSG_LEN>()?)
        } else {
            (fixed_seed(i), fixed_message(i))
        };
        vectors.push(vector_json(i, &seed, &msg)?);
    }
    let mode = if random { "random" } else { "fixed" };
    let doc = format!(
        concat!(
            "{{\n",
            "  \"generator\": \"xlayer-slh-dsa (rust)\",\n",
            "  \"parameterSet\": \"SLH-DSA-SHA2-128s\",\n",
            "  \"mode\": \"{}\",\n",
            "  \"note\": \"TEST-ONLY keys. signature = deterministic pure slh-sign with empty context; hedgedSignature = hedged variant.\",\n",
            "  \"vectors\": [\n{}\n  ]\n",
            "}}\n"
        ),
        mode,
        vectors.join(",\n")
    );
    write_private(out, &doc)?;
    println!("wrote {count} {mode} vectors to {out}");
    Ok(())
}

/// Writes the file readable by the owner only, since it holds (test) secret keys.
fn write_private(path: &str, contents: &str) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(contents.as_bytes())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, contents)
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
