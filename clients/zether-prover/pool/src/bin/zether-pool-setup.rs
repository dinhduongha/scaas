// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `zether-pool-setup` (ZAP-0041, ZAP-0042, ZAP-0009; plan 2026-12-02-zether-anonymity-l0, Task 14):
//! - `contribute <in> <out>`: a contribution to a string in our file form (`setup::powers_json`), its secret from the
//!   operating system's generator, wiped after use (review Z-4); writes the update with `[s]_2`. Kept for a later release that adds one:
//!   the release uses the EIP-4844 string as published (ARCH-POS-0031's Change).
//! - `verify-update <prev> <next>`: ZAP-0041's update checks.
//! - `extract <transcript.json> <out>`: the release's final transcript (`setup::extract`) from the EIP-4844
//!   `transcript.json`, refused unless its sha256 is `setup::EIP4844_TRANSCRIPT_SHA256` (review R5-1).
//! - `extract --check <transcript.json> <committed>`: makes it again and compares with the committed file.
//! - `extract --compare <extraction> <committed>`: that compare alone, for an extraction already made (review CX56 X-2).
//! - `keys <transcript> <sha256>`: the file's sha256 must be the one given; a string of our form (the release's is
//!   `extract`'s output); writes the key rows (`keys::rows_json`) to stdout, `"srs": "release"` only for the pinned
//!   `setup::POOL_TRANSCRIPT_SHA256`, any other file `"srs": "sha256:<hex>"` (review Z-13).
//! - `keys --check <transcript> <sha256> <keys.json> [<dir>]`: regenerates them and compares with the committed rows,
//!   and with the key libraries' files in `<dir>` when a directory is given.
//! - `keys --solidity <transcript> <sha256> <dir>`: writes the key libraries (`keys::solidity`, one file each) to
//!   `<dir>` (L2 plan Task 9).
//!
//! UNAUDITED.

use ark_bls12_381::Fr;
use ark_ff::PrimeField;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;
use zether_pool::keys::{keys, rows_json, solidity};
use zether_pool::setup::{
    contribute, extract, label_of, powers_from_json, powers_json, same_extraction, verify_update,
    Powers,
};

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("[zether-pool-setup] FAIL {msg}");
    std::process::exit(1)
}

/// A regular file, never a link or anything else, even one to the right bytes (the CX3 X-1 rule; review CX56 A-1).
fn regular(path: &str) {
    match std::fs::symlink_metadata(path) {
        Ok(m) if !m.file_type().is_file() => fail(format!("{path}: not a regular file")),
        _ => {}
    }
}

fn read(path: &str) -> Vec<u8> {
    regular(path);
    std::fs::read(path).unwrap_or_else(|e| fail(format!("{path}: {e}")))
}

/// An output name: refused when something other than a regular file is there, before any input is read (review CX56
/// A-1), so a link's target keeps its bytes.
fn output(path: &str) -> &str {
    regular(path);
    path
}

/// The string of `path` (our form), its sha256 checked against `sha`; labelled `"release"` only when the file is the pinned `POOL_TRANSCRIPT_SHA256`, else by its own hash (review Z-13).
fn string_of(path: &str, sha: &str) -> Powers {
    let b = read(path);
    let digest: [u8; 32] = Sha256::digest(&b).into();
    let got = hex::encode(digest);
    if got != sha.trim_start_matches("0x") {
        fail(format!("{path}: sha256 {got}, expected {sha}"));
    }
    let label = label_of(&digest);
    eprintln!("[zether-pool-setup] {path}: sha256 ok, reading the powers as \"{label}\"");
    powers_from_json(&b, &label)
        .map(|(p, _)| p)
        .unwrap_or_else(|e| fail(format!("{path}: {e:?}")))
}

/// `extract --check`'s and `extract --compare`'s step: the extraction and the committed file, byte for byte.
fn compare(made: &str, committed: &str) {
    if !same_extraction(made, &read(committed)) {
        fail(format!("{committed}: differs from the extraction"));
    }
    println!("extraction current");
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    match a[..] {
        ["contribute", inp, out] => {
            let out = output(out);
            let (t, _) = powers_from_json(&read(inp), "contribution")
                .unwrap_or_else(|e| fail(format!("{e:?}")));
            // 64 bytes of the operating system's generator reduced mod r (bias below 2^-130), no generator state kept
            let mut wide = [0u8; 64];
            getrandom::getrandom(&mut wide).unwrap_or_else(|e| fail(e));
            let mut s = Fr::from_le_bytes_mod_order(&wide);
            wide.zeroize();
            let u = contribute(&t, s);
            s.zeroize();
            let u = u.unwrap_or_else(|e| fail(format!("{e:?}")));
            std::fs::write(out, powers_json(&u.powers, Some(&u.s2))).unwrap_or_else(|e| fail(e));
            eprintln!(
                "[zether-pool-setup] contribution written to {out}; the secret, its powers and the drawn bytes are \
                 wiped (stack copies excepted)"
            );
        }
        ["verify-update", prev, next] => {
            let (p, _) =
                powers_from_json(&read(prev), "prev").unwrap_or_else(|e| fail(format!("{e:?}")));
            let (n, s2) =
                powers_from_json(&read(next), "next").unwrap_or_else(|e| fail(format!("{e:?}")));
            let s2 = s2.unwrap_or_else(|| fail("the update carries no s2"));
            verify_update(&p, &n, &s2).unwrap_or_else(|e| fail(format!("{e:?}")));
            println!("update ok");
        }
        ["extract", "--check", upstream, committed] => {
            let t = extract(&read(upstream)).unwrap_or_else(|e| fail(format!("{upstream}: {e:?}")));
            compare(&t, committed);
        }
        ["extract", "--compare", made, committed] => {
            let t = String::from_utf8(read(made))
                .unwrap_or_else(|_| fail(format!("{made}: not UTF-8")));
            compare(&t, committed);
        }
        ["extract", upstream, out] => {
            let out = output(out);
            let t = extract(&read(upstream)).unwrap_or_else(|e| fail(format!("{upstream}: {e:?}")));
            std::fs::write(out, &t).unwrap_or_else(|e| fail(e));
            println!("{}", hex::encode(Sha256::digest(t.as_bytes())));
        }
        ["keys", "--check", path, sha, committed, ref dir @ ..] if dir.len() <= 1 => {
            let t = string_of(path, sha);
            let rows = keys(&t).unwrap_or_else(|e| fail(format!("{e:?}")));
            if rows_json(&rows, &t) + "\n" != String::from_utf8_lossy(&read(committed)) {
                fail(format!(
                    "{committed}: the key rows differ from the generator's"
                ));
            }
            if let [dir] = dir {
                for (name, text) in solidity(&rows, &t.label) {
                    let lib = format!("{dir}/{name}");
                    if text != String::from_utf8_lossy(&read(&lib)) {
                        fail(format!(
                            "{lib}: the key library differs from the generator's"
                        ));
                    }
                }
            }
            println!("keys current ({} circuits)", rows.len());
        }
        ["keys", "--solidity", path, sha, dir] => {
            let t = string_of(path, sha);
            let rows = keys(&t).unwrap_or_else(|e| fail(format!("{e:?}")));
            for (name, text) in solidity(&rows, &t.label) {
                let lib = format!("{dir}/{name}");
                std::fs::write(&lib, text).unwrap_or_else(|e| fail(e));
                println!("wrote {lib}");
            }
        }
        ["keys", path, sha] => {
            let t = string_of(path, sha);
            let rows = keys(&t).unwrap_or_else(|e| fail(format!("{e:?}")));
            println!("{}", rows_json(&rows, &t));
        }
        _ => {
            eprintln!("usage: zether-pool-setup contribute <in> <out> | verify-update <prev> <next> | extract [--check] <transcript.json> <out|committed> | extract --compare <extraction> <committed> | keys [--check] <transcript> <sha256> [keys.json [dir]] | keys --solidity <transcript> <sha256> <dir>");
            std::process::exit(2);
        }
    }
}
