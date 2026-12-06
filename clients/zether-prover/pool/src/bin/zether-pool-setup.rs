// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `zether-pool-setup` (ZAP-41, ZAP-42, ZAP-9; plan 2026-12-02-zether-anonymity-l0, Task 14):
//! - `contribute <in> <out>`: a contribution to a string in our file form (`setup::powers_json`), its secret from the
//!   operating system's generator, wiped after use (review Z-4); writes the update with `[s]_2`. Kept for a later release that adds one:
//!   the release uses the EIP-4844 string as published (ARCH-POS-31's Change).
//! - `verify-update <prev> <next>`: ZAP-41's update checks.
//! - `keys <transcript> <sha256>`: the file's sha256 must be the one given; its 2^15 sub-transcript (an EIP-4844
//!   `transcript.json`) or the string of our form; writes the key rows (`keys::rows_json`) to stdout, `"srs": "release"`
//!   only for the pinned `setup::POOL_TRANSCRIPT_SHA256`, any other file `"srs": "sha256:<hex>"` (review Z-13).
//! - `keys --check <transcript> <sha256> <keys.json> [<dir>]`: regenerates them and compares with the committed rows,
//!   and with `<dir>/ZetherPoolKeys.sol` when a directory is given.
//! - `keys --solidity <transcript> <sha256> <dir>`: writes the key libraries (`keys::solidity`) to
//!   `<dir>/ZetherPoolKeys.sol` (L2 plan Task 9).
//!
//! UNAUDITED.

use ark_bls12_381::Fr;
use ark_ff::PrimeField;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;
use zether_pool::keys::{keys, rows_json, solidity};
use zether_pool::setup::{
    contribute, eip4844_powers, label_of, powers_from_json, powers_json, verify_update, Powers,
};

/// The key libraries' file, `keys --solidity`'s output in its directory.
const LIBRARIES: &str = "ZetherPoolKeys.sol";

fn fail(msg: impl std::fmt::Display) -> ! {
    eprintln!("[zether-pool-setup] FAIL {msg}");
    std::process::exit(1)
}

fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| fail(format!("{path}: {e}")))
}

/// The string of `path`, its sha256 checked against `sha`: an EIP-4844 transcript's 2^15 sub-transcript, else our form;
/// labelled `"release"` only when the file is the pinned `POOL_TRANSCRIPT_SHA256`, else by its own hash (review Z-13).
fn string_of(path: &str, sha: &str) -> Powers {
    let b = read(path);
    let digest: [u8; 32] = Sha256::digest(&b).into();
    let got = hex::encode(digest);
    if got != sha.trim_start_matches("0x") {
        fail(format!("{path}: sha256 {got}, expected {sha}"));
    }
    let label = label_of(&digest);
    eprintln!("[zether-pool-setup] {path}: sha256 ok, reading the powers as \"{label}\"");
    let p = if b.windows(13).any(|w| w == b"\"transcripts\"") {
        eip4844_powers(&b, 1 << 15, &label)
    } else {
        powers_from_json(&b, &label).map(|(p, _)| p)
    };
    p.unwrap_or_else(|e| fail(format!("{path}: {e:?}")))
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    match a[..] {
        ["contribute", inp, out] => {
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
        ["keys", "--check", path, sha, committed, ref dir @ ..] if dir.len() <= 1 => {
            let t = string_of(path, sha);
            let rows = keys(&t).unwrap_or_else(|e| fail(format!("{e:?}")));
            if rows_json(&rows, &t) + "\n" != String::from_utf8_lossy(&read(committed)) {
                fail(format!(
                    "{committed}: the key rows differ from the generator's"
                ));
            }
            if let [dir] = dir {
                let lib = format!("{dir}/{LIBRARIES}");
                if solidity(&rows, &t.label) != String::from_utf8_lossy(&read(&lib)) {
                    fail(format!(
                        "{lib}: the key libraries differ from the generator's"
                    ));
                }
            }
            println!("keys current ({} circuits)", rows.len());
        }
        ["keys", "--solidity", path, sha, dir] => {
            let t = string_of(path, sha);
            let rows = keys(&t).unwrap_or_else(|e| fail(format!("{e:?}")));
            let lib = format!("{dir}/{LIBRARIES}");
            std::fs::write(&lib, solidity(&rows, &t.label)).unwrap_or_else(|e| fail(e));
            println!("wrote {lib} ({} circuits)", rows.len());
        }
        ["keys", path, sha] => {
            let t = string_of(path, sha);
            let rows = keys(&t).unwrap_or_else(|e| fail(format!("{e:?}")));
            println!("{}", rows_json(&rows, &t));
        }
        _ => {
            eprintln!("usage: zether-pool-setup contribute <in> <out> | verify-update <prev> <next> | keys [--check] <transcript> <sha256> [keys.json [dir]] | keys --solidity <transcript> <sha256> <dir>");
            std::process::exit(2);
        }
    }
}
