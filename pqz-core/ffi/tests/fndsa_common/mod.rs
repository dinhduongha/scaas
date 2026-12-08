// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The reader of smartcontracts/vectors/fndsa/verify.json the Falcon tests share (fndsa_vectors, fndsa): one row per
//! line, read by key. UNAUDITED.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

/// smartcontracts/vectors/
pub fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../smartcontracts/vectors")
}

/// a `"key":"value"` string field of one row, `None` if absent
pub fn opt<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let k = format!("\"{key}\":\"");
    let at = line.find(&k)? + k.len();
    Some(&line[at..at + line[at..].find('"')?])
}

pub fn field<'a>(line: &'a str, key: &str) -> &'a str {
    opt(line, key).unwrap_or_else(|| panic!("no {key} in {line:.80}"))
}

/// a `"key":<integer>` field of one row, `None` if absent
pub fn opt_num(line: &str, key: &str) -> Option<u64> {
    let k = format!("\"{key}\":");
    let at = line.find(&k)? + k.len();
    let end = line[at..].find([',', '}'])?;
    line[at..at + end].parse().ok()
}

pub fn num(line: &str, key: &str) -> u64 {
    opt_num(line, key).unwrap_or_else(|| panic!("no {key} in {line:.80}"))
}

pub fn unhex(h: &str) -> Vec<u8> {
    let h = h.strip_prefix("0x").unwrap();
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

/// the rows of `text` (a verify.json) under the section `section` (`wire`, `ua`, `typed`)
pub fn rows(text: &str, section: &str) -> Vec<String> {
    let head = format!("\"{section}\": [");
    let mut on = false;
    let mut out = Vec::new();
    for l in text.lines() {
        if l.trim_start().starts_with(&head) {
            on = true;
            continue;
        }
        if on {
            if l.trim_start().starts_with(']') {
                break;
            }
            out.push(l.trim().trim_end_matches(',').to_string());
        }
    }
    out
}

/// (public key, signature) lengths of a kind
pub fn lengths(kind: &str) -> (usize, usize) {
    match kind {
        "fndsa512" => (897, 666),
        "fndsa1024" => (1793, 1280),
        _ => panic!("kind {kind}"),
    }
}

pub const KINDS: [&str; 2] = ["fndsa512", "fndsa1024"];
