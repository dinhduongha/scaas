// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The readers of smartcontracts/vectors/pqz-pool/<set>/ the pool tests share (pool_vectors, pool_precompile): one
//! JSON object per line, read by key. UNAUDITED.
#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

pub fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../smartcontracts/vectors/pqz-pool")
}

/// a `"key":"value"` string field of one JSON line
pub fn field<'a>(line: &'a str, key: &str) -> &'a str {
    let k = format!("\"{key}\":\"");
    let at = line.find(&k).unwrap() + k.len();
    &line[at..at + line[at..].find('"').unwrap()]
}

pub fn num(line: &str, key: &str) -> usize {
    let k = format!("\"{key}\":");
    let at = line.find(&k).unwrap() + k.len();
    let end = line[at..].find([',', '}']).unwrap();
    line[at..at + end].parse().unwrap()
}

pub fn unhex(h: &str) -> Vec<u8> {
    let h = h.strip_prefix("0x").unwrap();
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

/// the lines of `<set>/<file>` that hold `key`
pub fn rows(set: &str, file: &str, key: &str) -> Vec<String> {
    let s = fs::read_to_string(vectors().join(set).join(file)).unwrap();
    s.lines()
        .filter(|l| l.contains(key))
        .map(str::to_string)
        .collect()
}

/// stmts.json's rows at `set`
pub fn stmt_rows_of(set: &str) -> Vec<String> {
    rows(set, "stmts.json", "\"relation\":")
}

/// a stored proof's bytes at `set` (`None`: the row carries only its keccak256)
pub fn stored_proof_of(set: &str, line: &str) -> Option<Vec<u8>> {
    let k = "\"proofFile\":\"";
    let at = line.find(k)? + k.len();
    let f = &line[at..at + line[at..].find('"').unwrap()];
    let j = fs::read_to_string(vectors().join(set).join(f)).unwrap();
    let k = "\"proof\": \"";
    let at = j.find(k).unwrap() + k.len();
    Some(unhex(&j[at..at + j[at..].find('"').unwrap()]))
}

/// a positive row: `(relation flags matrix, op, stmt, proof)`
pub type Pos = (String, u8, Vec<u8>, Vec<u8>);

/// the rows of `<set>/<file>` the precompile serves (op 22's opening-only tags are not) that store their proof
pub fn positives_in(set: &str, file: &str) -> Vec<Pos> {
    rows(set, file, "\"relation\":")
        .iter()
        .filter(|r| !r.contains("\"openingOnly\":true"))
        .filter_map(|r| {
            let pf = stored_proof_of(set, r)?;
            let name = ["relation", "flags", "matrix"].map(|k| field(r, k));
            Some((
                name.join(" "),
                num(r, "op") as u8,
                unhex(field(r, "stmt")),
                pf,
            ))
        })
        .collect()
}

/// [`positives_in`] of stmts.json (ops 8 to 12, 14 and 17) and of stmts-aud2.json (ops 20 to 22)
pub fn positives_of(set: &str) -> Vec<Pos> {
    let mut v = positives_in(set, "stmts.json");
    v.extend(positives_in(set, "stmts-aud2.json"));
    v
}

/// one row's edits applied in order (negative.json's vocabulary: op, stmt_set, stmt_resize, stmt_flip, proof_resize,
/// proof_flip)
pub fn apply_edits(row: &str, op: &mut u8, st: &mut Vec<u8>, pf: &mut Vec<u8>) -> usize {
    let at = row.find("\"edits\":[").unwrap() + 9;
    let list = &row[at..at + row[at..].find("}]").unwrap() + 1];
    let mut k = 0;
    for e in list.split("},{") {
        let e = e.trim_matches(|c| c == '{' || c == '}');
        let (key, val) = e.split_once(':').unwrap();
        let nums = |v: &str| -> Vec<String> {
            v.trim_matches(|c| c == '[' || c == ']')
                .split(',')
                .map(|x| x.trim_matches('"').to_string())
                .collect()
        };
        let v = nums(val);
        let u = |i: usize| v[i].parse::<usize>().unwrap();
        match key.trim_matches('"') {
            "op" => *op = u(0) as u8,
            "stmt_set" => {
                let b = unhex(&v[1]);
                st[u(0)..u(0) + b.len()].copy_from_slice(&b);
            }
            "stmt_resize" => st.resize(u(0), 0),
            "stmt_flip" => st[u(0)] ^= 1 << u(1),
            "proof_resize" => pf.resize(u(0), 0),
            "proof_flip" => pf[u(0)] ^= 1 << u(1),
            other => panic!("unknown edit {other}"),
        }
        k += 1;
    }
    k
}

/// the precompile input `u8(op) ‖ be32(len(stmt)) ‖ stmt ‖ proof`
pub fn input(op: u8, st: &[u8], pf: &[u8]) -> Vec<u8> {
    let mut v = vec![op];
    v.extend((st.len() as u32).to_be_bytes());
    v.extend(st);
    v.extend(pf);
    v
}
