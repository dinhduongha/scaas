// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! ZAP-0079: the committed `smartcontracts/vectors/zether-pool/` rows of this layer are current (`zether-pool-vectors
//! --check` regenerates every file byte for byte, each call by its fixed seed, P6) and a changed input is refused before
//! anything is regenerated (`STALE_INPUT`). Over an INSECURE seeded test SRS (feature `test-hooks`). UNAUDITED.
#![cfg(feature = "test-hooks")]

use std::path::{Path, PathBuf};
use std::process::Command;

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../smartcontracts/vectors/zether-pool")
}

fn check(d: &Path) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_zether-pool-vectors"))
        .arg("--check")
        .arg(d)
        .output()
        .expect("the generator runs");
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr),
    )
}

/// A fresh directory of its own under the target's temp dir: `create_dir` fails on an existing name, so two runs on one
/// target never share or remove each other's (review CX56 A-2).
fn fresh(name: &str) -> PathBuf {
    (0..)
        .map(|i| Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{i}")))
        .find(|t| match std::fs::create_dir(t) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(e) => panic!("{e}"),
        })
        .unwrap()
}

/// The directory's files into `t` (the release transcript's `srs/` is not read by `--check`).
fn copy_files(t: &Path) {
    for e in std::fs::read_dir(dir()).unwrap() {
        let p = e.unwrap().path();
        if p.is_file() {
            std::fs::copy(&p, t.join(p.file_name().unwrap())).unwrap();
        }
    }
}

/// `--check` on the committed files: every row byte-identical.
#[test]
fn check_regenerates() {
    let (ok, out) = check(&dir());
    assert!(ok, "--check failed: {out}");
    assert!(out.contains("files current"), "{out}");
}

/// A temp copy whose `poseidon.json` has one changed row: `--check` refuses it as a stale input of the files that read
/// it, before regenerating.
#[test]
fn check_refuses_stale_input() {
    let t = fresh("vectors-stale");
    copy_files(&t);
    let p = t.join("poseidon.json");
    let s = std::fs::read_to_string(&p).unwrap();
    let k = s.find("\"out\"").expect("a perm row");
    let at = s[k..].find("0x").unwrap() + k + 2;
    let flipped = if &s[at..at + 1] == "0" { "1" } else { "0" };
    std::fs::write(&p, format!("{}{}{}", &s[..at], flipped, &s[at + 1..])).unwrap();
    let (ok, out) = check(&t);
    assert!(!ok, "a stale input accepted");
    assert!(
        out.contains("STALE_INPUT poseidon.json"),
        "not refused as a stale input: {out}"
    );
    std::fs::remove_dir_all(&t).unwrap();
}

/// Review Z-17 (Codex A-15): an `"inputs"` name outside the generator's own files is refused before anything is
/// opened; `--check` reads no path the files under review name.
#[test]
fn check_refuses_unexpected_input() {
    let t = fresh("vectors-unexpected");
    copy_files(&t);
    let p = t.join("points.json");
    let s = std::fs::read_to_string(&p).unwrap();
    let s = s.replacen(
        "\"inputs\": {}",
        "\"inputs\": {\"../outside.json\": \"00\"}",
        1,
    );
    assert!(
        s.contains("outside.json"),
        "points.json's empty inputs not found"
    );
    std::fs::write(&p, s).unwrap();
    let (ok, out) = check(&t);
    assert!(!ok, "an unexpected input accepted");
    assert!(
        out.contains("UNEXPECTED_INPUT ../outside.json"),
        "the named path was opened: {out}"
    );
    std::fs::remove_dir_all(&t).unwrap();
}

/// Review CX2 X-1 (Codex round 2): every file `--check` reads is a regular file in the directory; a link at an
/// allow-listed name, even one to the same bytes, is refused before it is read.
#[cfg(unix)]
#[test]
fn check_refuses_a_link() {
    let t = fresh("vectors-link");
    copy_files(&t);
    std::fs::remove_file(t.join("derive.json")).unwrap();
    std::os::unix::fs::symlink(
        dir().join("derive.json").canonicalize().unwrap(),
        t.join("derive.json"),
    )
    .unwrap();
    let (ok, out) = check(&t);
    assert!(!ok, "a linked input accepted");
    assert!(
        out.contains("NOT_A_FILE derive.json"),
        "the link was followed: {out}"
    );
    std::fs::remove_dir_all(&t).unwrap();
}

/// Review Z-18 (Fable R2-5): no number in any pool vector file (this crate's and `zether-prover`'s) is above
/// JavaScript's safe integer; a larger value is a decimal string.
#[test]
fn all_pool_numbers_are_js_safe() {
    fn walk(v: &serde_json::Value, at: &str) {
        match v {
            serde_json::Value::Number(n) => assert!(
                n.as_u64().is_some_and(|x| x < 1 << 53),
                "{at}: {n} is not a JS-safe integer; write it as a decimal string"
            ),
            serde_json::Value::Array(a) => a
                .iter()
                .enumerate()
                .for_each(|(i, x)| walk(x, &format!("{at}[{i}]"))),
            serde_json::Value::Object(m) => {
                m.iter().for_each(|(k, x)| walk(x, &format!("{at}.{k}")))
            }
            _ => {}
        }
    }
    let mut n = 0;
    for e in std::fs::read_dir(dir()).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "json") {
            // a regular file only, never a link (review CX3 X-1)
            let m = std::fs::symlink_metadata(&p).unwrap();
            assert!(
                m.file_type().is_file(),
                "{}: not a regular file",
                p.display()
            );
            let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
            walk(&v, &p.file_name().unwrap().to_string_lossy());
            n += 1;
        }
    }
    assert!(n >= 15, "{n} files walked");
}

/// Review Z-26 (Fable X-4): `kat::ragequit17` (what the wasm32 smoke runs) gives `keys.json` row 17's digest and
/// `proofs.json`'s circuit 17 proof natively; the smoke checks the same two rows on wasm32.
#[test]
fn ragequit17_kat_is_the_rows() {
    let read = |n: &str| -> serde_json::Value {
        serde_json::from_str(&std::fs::read_to_string(dir().join(n)).unwrap()).unwrap()
    };
    let (digest, proof) = zether_pool::kat::ragequit17().unwrap();
    let keys = read("keys.json");
    let k = keys["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["circuitId"] == 17)
        .unwrap();
    assert_eq!(k["digest"], format!("0x{}", hex::encode(digest)));
    let proofs = read("proofs.json");
    let p = proofs["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["circuitId"] == 17)
        .unwrap();
    assert_eq!(p["proof"], format!("0x{}", hex::encode(proof)));
}

/// Review R3-2 (Fable): the committed `proofs.json` holds, for every circuit 0-18, its proof a byte short and a byte
/// long, by reference to its row (CX2 X-2), whatever the generator asserts.
#[test]
fn wrong_length_rows_cover_every_circuit() {
    let v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir().join("proofs.json")).unwrap()).unwrap();
    let rows = v["rows"].as_array().unwrap();
    let wrong = v["wrongLength"].as_array().unwrap();
    // the reference other layers read is rows[circuitId].proof (review CX4 X-4): index it, never search for it
    assert_eq!(rows.len(), 19, "19 positive rows");
    assert_eq!(wrong.len(), 38, "38 wrong-length rows");
    for id in 0..=18u64 {
        let row = &rows[id as usize];
        assert_eq!(row["circuitId"], id, "rows[{id}] is circuit {id}'s");
        let len = (row["proof"].as_str().unwrap().len() - 2) / 2;
        let mut edits: Vec<(&str, u64)> = wrong
            .iter()
            .filter(|w| w["circuitId"] == id)
            .map(|w| {
                assert_eq!(w["of"], "rows[circuitId].proof");
                let committed = w["committed"].as_u64().unwrap() as usize;
                assert_eq!(
                    zether_pool::strict::proof_len(committed),
                    len,
                    "circuit {id}: the commitment count is not its proof's"
                );
                (w["edit"].as_str().unwrap(), w["length"].as_u64().unwrap())
            })
            .collect();
        edits.sort();
        assert_eq!(
            edits,
            [
                ("appendZeroByte", len as u64 + 1),
                ("dropLastByte", len as u64 - 1)
            ],
            "circuit {id}: wrong-length rows"
        );
    }
}

/// The taxed withdraw's files (Task P4) hold every form: each (tax mode, fee mode, auditor choice), both ragequit modes'
/// circuits, a refused row per equation, equal-key pair, wrapped leg and word, each with its positive. The bytes are
/// `zether-pool-vectors tax --check`'s (CI).
#[test]
fn tax_files_cover_every_form() {
    let read = |name: &str| -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(dir().join(name)).unwrap()).unwrap()
    };
    let proofs = read("tax_proofs.json");
    let rows = proofs["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 4 * 3 * 2);
    let mut forms = std::collections::BTreeSet::new();
    for r in rows {
        let circuit = r["circuitId"].as_u64().unwrap();
        assert!([9, 12].contains(&circuit) && r["auditorLink"].is_object() == (circuit == 9));
        forms.insert((
            circuit,
            r["keys"].as_array().unwrap().len(),
            r["creditCopies"].as_bool(),
        ));
    }
    assert_eq!(forms.len(), 8, "each circuit with each form");
    let negative = read("tax_negative.json");
    let rows = negative["rows"].as_array().unwrap();
    let id = |r: &serde_json::Value| r["id"].as_str().unwrap().to_string();
    let good: Vec<_> = rows
        .iter()
        .filter(|r| r["refused"].is_null())
        .map(id)
        .collect();
    let bad: Vec<_> = rows.iter().filter(|r| !r["refused"].is_null()).collect();
    assert_eq!((good.len(), bad.len()), (4, 31));
    for r in &bad {
        assert!(good.contains(&r["of"].as_str().unwrap().to_string()));
    }
    for (what, n) in [("L", 7), ("equal keys", 3)] {
        let hits = bad.iter().filter(|r| id(r).starts_with(what)).count();
        assert_eq!(hits, n, "{what}");
    }
    let wrapped = bad.iter().filter(|r| id(r).ends_with("is r - 5"));
    assert_eq!(wrapped.count(), 3);
    let transcripts = read("tax_pool_transcript.json");
    assert_eq!(transcripts["rows"].as_array().unwrap().len(), 4);
}

/// `tax_pool_transcript.json` made again here: every state, `e` and the fold weight.
#[test]
fn tax_fold_weight_is_the_rows() {
    let p = dir().join("tax_pool_transcript.json");
    let file: serde_json::Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
    let made = zether_pool::tax_kat::transcripts().unwrap();
    for (a, b) in made["rows"]
        .as_array()
        .unwrap()
        .iter()
        .zip(file["rows"].as_array().unwrap())
    {
        assert_eq!(a, b);
    }
}
