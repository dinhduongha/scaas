// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool vector generator's stage `notes` (pqz-pool L0 Task 18, PQP-119): a fresh `notes.json` passes `--check`,
//! the committed one too; a changed `derive.json` is `STALE_INPUT derive.json`; Rust's `π` equals clientkeys'
//! (`derive.json`, every chain and token). Mutants `POOL_TASK=18`. UNAUDITED.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use pqz_stmt::SET;
use pqzh_ligero::pool::pool_dom;

const BIN: &str = env!("CARGO_BIN_EXE_pqz-pool-vectors");

fn vectors() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../smartcontracts/vectors/pqz-pool")
}

fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .output()
        .expect("the generator runs")
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// a temp directory holding this set's inputs (removed on drop)
struct Tmp(PathBuf);

impl Tmp {
    fn new(name: &str) -> Tmp {
        let d = std::env::temp_dir().join(format!("pqz-pool-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join(SET)).unwrap();
        for f in ["hash-mds.json", "hash-p2.json", "derive.json"] {
            fs::copy(vectors().join(SET).join(f), d.join(SET).join(f)).unwrap();
        }
        Tmp(d)
    }
    fn dir(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn notes_recompute() {
    let t = Tmp::new("fresh");
    let w = run(&["notes", "--dir", t.dir()]);
    assert!(w.status.success(), "{}", text(&w));
    let c = run(&["--check", "--dir", t.dir()]);
    assert!(c.status.success(), "{}", text(&c));
    let committed = run(&["--check"]);
    assert!(committed.status.success(), "{}", text(&committed));
}

#[test]
fn notes_refuse_stale_derive() {
    let t = Tmp::new("stale");
    assert!(run(&["notes", "--dir", t.dir()]).status.success());
    let ok = run(&["--check", "--dir", t.dir()]);
    assert!(ok.status.success(), "the positive control: {}", text(&ok));
    let p = t.0.join(SET).join("derive.json");
    let s = fs::read_to_string(&p).unwrap();
    let at = s.find("\"pi\":[\"").unwrap() + 7;
    let b = s.as_bytes()[at];
    let flipped = if b == b'1' { '2' } else { '1' };
    fs::write(&p, format!("{}{flipped}{}", &s[..at], &s[at + 1..])).unwrap();
    let bad = run(&["--check", "--dir", t.dir()]);
    assert_eq!(bad.status.code(), Some(1), "{}", text(&bad));
    assert!(
        text(&bad).contains("STALE_INPUT derive.json"),
        "{}",
        text(&bad)
    );
}

/// a `"key":"value"` string field of one JSON line
fn field<'a>(line: &'a str, key: &str) -> &'a str {
    let k = format!("\"{key}\":\"");
    let at = line.find(&k).unwrap() + k.len();
    &line[at..at + line[at..].find('"').unwrap()]
}

fn bytes<const L: usize>(hex: &str) -> [u8; L] {
    let h = hex.strip_prefix("0x").unwrap();
    std::array::from_fn(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap())
}

#[test]
fn pi_matches_clientkeys() {
    let s = fs::read_to_string(vectors().join(SET).join("derive.json")).unwrap();
    let mut n = 0;
    for line in s.lines().filter(|l| l.contains("\"pi\":[")) {
        let at = line.find("\"pi\":[").unwrap() + 6;
        let list = &line[at..at + line[at..].find(']').unwrap()];
        let want: Vec<u64> = list
            .split(',')
            .map(|x| x.trim_matches('"').parse().unwrap())
            .collect();
        let got = pool_dom(
            &bytes(field(line, "chainUid")),
            &bytes(field(line, "token")),
        );
        assert_eq!(got.map(|f| f.0).to_vec(), want, "{line}");
        n += 1;
    }
    assert_eq!(n, 4, "two chains x two tokens");
}
