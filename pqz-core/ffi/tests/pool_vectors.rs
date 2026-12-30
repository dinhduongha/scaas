// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool vector generator's stage `notes` (pqz-pool L0 Task 18, PQP-0119): a fresh `notes.json` passes `--check`,
//! the committed one too; a changed `derive.json` is `STALE_INPUT derive.json`; Rust's `π` equals clientkeys'
//! (`derive.json`, every chain and token). Mutants `POOL_TASK=18`. UNAUDITED.

mod pool_common;

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use pool_common::{apply_edits, field, num, unhex, vectors};

use pqz_stmt::SET;
use pqzh_ligero::pool::pool_dom;

const BIN: &str = env!("CARGO_BIN_EXE_pqz-pool-vectors");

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
    let c = run(&["--check", "notes", "--dir", t.dir()]);
    assert!(c.status.success(), "{}", text(&c));
    let committed = run(&["--check", "notes"]);
    assert!(committed.status.success(), "{}", text(&committed));
}

/// L0 review V-6 / Fable V-4 (PQP-0119, controller call 5): a full `--check` reads every stage, so a directory without
/// `typed.json` is refused; `--check notes` checks the notes stage alone (the control)
#[test]
fn full_check_refuses_missing_typed() {
    let t = Tmp::new("no-typed");
    assert!(run(&["notes", "--dir", t.dir()]).status.success());
    let ok = run(&["--check", "notes", "--dir", t.dir()]);
    assert!(ok.status.success(), "the positive control: {}", text(&ok));
    let bad = run(&["--check", "--dir", t.dir()]);
    assert_eq!(bad.status.code(), Some(1), "{}", text(&bad));
    assert!(text(&bad).contains("MISSING typed.json"), "{}", text(&bad));
}

#[test]
fn notes_refuse_stale_derive() {
    let t = Tmp::new("stale");
    assert!(run(&["notes", "--dir", t.dir()]).status.success());
    let ok = run(&["--check", "notes", "--dir", t.dir()]);
    assert!(ok.status.success(), "the positive control: {}", text(&ok));
    let p = t.0.join(SET).join("derive.json");
    let s = fs::read_to_string(&p).unwrap();
    let at = s.find("\"pi\":[\"").unwrap() + 7;
    let b = s.as_bytes()[at];
    let flipped = if b == b'1' { '2' } else { '1' };
    fs::write(&p, format!("{}{flipped}{}", &s[..at], &s[at + 1..])).unwrap();
    let bad = run(&["--check", "notes", "--dir", t.dir()]);
    assert_eq!(bad.status.code(), Some(1), "{}", text(&bad));
    assert!(
        text(&bad).contains("STALE_INPUT derive.json"),
        "{}",
        text(&bad)
    );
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

/// stmts.json's rows, one JSON object per line
fn stmt_rows() -> Vec<String> {
    let s = fs::read_to_string(vectors().join(SET).join("stmts.json")).unwrap();
    s.lines()
        .filter(|l| l.contains("\"relation\":"))
        .map(str::to_string)
        .collect()
}

/// a stored proof's bytes (`None`: the row carries only its keccak256)
fn stored_proof(line: &str) -> Option<Vec<u8>> {
    let k = "\"proofFile\":\"";
    let at = line.find(k)? + k.len();
    let f = &line[at..at + line[at..].find('"').unwrap()];
    let j = fs::read_to_string(vectors().join(SET).join(f)).unwrap();
    let k = "\"proof\": \"";
    let at = j.find(k).unwrap() + k.len();
    Some(unhex(&j[at..at + j[at..].find('"').unwrap()]))
}

/// PQP-0051's exported length table (`pqz_pool_rows`' bytes, the plugin's schedule key) is the set of
/// `(op, proofSystemId, stmtLen)` of stmts.json and of stmts-aud2.json's rows the precompile serves, row for row (L0+L1 review Fable X-6: a `rows()` that drops or
/// mis-sizes a variant agreed with every test of the export)
#[test]
fn exported_rows_are_the_vector_keys() {
    use std::collections::BTreeSet;
    let b = pqz_ffi::pool_rows_bytes();
    assert_eq!(b.len() % 37, 0);
    let table: Vec<(u8, String, u32)> = b
        .chunks(37)
        .map(|r| {
            let len = u32::from_be_bytes(r[33..37].try_into().unwrap());
            (r[0], hex_of(&r[1..33]), len)
        })
        .collect();
    let aud2 = fs::read_to_string(vectors().join(SET).join("stmts-aud2.json")).unwrap();
    let served = |l: &&str| l.contains("\"openingOnly\":false");
    let keys: BTreeSet<(u8, String, u32)> = stmt_rows()
        .iter()
        .map(String::as_str)
        .chain(aud2.lines().filter(served))
        .map(|r| {
            (
                num(r, "op") as u8,
                field(r, "psid").to_string(),
                num(r, "stmtLen") as u32,
            )
        })
        .collect();
    assert!(!keys.is_empty(), "stmts.json holds rows");
    assert_eq!(table.len(), keys.len(), "one table row per key");
    assert_eq!(table.into_iter().collect::<BTreeSet<_>>(), keys);
}

/// `--check` regenerates every statement, every hash-only row and every stored proof byte for byte
#[test]
fn proofs_check() {
    let c = run(&["--check"]);
    assert!(c.status.success(), "{}", text(&c));
    assert!(text(&c).contains("stmts.json"), "{}", text(&c));
}

/// PQP-0053's shared lengths: every `(op, stmtLen)` that two variants share (the ragequit's C0 / C1, NOTE-IN's C0 / C1,
/// op 9's WITHDRAW A1 / WITHDRAW-COMMIT A0 at each (C, L)) has both rows, each verifying where its proof is stored
#[test]
fn shared_length_pairs_both_positive() {
    use std::collections::BTreeMap;
    let rows = stmt_rows();
    for m in ["mds", "p2"] {
        let mut by: BTreeMap<(usize, usize), Vec<&String>> = BTreeMap::new();
        for r in rows.iter().filter(|r| field(r, "matrix") == m) {
            by.entry((num(r, "op"), num(r, "stmtLen")))
                .or_default()
                .push(r);
        }
        let shared: Vec<_> = by.iter().filter(|(_, v)| v.len() > 1).collect();
        let count = |op: usize| shared.iter().filter(|((o, _), _)| *o == op).count();
        assert_eq!(count(9), 4, "op 9's four pairs under {m}");
        assert!(
            count(8) >= 1 && count(12) >= 1,
            "NOTE-IN's and the ragequit's pairs under {m}"
        );
        for ((op, _), v) in &shared {
            for r in v.iter() {
                if let Some(pf) = stored_proof(r) {
                    let st = unhex(field(r, "stmt"));
                    assert!(
                        pqz_ffi::pool::verify(*op as u8, &st, &pf).unwrap(),
                        "{r:.120}"
                    );
                } else {
                    assert!(field(r, "proofKeccak").len() == 66, "{r:.120}");
                }
            }
        }
    }
}

/// item 12: per op and matrix the row marked dearest is the largest statement, then the most rows, then the most
/// constraints (triples and linear rows), from the circuits at this set, and it equals the plan's list; every stored proof's keccak256 is its row's
#[test]
fn proof_rows_follow_selection() {
    use pqz_stmt::pool::{stmt_len, variants};
    use pqzh_ligero::pool::{rel, PoolMatrix};
    let p = pqzh_ligero::Params::proven();
    let rows = stmt_rows();
    let gen = run(&["dearest"]);
    let plan = [
        (8, "NOTE-IN A0C1L0U0"),
        (9, "WITHDRAW-COMMIT A1C1L1U0"),
        (10, "WITHDRAW-HIDDEN A0C1L0U1"),
        (11, "NOTE-OUT A0C0L0U1"),
        (12, "RAGEQUIT-HID A0C0L0U1"),
        (14, "LINK A0C0L0U0"),
        // the fee leg's own group (a second `u`): the largest of op 17 at every pool set
        (17, "NOTE-OUT-TAX-FEE2 A0C0L0U1"),
    ];
    for (m, mname) in [(PoolMatrix::Mds, "mds"), (PoolMatrix::P2, "p2")] {
        for (op, want) in plan {
            let cost = |n, f| {
                let b = rel::build(&rel::zero_stmt(n, f, m), None, p.ell).unwrap();
                (stmt_len(n, f), b.m(), b.triples.len() + b.lin.len())
            };
            let (n, f) = variants()
                .filter(|(n, _)| usize::from(n.op()) == op)
                .max_by_key(|&(n, f)| cost(n, f))
                .unwrap();
            let d = |x: bool| if x { '1' } else { '0' };
            let name = format!("{} A{}C{}L{}U{}", n.name(), d(f.a), d(f.c), d(f.l), d(f.u));
            assert_eq!(name, want, "op {op} {mname}");
            let line = format!("{op} {mname} {want}");
            assert!(
                text(&gen).lines().any(|l| l == line),
                "the generator's selection: {line}"
            );
            let marked: Vec<_> = rows
                .iter()
                .filter(|r| {
                    field(r, "matrix") == mname
                        && num(r, "op") == op
                        && r.contains("\"dearest\":true")
                })
                .collect();
            assert_eq!(marked.len(), 1, "op {op} {mname}");
            assert_eq!(
                format!(
                    "{} {}",
                    field(marked[0], "relation"),
                    field(marked[0], "flags")
                ),
                want
            );
            assert!(
                stored_proof(marked[0]).is_some(),
                "the dearest row carries its proof"
            );
        }
    }
    for r in &rows {
        if let Some(pf) = stored_proof(r) {
            assert_eq!(
                hex_of(&pqzh_ligero::merkle::keccak(&[&pf])),
                field(r, "proofKeccak")
            );
        }
    }
}

fn hex_of(b: &[u8]) -> String {
    let mut s = String::from("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// the relation tests' `cheat_*` tests (no parameters: `cheat_ok` is a helper), `<file stem>::<name>` (the five files whose cases `cheat.json` holds)
fn cheat_tests() -> Vec<String> {
    let files = [
        (
            "pool_withdraw",
            include_str!("../../pqzh/ligero/tests/pool_withdraw.rs"),
        ),
        (
            "pool_creator",
            include_str!("../../pqzh/ligero/tests/pool_creator.rs"),
        ),
        (
            "pool_hidden",
            include_str!("../../pqzh/ligero/tests/pool_hidden.rs"),
        ),
        (
            "pool_note_in",
            include_str!("../../pqzh/ligero/tests/pool_note_in.rs"),
        ),
        (
            "pool_ragequit_link",
            include_str!("../../pqzh/ligero/tests/pool_ragequit_link.rs"),
        ),
    ];
    let mut v = Vec::new();
    for (stem, src) in files {
        for l in src
            .lines()
            .filter(|l| l.starts_with("fn cheat_") && l.ends_with("() {"))
        {
            let n = &l[3..l.find('(').unwrap()];
            v.push(format!("{stem}::{n}"));
        }
    }
    v
}

/// the `Cheat` variants (pool::hooks)
fn cheat_variants() -> Vec<String> {
    let src = include_str!("../../pqzh/ligero/src/pool/hooks.rs");
    let body = &src[src.find("pub enum Cheat {").unwrap()..];
    let body = &body[..body.find("\n}").unwrap()];
    body.lines()
        .filter_map(|l| l.trim().strip_suffix(','))
        .filter(|l| !l.starts_with("//"))
        .map(str::to_string)
        .collect()
}

/// PQP-0119's cheat rows (n2304-kmax4096 only), the generator's rows in order: each refused by the verifier with its stored proof (keccak256 its
/// row's); one row per `cheat_*` test of the relation tests (its first case), the withdraw tests' four key-chain cheats
/// two (`WITHDRAW` and `WITHDRAW-COMMIT`, as §15 names each; controller call on the rows' size), and every `Cheat`
/// variant of a production relation in a killing row (`PathSel` is Task 9's isolated gadget; `CarryM`'s only row,
/// `cheat_carry_5`, is the one refusal-only row, counted apart: Codex Y-7, controller call 212)
#[test]
fn cheats_refused() {
    let path = vectors().join(SET).join("cheat.json");
    if SET != "n2304-kmax4096" {
        assert!(!path.exists(), "cheat.json only at n2304-kmax4096");
        return;
    }
    let s = fs::read_to_string(path).unwrap();
    let rows: Vec<&str> = s.lines().filter(|l| l.contains("\"name\":")).collect();
    for r in &rows {
        let pf = stored_proof(r).expect("every cheat row carries its proof");
        assert_eq!(
            hex_of(&pqzh_ligero::merkle::keccak(&[&pf])),
            field(r, "proofKeccak")
        );
        let stmt = unhex(field(r, "stmt"));
        assert!(
            !pqz_ffi::pool::verify(num(r, "op") as u8, &stmt, &pf).unwrap(),
            "{} accepted",
            field(r, "name")
        );
    }
    let names: Vec<&str> = rows.iter().map(|r| field(r, "name")).collect();
    // the generator's rows (pqzh_ligero::pool::fixture::cheats) are the committed rows, in order
    let reg: Vec<String> = pqzh_ligero::pool::fixture::cheats::cheats()
        .into_iter()
        .map(|r| r.name)
        .collect();
    assert_eq!(reg, names, "cheat.json's rows are the generator's");
    // one row per cheat test, its first case; the withdraw tests' key chain once per relation (PUB, STEP_A)
    // and the auditor leg's two bindings at op 10 and op 11 (L0 review Codex E-13)
    let two = [
        "pool_withdraw::cheat_ak",
        "pool_withdraw::cheat_ivk",
        "pool_withdraw::cheat_addr",
        "pool_withdraw::cheat_nf_nk",
        "pool_hidden::cheat_shared_r",
        "pool_hidden::cheat_va_digits",
    ];
    // the two tests of the second auditor's copy have their rows in cheat-aud2.json (`aud2_cheats_refused`)
    let mut tests = cheat_tests();
    tests.retain(|t| !AUD2_CHEATS.contains(&t.as_str()));
    for t in &tests {
        let got = names
            .iter()
            .filter(|n| **n == t.as_str() || n.starts_with(&format!("{t}/")))
            .count();
        let want = if two.contains(&t.as_str()) { 2 } else { 1 };
        assert_eq!(got, want, "the rows of {t}");
    }
    // 67 -> 69: L0 review group 13; 69 -> 73: L0+L1 review Fable C-1's digit-16 tests (ops 10, 11, 12 HID, 14)
    assert_eq!(tests.len(), 73, "the cheat tests");
    // op 17's rows are cases of pool_tax.rs's tests by name (`<test>/<shape> <case>`), after the others
    let src = include_str!("../../pqzh/ligero/tests/pool_tax.rs");
    let tax: Vec<&&str> = names
        .iter()
        .filter(|n| n.starts_with("pool_tax::"))
        .collect();
    assert_eq!(tax.len(), 22);
    for n in tax {
        let t = n["pool_tax::".len()..].split('/').next().unwrap();
        assert!(src.contains(&format!("\nfn {t}() {{")), "{n}: no such test");
    }
    // 71 -> 73: cheat_change_limb, cheat_w_limb; 73 -> 75: the op-11 U1 rows; 75 -> 79: Fable C-1's four rows;
    // 79 -> 101: op 17's
    assert_eq!(rows.len(), 101);
    let only: Vec<&str> = rows
        .iter()
        .filter(|r| r.contains("\"refusalOnly\":true"))
        .map(|r| field(r, "name"))
        .collect();
    assert_eq!(
        only,
        ["pool_withdraw::cheat_carry_5"],
        "the refusal-only rows"
    );
    for c in cheat_variants() {
        let killing = rows.iter().any(|r| {
            r.contains("\"refusalOnly\":false") && r.contains(&format!("\"cheat\":\"{c}\""))
        });
        assert_eq!(
            killing,
            !["PathSel", "CarryM"].contains(&c.as_str()),
            "{c}: in a killing row"
        );
    }
    assert!(
        s.contains("\"counts\": {\"rows\":101,\"killing\":100,\"refusalOnly\":1}"),
        "the counts line"
    );
}

/// pool_hidden.rs's cheats on the second auditor's copy
const AUD2_CHEATS: [&str; 2] = [
    "pool_hidden::cheat_second_auditor_copy",
    "pool_hidden::cheat_e2c_norm",
];

/// `cheat-aud2.json` (n2304-kmax4096 only): the generator's rows in order, each refused by the verifier with its stored proof: C's copy
/// of another amount in every op and shape, under another `r` (ops 20, 21), at another window (op 22), its `e2` over the bound
/// once an op, and another amount with a view key
#[test]
fn aud2_cheats_refused() {
    let path = vectors().join(SET).join("cheat-aud2.json");
    if SET != "n2304-kmax4096" {
        assert!(!path.exists(), "cheat-aud2.json only at n2304-kmax4096");
        return;
    }
    let tests = cheat_tests();
    assert!(AUD2_CHEATS.iter().all(|t| tests.iter().any(|x| x == t)));
    let s = fs::read_to_string(path).unwrap();
    let rows: Vec<&str> = s.lines().filter(|l| l.contains("\"name\":")).collect();
    let names: Vec<&str> = rows.iter().map(|r| field(r, "name")).collect();
    let reg: Vec<String> = pqzh_ligero::pool::fixture::cheats::aud2_cheats()
        .into_iter()
        .map(|r| r.name)
        .collect();
    assert_eq!(reg, names, "cheat-aud2.json's rows are the generator's");
    let of = |case: &str| names.iter().filter(|n| n.ends_with(case)).count();
    assert_eq!(
        (of(": amount"), of(": r"), of(": window"), of(": e2 norm")),
        (10, 4, 5, 3)
    );
    assert_eq!(rows.len(), 22);
    for r in rows {
        let (stmt, pf) = (unhex(field(r, "stmt")), unhex(field(r, "proof")));
        assert_eq!(
            hex_of(&pqzh_ligero::merkle::keccak(&[&pf])),
            field(r, "proofKeccak")
        );
        assert!(
            !pqz_ffi::pool::verify(num(r, "op") as u8, &stmt, &pf).unwrap(),
            "{} accepted",
            field(r, "name")
        );
    }
}

/// PQP-0119 kind (a): every positive that stores its proof has the sixteen named byte mutations; each edited input is
/// the row's (length, SHA3-256) and refused by the pool verifier, its unedited input accepted (the positive control)
#[test]
fn negatives_refused() {
    use sha3::{Digest, Sha3_256};
    let s = fs::read_to_string(vectors().join(SET).join("negatives.json")).unwrap();
    let rows: Vec<&str> = s.lines().filter(|l| l.contains("\"edits\":")).collect();
    let stmts = stmt_rows();
    let positives: Vec<&String> = stmts
        .iter()
        .filter(|r| r.contains("\"proofFile\":"))
        .collect();
    // sixteen mutations per positive, and one named row per decoder rule its layout carries (L0 review Fable V-1,
    // Codex E-15; PQP-0052): the token word's leading bytes, a ragequit's idx, a coefficient, a salt word
    let want: usize = positives
        .iter()
        .map(|p| {
            let op = num(p, "op") as u8;
            let bound = if op == 17 { TAX_BOUND.len() } else { 0 };
            16 + bound + decoder_rules(op, &unhex(field(p, "stmt"))).len()
        })
        .sum();
    assert_eq!(rows.len(), want, "the mutations per positive");
    for p in &positives {
        let (op, st) = (num(p, "op") as u8, unhex(field(p, "stmt")));
        let tag = format!(
            "{} {} {}",
            field(p, "relation"),
            field(p, "flags"),
            field(p, "matrix")
        );
        for name in TAX_BOUND.iter().filter(|_| op == 17) {
            let name = format!("{tag}: {name}");
            let r = rows.iter().find(|r| field(r, "name") == name);
            let r = r.unwrap_or_else(|| panic!("no row {name:?}"));
            assert_eq!(field(r, "reason"), "verify", "{name}");
        }
        for (name, why) in decoder_rules(op, &st) {
            let r = rows
                .iter()
                .find(|r| field(r, "name") == format!("{tag}: {name}"))
                .unwrap_or_else(|| panic!("{tag}: no row {name:?}"));
            let (mut op2, mut st2, mut pf) = (op, st.clone(), Vec::new());
            apply_edits(r, &mut op2, &mut st2, &mut pf);
            assert_eq!(
                pqz_stmt::pool::decode_pool(op2, &st2).err(),
                Some(why),
                "{tag}: {name}"
            );
            assert_eq!(
                field(r, "reason"),
                format!("{why:?}").replace('"', ""),
                "{tag}: {name}"
            );
        }
    }
    let mut checked = std::collections::BTreeSet::new();
    for r in &rows {
        let key = (field(r, "relation"), field(r, "flags"), field(r, "matrix"));
        let pos = positives
            .iter()
            .find(|p| (field(p, "relation"), field(p, "flags"), field(p, "matrix")) == key)
            .expect("a positive with its proof");
        let (op0, st0, pf0) = (
            num(pos, "op") as u8,
            unhex(field(pos, "stmt")),
            stored_proof(pos).unwrap(),
        );
        if checked.insert(key) {
            assert!(
                pqz_ffi::pool::verify(op0, &st0, &pf0).unwrap(),
                "{key:?}: the positive control"
            );
        }
        let (mut op, mut st, mut pf) = (op0, st0, pf0);
        assert!(apply_edits(r, &mut op, &mut st, &mut pf) >= 1);
        let mut input = vec![op];
        input.extend((st.len() as u32).to_be_bytes());
        input.extend(&st);
        input.extend(&pf);
        assert_eq!(input.len(), num(r, "inputBytes"), "{}", field(r, "name"));
        assert_eq!(
            hex_of(&Sha3_256::digest(&input)),
            field(r, "inputSha3"),
            "{}",
            field(r, "name")
        );
        assert!(
            !pqz_ffi::pool::verify(op, &st, &pf).unwrap(),
            "{} accepted",
            field(r, "name")
        );
    }
    assert_eq!(checked.len(), positives.len());
}

/// PQP-0052's decoder rules a pool statement's layout carries, each with the named negative row's name and its reason
fn decoder_rules(op: u8, st: &[u8]) -> Vec<(&'static str, pqz_stmt::Reject)> {
    use pqz_stmt::pool::{from_op_tag, layout};
    use pqz_stmt::Reject;
    let (n, f) = from_op_tag(op, st[..32].try_into().unwrap()).unwrap();
    let names: Vec<&str> = layout(n, f).iter().map(|x| x.0).collect();
    let mut v = vec![("the token word's byte 0 = 1", Reject::Token)];
    if names.contains(&"idx") {
        v.push(("idx = 2^32", Reject::Index));
    }
    if names
        .iter()
        .any(|x| x.starts_with("pk_") || *x == "u" || *x == "u_l")
    {
        v.push(("the first coefficient = q", Reject::Coefficient));
    }
    if names.contains(&"salt") {
        v.push(("the salt's first word = q", Reject::NonCanonical));
    }
    if let Some((fee, _)) = n.tax_form() {
        v.push(("the untaxed pool id", Reject::Id));
        for (what, w) in [
            ("taxRateLo = 1,000,001", "taxRateLo"),
            ("taxRateHi = 1,000,001", "taxRateHi"),
            ("feeRateLo = 1,000,001", "feeRateLo"),
            ("taxFloor = 2^64", "taxFloor"),
            ("taxCap = 2^64", "taxCap"),
            ("minAmt = 2^64", "minAmt"),
            ("feeFloor = 2^64", "feeFloor"),
        ] {
            v.push((what, Reject::TaxWord(w)));
        }
        // a fee word left without its payee is met before the tag's leg is compared
        v.push(if fee {
            let why = Reject::MustBeZero("feeRateLo");
            ("no fee payee with a fee leg", why)
        } else {
            let why = Reject::TaxWord("feePayee");
            ("a fee payee without a fee leg", why)
        });
    }
    v
}

/// op 17's rows that decode and fail the proof: one bit of a bound word of the block
const TAX_BOUND: [&str; 6] = [
    "taxFloor + 1",
    "minAmt + 1",
    "another payee",
    "another tax account",
    "another payId",
    "another envHash",
];

/// a pretty-printed pqz vector row's `"stmt": "<hex>"` (no `0x`), the row `"form": "<form>"`
fn pqz_stmt_of(txt: &str, form: &str) -> Vec<u8> {
    let r = &txt[txt.find(&format!("\"form\": \"{form}\",")).unwrap()..];
    let at = r.find("\"stmt\": \"").unwrap() + 9;
    unhex(&format!("0x{}", &r[at..at + r[at..].find('"').unwrap()]))
}

/// step1.json (Task 20d, PQP-0020): op 1 per class, each parsing as op 1, with `to = POOL_SINK`, `chainUid` the pool
/// chain's, `pk_t = pk_pool` (derive.json's sink row digest) and `memoHash` typed.json's fold row 0; R_TX / R_TX0 equal
/// statement_transfer.json's rows in every other header word, pk_f, pk_a and T, their outputs re-encrypted; R_TXS is
/// R_TX's prefix under PQZL_SPLIT_ID at the split length; PQZH op 1 is R_TX under PQZH_ID
#[test]
fn step1_rows() {
    use pqz_stmt::{
        HEADER_BYTES as HB, H_CHAIN_UID, H_MEMO_HASH, H_TO, PK_BYTES as PK, PQZH_ID, PQZL_ID,
        PQZL_SPLIT_ID, V_BYTES,
    };
    use pqzh_ligero::merkle::keccak;
    let rd = |f: &str| fs::read_to_string(vectors().join(SET).join(f)).unwrap();
    // n2048-kmax1024's pqz files sit at pqz/ itself
    let pdir = vectors().join("../pqz");
    let pdir = if SET == "n2048-kmax1024" {
        pdir
    } else {
        pdir.join(SET)
    };
    let pqz = |f: &str| fs::read_to_string(pdir.join(f)).unwrap();
    let (s, typed, derive) = (rd("step1.json"), rd("typed.json"), rd("derive.json"));
    let fold = typed.lines().find(|l| l.contains("\"m1\":")).unwrap();
    let sink_key = derive
        .lines()
        .find(|l| {
            l.contains("\"keyKeccak\"")
                && l.contains(&format!("\"chainUid\":\"0x{}\"", "07".repeat(32)))
        })
        .unwrap();
    let (base, split) = (pqz("statement_transfer.json"), pqz("proof_pqzl_split.json"));
    let sink = keccak(&[b"scaas.pqz.pool.sink.v1"]);
    let w = |st: &[u8], i: usize| st[32 * i..32 * i + 32].to_vec();
    let mut st = Vec::new();
    for r in s.lines().filter(|l| l.contains("\"class\":")) {
        let x = unhex(field(r, "stmt"));
        assert_eq!(
            hex_of(&keccak(&[&x])),
            field(r, "stmtKeccak"),
            "{}",
            field(r, "class")
        );
        pqz_stmt::parse(1, &x).unwrap_or_else(|e| panic!("{}: {e:?}", field(r, "class")));
        assert_eq!(w(&x, H_TO), sink.to_vec());
        assert_eq!(w(&x, H_CHAIN_UID), [7u8; 32].to_vec());
        assert_eq!(hex_of(&w(&x, H_MEMO_HASH)), field(fold, "memoHash"));
        assert_eq!(
            hex_of(&keccak(&[&x[HB + PK..HB + 2 * PK]])),
            field(sink_key, "keyKeccak")
        );
        st.push((field(r, "class").to_string(), x));
    }
    let ids: Vec<(&str, Vec<u8>)> = st
        .iter()
        .map(|(c, x)| (c.as_str(), x[32..64].to_vec()))
        .collect();
    assert_eq!(
        ids,
        [
            ("R_TX", PQZL_ID),
            ("R_TX0", PQZL_ID),
            ("R_TXS", PQZL_SPLIT_ID),
            ("PQZH op 1", PQZH_ID)
        ]
        .map(|(c, i)| (c, i.to_vec()))
    );
    for (i, form) in [(0, "TRANSFER"), (1, "TRANSFER0")] {
        let (x, b) = (&st[i].1, pqz_stmt_of(&base, form));
        let pre = HB + if i == 0 { 4 } else { 3 } * PK + V_BYTES;
        assert_eq!(x.len(), b.len(), "{form}");
        // L0 review V-5 (PQP-0020): the fold's m1 is the base row's own memoHash word
        assert_eq!(
            field(fold, "m1"),
            hex_of(&w(&b, H_MEMO_HASH)),
            "{form}: the fold's m1"
        );
        for k in (0..20).filter(|k| ![H_TO, H_CHAIN_UID, H_MEMO_HASH].contains(k)) {
            assert_eq!(w(x, k), w(&b, k), "{form} word {k}");
        }
        assert_eq!(x[HB..HB + PK], b[HB..HB + PK], "{form} pk_f");
        assert_eq!(x[HB + 2 * PK..pre], b[HB + 2 * PK..pre], "{form} pk_a, T");
        assert_ne!(
            x[pre..],
            b[pre..],
            "{form}: the outputs re-encrypted to pk_pool"
        );
    }
    let (tx, txs, h) = (&st[0].1, &st[2].1, &st[3].1);
    let pre = HB + 4 * PK + V_BYTES;
    assert_eq!((&txs[..32], &txs[64..pre]), (&tx[..32], &tx[64..pre]));
    assert_eq!(txs.len(), pqz_stmt_of(&split, "TRANSFER-SPLIT").len());
    assert_eq!((&h[..32], &h[64..]), (&tx[..32], &tx[64..]));
}

/// L0 review group 10 (Codex C-5, V-3; PQP-0005, PQP-0119): every positive op-8 statement carries the chain's sink key
/// `pk_pool` (derive.json's sink row, notes.json's step-1 row) and the step-1 ciphertext `u`, `v_t` under it
#[test]
fn note_in_rows_use_the_sink_key() {
    use pqz_stmt::pool::{decode_pool, Body};
    use pqzh_ligero::merkle::keccak;
    let rd = |f: &str| fs::read_to_string(vectors().join(SET).join(f)).unwrap();
    let (stmts, notes) = (rd("stmts.json"), rd("notes.json"));
    let step1 = notes
        .lines()
        .find(|l| l.contains("\"kind\":\"step1\""))
        .unwrap();
    let kec = |k: &str| {
        let t = format!("\"{k}\":{{\"keccak\":\"");
        let at = step1.find(&t).unwrap() + t.len();
        step1[at..at + 66].to_string()
    };
    let kk = |c: &[u64]| {
        let b: Vec<u8> = c.iter().flat_map(|x| x.to_be_bytes()).collect();
        hex_of(&keccak(&[&b]))
    };
    let v = {
        let at = step1.find("\"v\":[").unwrap() + 5;
        let l = &step1[at..at + step1[at..].find(']').unwrap()];
        l.split(',')
            .map(|x| x.trim_matches('"').parse::<u64>().unwrap())
            .collect::<Vec<_>>()
    };
    let mut n = 0;
    for r in stmts
        .lines()
        .filter(|l| l.contains("\"relation\":\"NOTE-IN\""))
    {
        let tag = format!("{} {}", field(r, "flags"), field(r, "matrix"));
        let Body::NoteIn(b) = decode_pool(8, &unhex(field(r, "stmt"))).unwrap().body else {
            panic!("{tag}: not op 8")
        };
        assert_eq!(
            kk(&b.pk_pool),
            kec("pk"),
            "{tag}: pk_pool is not the sink key"
        );
        assert_eq!(
            (kk(&b.u), b.v_t.to_vec()),
            (kec("u"), v.clone()),
            "{tag}: not the step-1 ciphertext"
        );
        n += 1;
    }
    assert_eq!(n, 4, "every NOTE-IN variant under both matrices");
}

/// L0 review Fable X-1 (PQP-0008): every `C1` statement's salt words are typed.json's `bytes16 salt` reduced
/// (`be64(salt[0:8]) mod q`, `be64(salt[8:16]) mod q`), and the fixture's halves are above `q`, so a reader that
/// forgets the reduction fails
#[test]
fn c1_salt_words_are_reduced() {
    let rd = |f: &str| fs::read_to_string(vectors().join(SET).join(f)).unwrap();
    let (stmts, typed) = (rd("stmts.json"), rd("typed.json"));
    let mut n = 0;
    for r in stmts
        .lines()
        .filter(|l| l.contains("C1L") && l.contains("\"stmt\":"))
    {
        let (rel, fl, m) = (field(r, "relation"), field(r, "flags"), field(r, "matrix"));
        let (n0, f0) =
            pqz_stmt::pool::from_op_tag(num(r, "op") as u8, &bytes::<32>(field(r, "opTag")))
                .unwrap();
        let mut at = 0;
        let Some(off) = pqz_stmt::pool::layout(n0, f0)
            .iter()
            .find_map(|&(name, w)| {
                at += w;
                (name == "salt").then_some(at - w)
            })
        else {
            continue; // NOTE-IN's C1 carries no salt
        };
        let ctx = typed
            .lines()
            .find(|l| {
                l.contains(&format!(
                    "\"relation\":\"{rel}\",\"flags\":\"{fl}\",\"matrix\":\"{m}\""
                ))
            })
            .unwrap_or_else(|| panic!("{rel} {fl} {m}: no ctx row"));
        let salt = unhex(field(ctx, "salt"));
        let half = |i: usize| u64::from_be_bytes(salt[i..i + 8].try_into().unwrap());
        assert!(
            half(0) >= pqz_stmt::Q && half(8) >= pqz_stmt::Q,
            "{rel} {fl} {m}: a salt half below q"
        );
        let st = unhex(field(r, "stmt"));
        let word = |i: usize| u64::from_be_bytes(st[off + i..off + i + 8].try_into().unwrap());
        assert_eq!(
            [word(0), word(8)],
            [half(0) % pqz_stmt::Q, half(8) % pqz_stmt::Q],
            "{rel} {fl} {m}: the statement's salt words"
        );
        n += 1;
    }
    assert_eq!(
        n, 20,
        "the rows with a salt: WITHDRAW 4, WITHDRAW-COMMIT 4, WITHDRAW-HIDDEN 2, each matrix"
    );
}

/// forced.json (Task 15; L0 review Codex E-14, PQP-0052): WITHDRAW A1's circuit over WITHDRAW-COMMIT A0's opTag stops at
/// the target's proof length (the specified direction); the control, WITHDRAW-COMMIT A0's circuit over WITHDRAW A1's
/// opTag at the equal length, fits the target's bound and is refused by the circuit verification; per matrix
#[test]
fn forced_rows() {
    let s = fs::read_to_string(vectors().join(SET).join("forced.json")).unwrap();
    let rows: Vec<&str> = s.lines().filter(|l| l.contains("\"circuit\":")).collect();
    let mut seen = Vec::new();
    for r in &rows {
        let (op, st, pf) = (
            num(r, "op") as u8,
            unhex(field(r, "stmt")),
            unhex(field(r, "proof")),
        );
        let h = pqz_stmt::pool::decode_pool(op, &st)
            .expect("a canonical statement")
            .header;
        let max = pqz_ffi::pool::max_proof_len(op, &h.op_tag, &h.psid).unwrap();
        let reach = field(r, "reaches");
        assert_eq!(
            reach == "verify",
            pf.len() <= max,
            "{}: {} against {max}",
            field(r, "circuit"),
            pf.len()
        );
        assert!(
            !pqz_ffi::pool::verify(op, &st, &pf).unwrap(),
            "{} accepted",
            field(r, "circuit")
        );
        seen.push((field(r, "matrix"), field(r, "circuit"), reach));
    }
    seen.sort();
    let want = [
        ("mds", "WITHDRAW A1C0L0U0", "length"),
        ("mds", "WITHDRAW-COMMIT A0C0L0U0", "verify"),
    ];
    let want: Vec<_> = want
        .iter()
        .chain(&want.map(|(_, c, x)| ("p2", c, x)))
        .copied()
        .collect();
    assert_eq!(seen, want);
}

/// Op 13's fixture-independent rows, `<set>/merkle-op.json` (the Merkle hash plan, Task 4; PQP-0054 "Homes and gate",
/// PQP-0119 source 1; controller call 1). `merkle_op_rows` replays the committed file through the precompile's counted
/// entry; `merkle_op_coverage` and `path_sample_is_the_ruled_one` read the stage's **fresh** output, written into a
/// temp directory, so a generator mutant reaches them; `merkle_op_check` holds `--check merkle`. Mutants
/// `POOL_TASK=merkle-4`. UNAUDITED.
mod merkle_op {
    use super::{hex_of, run, text, Tmp};
    use crate::pool_common::{field, num, unhex, vectors};
    use pqz_stmt::SET;
    use pqzh_ligero::fq::{Fq, Q};
    use pqzh_ligero::merkle::keccak;
    use pqzh_ligero::pool::{compress, zeros, PoolMatrix, D8, DEPTH};
    use std::collections::BTreeMap;
    use std::fs;

    const FILE: &str = "merkle-op.json";
    const BOTH: [(&str, u8, PoolMatrix); 2] =
        [("mds", 0, PoolMatrix::Mds), ("p2", 1, PoolMatrix::P2)];
    const ZERO8: D8 = [Fq::ZERO; 8];
    /// the contract's scenarios (PQP-0007, PQP-0037), by name
    const SCENARIOS: [&str; 8] = [
        "stored-deposits-ascending",
        "stored-deposits-descending",
        "stored-exclusion",
        "frontier-exclusion-h0",
        "frontier-exclusion-h16",
        "frontier-exclusion-h31",
        "frontier-exclusions-consecutive",
        "frontier-exclusion-capacity",
    ];
    const CLASSES: [&str; 10] = [
        "append-seq",
        "path-sample",
        "append-carry",
        "append-terminal",
        "append-31",
        "path-terminal",
        "bound",
        "control",
        "refusal",
        "scenario",
    ];

    struct Row {
        matrix: String,
        class: String,
        name: String,
        input: Vec<u8>,
        status: usize,
        len: usize,
        output: Vec<u8>,
    }

    fn rows(t: &str) -> Vec<Row> {
        t.lines()
            .filter(|l| l.contains("\"class\":"))
            .map(|l| Row {
                matrix: field(l, "matrix").into(),
                class: field(l, "class").into(),
                name: field(l, "name").into(),
                input: unhex(field(l, "input")),
                status: num(l, "status"),
                len: num(l, "len"),
                output: unhex(field(l, "output")),
            })
            .collect()
    }

    fn row<'a>(rs: &'a [Row], mn: &str, name: &str) -> &'a Row {
        rs.iter()
            .find(|r| r.matrix == mn && r.name == name)
            .unwrap_or_else(|| panic!("{mn}: no row {name}"))
    }

    fn of<'a>(rs: &'a [Row], mn: &str, class: &str) -> Vec<&'a Row> {
        rs.iter()
            .filter(|r| r.matrix == mn && r.class == class)
            .collect()
    }

    /// the stage's fresh output, written into a temp copy of the set's inputs
    fn fresh(tag: &str) -> String {
        let t = Tmp::new(tag);
        let w = run(&["merkle", "--dir", t.dir()]);
        assert!(w.status.success(), "{}", text(&w));
        fs::read_to_string(t.0.join(SET).join(FILE)).unwrap()
    }

    /// the precompile's counted entry at a capacity of 2,048 bytes, the destination prefilled: status, count, bytes;
    /// the bytes past the count untouched
    fn answer(inp: &[u8]) -> (usize, usize, Vec<u8>) {
        let mut out = vec![0xa5u8; 2048];
        let mut n = usize::MAX;
        // SAFETY: `inp`, `out` and `n` are valid for the lengths passed
        let rc = unsafe {
            pqz_ffi::pqz_precompile_bytes(inp.as_ptr(), inp.len(), out.as_mut_ptr(), 2048, &mut n)
        };
        assert!(n <= 2048, "count {n}");
        assert!(
            out[n..].iter().all(|&b| b == 0xa5),
            "a byte past the count written"
        );
        out.truncate(n);
        (rc as usize, n, out)
    }

    fn enc(d: &D8) -> Vec<u8> {
        d.iter().flat_map(|w| w.0.to_be_bytes()).collect()
    }

    fn dec(b: &[u8]) -> D8 {
        std::array::from_fn(|i| Fq(u64::from_be_bytes(b[8 * i..8 * i + 8].try_into().unwrap())))
    }

    fn hx(d: &D8) -> String {
        hex_of(&enc(d))
    }

    fn header(mx: u8, mode: u8, idx: u32) -> Vec<u8> {
        let mut h = vec![13, mx, mode];
        h.extend([0u8; 25]);
        h.extend(idx.to_be_bytes());
        h
    }

    fn idx_of(inp: &[u8]) -> u32 {
        u32::from_be_bytes(inp[28..32].try_into().unwrap())
    }

    fn indices(rs: &[&Row]) -> Vec<u64> {
        rs.iter().map(|r| u64::from(idx_of(&r.input))).collect()
    }

    /// `APPEND`'s input: the leaf, then `front(i)` at each set bit `i` of `idx`, ascending
    fn append_in(mx: u8, idx: u32, leaf: &D8, front: impl Fn(usize) -> D8) -> Vec<u8> {
        let mut b = header(mx, 0, idx);
        b.extend(enc(leaf));
        for i in (0..DEPTH).filter(|i| (idx >> i) & 1 == 1) {
            b.extend(enc(&front(i)));
        }
        b
    }

    fn path_in(mx: u8, idx: u32, leaf: &D8, sib: &[D8; DEPTH]) -> Vec<u8> {
        let mut b = header(mx, 1, idx);
        b.extend(enc(leaf));
        sib.iter().for_each(|s| b.extend(enc(s)));
        b
    }

    /// a JSON list of one line, `"key":[a,b]`, its items unquoted
    fn list(line: &str, key: &str) -> Vec<String> {
        let k = format!("\"{key}\":[");
        let at = line.find(&k).unwrap_or_else(|| panic!("no list {key}")) + k.len();
        let s = &line[at..at + line[at..].find(']').unwrap()];
        if s.is_empty() {
            return vec![];
        }
        s.split(',')
            .map(|x| x.trim_matches('"').to_string())
            .collect()
    }

    fn nums(line: &str, key: &str) -> Vec<u64> {
        list(line, key).iter().map(|x| x.parse().unwrap()).collect()
    }

    fn digests(line: &str, key: &str) -> Vec<D8> {
        list(line, key).iter().map(|x| dec(&unhex(x))).collect()
    }

    /// a depth-32 tree by its chosen leaves, every other leaf `0^8`, by the reference compression
    struct Sparse {
        m: PoolMatrix,
        z: [D8; DEPTH + 1],
        leaves: BTreeMap<u64, D8>,
    }

    impl Sparse {
        fn node(&self, l: usize, i: u64) -> D8 {
            if self.leaves.range(i << l..(i + 1) << l).next().is_none() {
                return self.z[l];
            }
            if l == 0 {
                return self.leaves[&i];
            }
            compress(
                self.m,
                &self.node(l - 1, 2 * i),
                &self.node(l - 1, 2 * i + 1),
            )
        }
        fn leaf(&self, j: u64) -> D8 {
            self.leaves.get(&j).copied().unwrap_or(ZERO8)
        }
        fn siblings(&self, j: u64) -> [D8; DEPTH] {
            std::array::from_fn(|i| self.node(i, (j >> i) ^ 1))
        }
        fn root(&self) -> D8 {
            self.node(DEPTH, 0)
        }
    }

    /// a scenario's recorded calls, consumed in order against the derived inputs
    struct Replay<'a> {
        name: String,
        calls: Vec<String>,
        k: usize,
        rows: Vec<&'a Row>,
    }

    impl Replay<'_> {
        /// the derived sequence needs one more call: the scenario must record it
        fn need(&self) {
            assert!(
                self.k < self.calls.len(),
                "{}: ends before call {} ({} recorded)",
                self.name,
                self.k,
                self.calls.len()
            );
        }

        /// the next recorded call: its input the derived one, its answer the op's
        fn step(&mut self, inp: Vec<u8>) -> Vec<u8> {
            self.need();
            let n = &self.name;
            let r = self
                .rows
                .iter()
                .find(|r| r.name == self.calls[self.k])
                .unwrap_or_else(|| panic!("{n}: no row {}", self.calls[self.k]));
            assert_eq!(r.class, "scenario", "{n}: {}", r.name);
            assert!(
                r.input == inp,
                "{n}: call {} ({}) is not the derived input",
                self.k,
                r.name
            );
            let (rc, c, out) = answer(&inp);
            assert_eq!((rc, c), (r.status, r.len), "{n}: {}", r.name);
            assert!(
                out == r.output,
                "{n}: {}: the recorded answer is not the op's",
                r.name
            );
            self.k += 1;
            out
        }
    }

    /// one scenario (PQP-0007, PQP-0037): the call sequence derived from its kind over the tree rebuilt from its chosen
    /// leaves; every derived input equal to the recorded call's, every answer the op's and the tree's
    fn scenario(l: &str, mn: &str, mx: u8, m: PoolMatrix, rs: &[Row]) -> usize {
        let name = field(l, "name").to_string();
        let kind = field(l, "kind");
        let next = num(l, "next") as u64;
        let mut t = Sparse {
            m,
            z: zeros(m),
            leaves: nums(l, "leafIndex")
                .into_iter()
                .zip(digests(l, "leafValue"))
                .collect(),
        };
        assert!(
            t.leaves.keys().all(|&j| j < next),
            "{name}: a leaf at or past next"
        );
        let mut rp = Replay {
            name: name.clone(),
            calls: list(l, "calls"),
            k: 0,
            rows: of(rs, mn, "scenario"),
        };
        let hs: Vec<usize>;
        match kind {
            "stored-deposits" | "stored-exclusion" => {
                assert!(
                    !l.contains("\"repairH\"") && !l.contains("\"append\""),
                    "{name}: a stored-node scenario with a frontier repair or an APPEND"
                );
                let (js, lv) = if kind == "stored-deposits" {
                    (nums(l, "deposits"), digests(l, "depositLeaves"))
                } else {
                    let js = nums(l, "exclude");
                    let n = js.len();
                    (js, vec![ZERO8; n])
                };
                assert!(!js.is_empty(), "{name}: no write");
                for (j, lf) in js.iter().zip(&lv) {
                    let sib = t.siblings(*j);
                    let out = rp.step(path_in(mx, *j as u32, lf, &sib));
                    t.leaves.insert(*j, *lf);
                    for i in 0..DEPTH {
                        assert_eq!(
                            dec(&out[64 * i..]),
                            t.node(i + 1, j >> (i + 1)),
                            "{name}: level {}",
                            i + 1
                        );
                    }
                }
                hs = vec![];
                if kind == "stored-deposits" {
                    assert_eq!(js.len(), 2, "{name}: two adjacent writes");
                    let (a, b) = (js[0], js[1]);
                    assert!(
                        a.abs_diff(b) == 1 && a.min(b) % 2 == 0,
                        "{name}: {a}, {b} not adjacent"
                    );
                    let asc = name.ends_with("-ascending");
                    assert_eq!(a < b, asc, "{name}: the order its name says");
                }
            }
            "frontier-exclusion" => {
                let (ex, rh, rn) = (
                    nums(l, "exclude"),
                    list(l, "repairH"),
                    list(l, "repairNode"),
                );
                assert!(
                    !ex.is_empty() && rh.len() == ex.len() && rn.len() == ex.len(),
                    "{name}"
                );
                let mut got_h = vec![];
                for (e, &j) in ex.iter().enumerate() {
                    let sib = t.siblings(j);
                    let root = t.root();
                    let o1 = rp.step(path_in(mx, j as u32, &t.leaf(j), &sib));
                    assert_eq!(
                        dec(&o1[64 * 31..]),
                        root,
                        "{name}: the first PATH reproduces the old root"
                    );
                    let o2 = rp.step(path_in(mx, j as u32, &ZERO8, &sib));
                    t.leaves.insert(j, ZERO8);
                    assert_eq!(dec(&o2[64 * 31..]), t.root(), "{name}: the new root");
                    // the frontier repair (PQP-0037): h = floor(log2(N XOR j)), N not narrowed to 32 bits
                    let h = 63 - (next ^ j).leading_zeros() as usize;
                    let node = match h {
                        0 => Some(ZERO8),
                        1..=31 => Some(dec(&o2[64 * (h - 1)..])),
                        _ => None,
                    };
                    assert_eq!(rh[e], h.to_string(), "{name}: repair {e}");
                    assert_eq!(
                        rn[e],
                        node.map_or("none".into(), |d| hx(&d)),
                        "{name}: repair {e}"
                    );
                    if let Some(d) = node {
                        assert_eq!(d, t.node(h, j >> h), "{name}: the repaired entry");
                    }
                    got_h.push(h);
                }
                let ap = field(l, "append");
                if next < 1 << 32 {
                    // the APPEND after the repair: required before its recorded leaf is read
                    rp.need();
                    let leaf = dec(&unhex(ap));
                    let out = rp.step(append_in(mx, next as u32, &leaf, |i| {
                        t.node(i, (next >> i) - 1)
                    }));
                    t.leaves.insert(next, leaf);
                    assert_eq!(dec(&out), t.root(), "{name}: the APPEND after the repair");
                } else {
                    assert_eq!(ap, "none", "{name}: an APPEND at capacity");
                }
                hs = got_h;
            }
            k => panic!("{name}: unknown kind {k}"),
        }
        assert_eq!(
            rp.k,
            rp.calls.len(),
            "{name}: calls past the derived sequence"
        );
        assert_eq!(field(l, "root"), hx(&t.root()), "{name}: the final root");
        // what each name promises
        let want_kind = match name.as_str() {
            "stored-exclusion" => "stored-exclusion",
            x if x.starts_with("stored-deposits") => "stored-deposits",
            _ => "frontier-exclusion",
        };
        assert_eq!(kind, want_kind, "{name}");
        match name.as_str() {
            "frontier-exclusion-h0" => assert_eq!((next, &hs[..]), (1, &[0][..]), "{name}"),
            "frontier-exclusion-h16" => assert_eq!(hs, [16], "{name}"),
            "frontier-exclusion-h31" => assert_eq!(hs, [31], "{name}"),
            "frontier-exclusion-capacity" => {
                assert_eq!((next, &hs[..]), (1 << 32, &[32][..]), "{name}")
            }
            "frontier-exclusions-consecutive" => {
                assert!(
                    hs.len() >= 2 && hs[0] != hs[1],
                    "{name}: two exclusions in different subtrees: {hs:?}"
                )
            }
            _ => {}
        }
        rp.calls.len()
    }

    /// the refusal rows a control promises, by name: one change each (PQP-0054's refusals)
    fn negatives(mode: u8, c: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut v = vec![
            ("short".to_string(), c[..c.len() - 1].to_vec()),
            ("long".to_string(), [c, &[0]].concat()),
        ];
        if mode == 0 {
            v.push(("extra-node".into(), [c, &[0u8; 64]].concat()));
        }
        for (k, at, b) in [
            ("pad-first", 3, 1),
            ("pad-last", 27, 1),
            ("matrix-2", 1, 2),
            ("matrix-255", 1, 255),
            ("mode-2", 2, 2),
            ("mode-255", 2, 255),
        ] {
            let mut x = c.to_vec();
            x[at] = b;
            v.push((k.into(), x));
        }
        for (pos, off, lane) in [("leaf", 32, 0), ("first", 96, 3), ("last", c.len() - 64, 7)] {
            for (vn, w) in [("q", Q), ("max", u64::MAX)] {
                let mut x = c.to_vec();
                x[off + 8 * lane..off + 8 * lane + 8].copy_from_slice(&w.to_be_bytes());
                v.push((format!("{pos}-{vn}"), x));
            }
        }
        v
    }

    /// every row of the committed file through the counted entry: status, count and bytes equal the row's
    #[test]
    fn merkle_op_rows() {
        let t = fs::read_to_string(vectors().join(SET).join(FILE))
            .expect("merkle-op.json at a pool set");
        let rs = rows(&t);
        assert!(rs.len() > 2 * 1000, "{} rows", rs.len());
        for r in &rs {
            let (rc, n, out) = answer(&r.input);
            assert_eq!((rc, n), (r.status, r.len), "{} {}", r.matrix, r.name);
            assert!(
                out == r.output,
                "{} {}: the answer differs",
                r.matrix,
                r.name
            );
        }
    }

    /// `--check merkle`: a missing file is `MISSING merkle-op.json`; the fresh file passes, the committed one too; one
    /// changed byte of a row's output is `merkle-op.json differs`; a changed hash row file `STALE_INPUT hash-mds.json`
    #[test]
    fn merkle_op_check() {
        let t = Tmp::new("merkle-check");
        let check = || run(&["--check", "merkle", "--dir", t.dir()]);
        let miss = check();
        assert_eq!(miss.status.code(), Some(1), "{}", text(&miss));
        assert!(
            text(&miss).contains("MISSING merkle-op.json"),
            "{}",
            text(&miss)
        );
        assert!(run(&["merkle", "--dir", t.dir()]).status.success());
        let ok = check();
        assert!(ok.status.success(), "the positive control: {}", text(&ok));
        let committed = run(&["--check", "merkle"]);
        assert!(committed.status.success(), "{}", text(&committed));
        let p = t.0.join(SET).join(FILE);
        let s = fs::read_to_string(&p).unwrap();
        let at = s.find("\"output\":\"0x").unwrap() + 12;
        let flipped = if s.as_bytes()[at] == b'1' { '2' } else { '1' };
        fs::write(&p, format!("{}{flipped}{}", &s[..at], &s[at + 1..])).unwrap();
        let bad = check();
        assert_eq!(bad.status.code(), Some(1), "{}", text(&bad));
        assert!(
            text(&bad).contains("merkle-op.json differs"),
            "{}",
            text(&bad)
        );
        fs::write(&p, s).unwrap();
        assert!(check().status.success());
        let hp = t.0.join(SET).join("hash-mds.json");
        let mut hb = fs::read(&hp).unwrap();
        hb.push(b'\n');
        fs::write(&hp, hb).unwrap();
        let stale = check();
        assert_eq!(stale.status.code(), Some(1), "{}", text(&stale));
        assert!(
            text(&stale).contains("STALE_INPUT hash-mds.json"),
            "{}",
            text(&stale)
        );
    }

    /// the stage's fresh output holds each row class of PQP-0054 for both matrices, and what each name promises, read
    /// from the inputs; each scenario's calls are the ones derived from its kind
    #[test]
    fn merkle_op_coverage() {
        let t = fresh("merkle-cov");
        let rs = rows(&t);
        let scs: Vec<&str> = t.lines().filter(|l| l.contains("\"kind\":")).collect();
        let top = [Fq(Q - 1); 8];
        for (mn, mx, m) in BOTH {
            let z = zeros(m);
            for c in CLASSES {
                assert!(!of(&rs, mn, c).is_empty(), "{mn}: no row of class {c}");
            }
            // an empty tree's first 1,000 inserts, each index once and in order
            let seq = of(&rs, mn, "append-seq");
            assert_eq!(
                indices(&seq),
                (0..1000).collect::<Vec<u64>>(),
                "{mn}: the empty tree's inserts"
            );
            assert!(
                seq.iter()
                    .all(|r| r.input[2] == 0 && r.len == 128 && r.status == 0),
                "{mn}"
            );
            // the carry across 2^20, the last three indices, the first write of level 31
            let carry = of(&rs, mn, "append-carry");
            assert_eq!(
                indices(&carry),
                ((1 << 20) - 5..(1 << 20) + 5).collect::<Vec<u64>>(),
                "{mn}: the carry"
            );
            let term = of(&rs, mn, "append-terminal");
            assert_eq!(
                indices(&term),
                ((1u64 << 32) - 3..1 << 32).collect::<Vec<u64>>(),
                "{mn}: the terminal"
            );
            assert_eq!(
                term.iter().map(|r| r.len).collect::<Vec<_>>(),
                [128, 128, 64],
                "{mn}"
            );
            assert!(
                term[0].input[96..]
                    == (0..DEPTH)
                        .filter(|&i| i != 1)
                        .flat_map(|i| enc(&z[i]))
                        .collect::<Vec<u8>>(),
                "{mn}: the terminal sequence starts on the sparse tree (every earlier leaf 0^8)"
            );
            let a31 = of(&rs, mn, "append-31");
            assert_eq!(a31.len(), 1, "{mn}");
            assert_eq!(
                (a31[0].input[2], idx_of(&a31[0].input), a31[0].len),
                (0, (1 << 31) - 1, 128),
                "{mn}"
            );
            // the terminal PATH: at 2^32 - 1, the root the last terminal APPEND's
            let pt = of(&rs, mn, "path-terminal");
            assert_eq!(pt.len(), 1, "{mn}");
            assert_eq!(
                (pt[0].input[2], idx_of(&pt[0].input), pt[0].len),
                (1, u32::MAX, 2048),
                "{mn}"
            );
            assert!(
                pt[0].output[64 * 31..] == term[2].output[..64],
                "{mn}: the terminal PATH's root"
            );
            // the all-(q - 1) positives at index 1 (PQP-0054's lane values)
            let ba = row(&rs, mn, "bound-append");
            assert!(
                ba.input == append_in(mx, 1, &top, |_| top),
                "{mn}: bound-append's input"
            );
            let mut sib = [ZERO8; DEPTH];
            sib[0] = top;
            let bp = row(&rs, mn, "bound-path");
            assert!(
                bp.input == path_in(mx, 1, &top, &sib),
                "{mn}: bound-path's input"
            );
            assert_eq!((ba.len, bp.len), (128, 2048), "{mn}");
            assert_eq!(of(&rs, mn, "bound").len(), 2, "{mn}");
            // one negative per refusal and mode, each beside its positive control
            let mut nneg = 0;
            for (mode, mo, full) in [("append", 0u8, 128usize), ("path", 1, 2048)] {
                let c = row(&rs, mn, &format!("neg-{mode}-control"));
                assert_eq!(
                    (c.input[2], idx_of(&c.input), c.len),
                    (mo, 0b1011, full),
                    "{mn}: {}",
                    c.name
                );
                for (k, want) in negatives(mo, &c.input) {
                    let r = row(&rs, mn, &format!("neg-{mode}-{k}"));
                    assert_eq!(r.class, "refusal", "{mn}: {}", r.name);
                    assert!(
                        r.input == want,
                        "{mn}: {} is not its one change of the control",
                        r.name
                    );
                    assert_eq!((r.status, r.len), (0, 32), "{mn}: {}", r.name);
                    assert!(
                        r.output == [0u8; 32],
                        "{mn}: {}: a refusal is the zero word",
                        r.name
                    );
                    nneg += 1;
                }
            }
            assert_eq!(
                of(&rs, mn, "refusal").len(),
                nneg,
                "{mn}: a refusal row no control names"
            );
            // the contract's scenarios
            let mut ncalls = 0;
            for name in SCENARIOS {
                let l = scs
                    .iter()
                    .find(|l| field(l, "matrix") == mn && field(l, "name") == name)
                    .unwrap_or_else(|| panic!("{mn}: no scenario {name}"));
                ncalls += scenario(l, mn, mx, m, &rs);
            }
            assert_eq!(
                scs.iter().filter(|l| field(l, "matrix") == mn).count(),
                SCENARIOS.len(),
                "{mn}: a scenario of no required name"
            );
            assert_eq!(
                of(&rs, mn, "scenario").len(),
                ncalls,
                "{mn}: a scenario row no scenario calls"
            );
        }
    }

    /// the 32 `PATH` rows over the 1,000-leaf tree: per matrix, the indices of their headers distinct and exactly the
    /// ruled sample (PQP-0054, owner 2026-12-08), the 12 drawn by the rule from the file's seed; each root the one the
    /// 1,000th `APPEND` returned
    #[test]
    fn path_sample_is_the_ruled_one() {
        let t = fresh("merkle-sample");
        let rs = rows(&t);
        let seed = unhex(field(&t, "seed"));
        let mut want: Vec<u32> = vec![0, 999];
        for k in 1..=9 {
            want.extend([(1 << k) - 1, 1 << k]);
        }
        let mut ctr = 0u32;
        while want.len() < 32 {
            let d = keccak(&[&seed, &ctr.to_be_bytes()]);
            let i = u32::from_be_bytes(d[..4].try_into().unwrap()) % 1000;
            if !want.contains(&i) {
                want.push(i);
            }
            ctr += 1;
        }
        want.sort_unstable();
        for (mn, _, _) in BOTH {
            let ps = of(&rs, mn, "path-sample");
            assert_eq!(ps.len(), 32, "{mn}");
            let mut got: Vec<u32> = ps.iter().map(|r| idx_of(&r.input)).collect();
            got.sort_unstable();
            let n = got.len();
            got.dedup();
            assert_eq!(got.len(), n, "{mn}: a sampled index twice");
            assert_eq!(got, want, "{mn}: the sample");
            let root = &row(&rs, mn, "append-seq-999").output[..64];
            for r in ps {
                assert_eq!((r.input[2], r.len), (1, 2048), "{mn}: {}", r.name);
                assert!(
                    &r.output[64 * 31..] == root,
                    "{mn}: {}: not the 1,000-leaf tree's root",
                    r.name
                );
            }
        }
    }
}

/// The Merkle hash plan's Task 6 (PQP-0027 "The output ciphertext's wire form", PQP-0029): the link's `u` and `v`,
/// packed by pqz-core's own packer (`opening::pack`, the stored form the PQZ token's blob uses) from the LINK fixture's
/// coefficients, are the per-set pinned fields (length and sha256; the same values clientkeys' `poolPack` and
/// pqz_kat.py's `pack_stored` give), and `linkHash = keccak256(abi.encode(PqzPoolLink { bytes u; bytes v; }))` over them
/// is the pinned value, which typed.json's LINK row carries
#[test]
fn link_fields_packed_by_opening_pack() {
    use pqz_stmt::pool::{Body, Flags, PoolName};
    use pqzh_ligero::pool::{fixture::honest, PoolMatrix};
    use sha2::{Digest, Sha256};
    // (u: length, sha256), (v: length, sha256), linkHash
    let (pu, pv, plh): ((usize, &str), (usize, &str), &str) = match SET {
        "n2048-kmax1024" => (
            (
                10752,
                "5e5da1529777f67a9353c09f1b6da83fc55ec72afd3104cda60a3de84c990fe4",
            ),
            (
                84,
                "3ed84deff9e8c0cdb5423258408b58b6502fe0e631d91922692fa78edca186d7",
            ),
            "0xc9490a10faf2bb41a723bc10b18fbaf157633d4e5ebbf537a327321f442615b2",
        ),
        "n2304-kmax4096" => (
            (
                13248,
                "27e213b7194b05871f2fdfc90e745960ba2d8c6ef0e9a577fc2b21bab5bd9fd1",
            ),
            (
                92,
                "04a0cdf9f3fa225448d87e0d06af452c56f9f8f96894cf0fa790ad4ea55b4fa9",
            ),
            "0x0d9e1e5fda82a7e8b231751653bcae711ce0e25b2917ce501a875a27035af938",
        ),
        "n2560-kmax16384" => (
            (
                16000,
                "d769505993575b25a7947a71cd713e25da876db10b7cda854137244d490f3a8d",
            ),
            (
                100,
                "3dc175d1dfd41e03b8ce1a13a7c2620a6c74372d2ce0febe46f35c5d22a7c5f1",
            ),
            "0x8c2fd8b3ddb2c8eb684b5eb984c91db2789be016dbd99b052837a3879ae09ba9",
        ),
        s => panic!("no pinned link fields for {s}"),
    };
    let hex = |b: &[u8]| -> String { b.iter().map(|x| format!("{x:02x}")).collect() };
    let be = |w: &[u64]| -> Vec<u8> { w.iter().flat_map(|e| e.to_be_bytes()).collect() };
    let word = |n: usize| -> Vec<u8> {
        let mut w = vec![0u8; 32];
        w[24..].copy_from_slice(&(n as u64).to_be_bytes());
        w
    };
    let abi = |b: &[u8]| -> Vec<u8> {
        [word(b.len()), b.to_vec(), vec![0; (32 - b.len() % 32) % 32]].concat()
    };
    let flags = Flags {
        a: false,
        c: false,
        l: false,
        u: false,
    };
    for m in [PoolMatrix::Mds, PoolMatrix::P2] {
        let fx = honest(PoolName::Link, flags, m);
        let Body::Link(l) = &fx.stmt.body else {
            panic!("the LINK fixture's body")
        };
        let u = pqz_ffi::opening::pack(&be(&l.u_l));
        let v = pqz_ffi::opening::pack(&be(&l.v_l));
        assert_eq!(
            (u.len(), hex(&Sha256::digest(&u))),
            (pu.0, pu.1.to_string()),
            "{m:?}: the packed u"
        );
        assert_eq!(
            (v.len(), hex(&Sha256::digest(&v))),
            (pv.0, pv.1.to_string()),
            "{m:?}: the packed v"
        );
        let (au, av) = (abi(&u), abi(&v));
        let enc = [word(32), word(64), word(64 + au.len()), au, av].concat();
        let lh = format!("0x{}", hex(&pqzh_ligero::merkle::keccak(&[&enc])));
        assert_eq!(lh, plh, "{m:?}: linkHash over the packed fields");
    }
    // typed.json's LINK rows carry it (clientkeys' stage typed)
    let typed = fs::read_to_string(vectors().join(SET).join("typed.json")).unwrap();
    let n = typed.matches(&format!("\"linkHash\":\"{plh}\"")).count();
    assert!(n > 0, "typed.json carries the pinned linkHash");
    assert_eq!(
        typed.matches("\"linkHash\":").count(),
        n,
        "every linkHash of typed.json is the pinned one"
    );
}
