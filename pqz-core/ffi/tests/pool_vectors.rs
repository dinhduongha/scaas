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
    let c = run(&["--check", "notes", "--dir", t.dir()]);
    assert!(c.status.success(), "{}", text(&c));
    let committed = run(&["--check", "notes"]);
    assert!(committed.status.success(), "{}", text(&committed));
}

/// L0 review V-6 / Fable V-4 (PQP-119, controller call 5): a full `--check` reads every stage, so a directory without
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

/// stmts.json's rows, one JSON object per line
fn stmt_rows() -> Vec<String> {
    let s = fs::read_to_string(vectors().join(SET).join("stmts.json")).unwrap();
    s.lines()
        .filter(|l| l.contains("\"relation\":"))
        .map(str::to_string)
        .collect()
}

fn num(line: &str, key: &str) -> usize {
    let k = format!("\"{key}\":");
    let at = line.find(&k).unwrap() + k.len();
    let end = line[at..].find([',', '}']).unwrap();
    line[at..at + end].parse().unwrap()
}

fn unhex(h: &str) -> Vec<u8> {
    let h = h.strip_prefix("0x").unwrap();
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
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

/// `--check` regenerates every statement, every hash-only row and every stored proof byte for byte
#[test]
fn proofs_check() {
    let c = run(&["--check"]);
    assert!(c.status.success(), "{}", text(&c));
    assert!(text(&c).contains("stmts.json"), "{}", text(&c));
}

/// PQP-53's shared lengths: every `(op, stmtLen)` that two variants share (the ragequit's C0 / C1, NOTE-IN's C0 / C1,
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
    use pqz_stmt::pool::{stmt_len, OP_TAGS};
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
    ];
    for (m, mname) in [(PoolMatrix::Mds, "mds"), (PoolMatrix::P2, "p2")] {
        for (op, want) in plan {
            let cost = |n, f| {
                let b = rel::build(&rel::zero_stmt(n, f, m), None, p.ell).unwrap();
                (stmt_len(n, f), b.m(), b.triples.len() + b.lin.len())
            };
            let (n, f) = OP_TAGS
                .iter()
                .copied()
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

/// PQP-119's cheat rows (n2304-kmax4096 only), the generator's rows in order: each refused by the verifier with its stored proof (keccak256 its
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
    let tests = cheat_tests();
    for t in &tests {
        let got = names
            .iter()
            .filter(|n| **n == t.as_str() || n.starts_with(&format!("{t}/")))
            .count();
        let want = if two.contains(&t.as_str()) { 2 } else { 1 };
        assert_eq!(got, want, "the rows of {t}");
    }
    assert_eq!(tests.len(), 69, "the cheat tests"); // 67 -> 69: L0 review group 13
    assert_eq!(rows.len(), 75); // 71 -> 73: cheat_change_limb, cheat_w_limb; 73 -> 75: the op-11 U1 rows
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
        s.contains("\"counts\": {\"rows\":75,\"killing\":74,\"refusalOnly\":1}"),
        "the counts line"
    );
}

/// one row's edits applied in order (negative.json's vocabulary: op, stmt_set, stmt_resize, stmt_flip, proof_resize,
/// proof_flip)
fn apply_edits(row: &str, op: &mut u8, st: &mut Vec<u8>, pf: &mut Vec<u8>) -> usize {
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

/// PQP-119 kind (a): every positive that stores its proof has the sixteen named byte mutations; each edited input is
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
    // Codex E-15; PQP-52): the token word's leading bytes, a ragequit's idx, a coefficient, a salt word
    let want: usize = positives
        .iter()
        .map(|p| 16 + decoder_rules(num(p, "op") as u8, &unhex(field(p, "stmt"))).len())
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
            assert_eq!(field(r, "reason"), format!("{why:?}"), "{tag}: {name}");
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

/// PQP-52's decoder rules a pool statement's layout carries, each with the named negative row's name and its reason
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
    v
}

/// a pretty-printed pqz vector row's `"stmt": "<hex>"` (no `0x`), the row `"form": "<form>"`
fn pqz_stmt_of(txt: &str, form: &str) -> Vec<u8> {
    let r = &txt[txt.find(&format!("\"form\": \"{form}\",")).unwrap()..];
    let at = r.find("\"stmt\": \"").unwrap() + 9;
    unhex(&format!("0x{}", &r[at..at + r[at..].find('"').unwrap()]))
}

/// step1.json (Task 20d, PQP-20): op 1 per class, each parsing as op 1, with `to = POOL_SINK`, `chainUid` the pool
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
        // L0 review V-5 (PQP-20): the fold's m1 is the base row's own memoHash word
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

/// L0 review group 10 (Codex C-5, V-3; PQP-5, PQP-119): every positive op-8 statement carries the chain's sink key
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

/// L0 review Fable X-1 (PQP-8): every `C1` statement's salt words are typed.json's `bytes16 salt` reduced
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

/// forced.json (Task 15; L0 review Codex E-14, PQP-52): WITHDRAW A1's circuit over WITHDRAW-COMMIT A0's opTag stops at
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
