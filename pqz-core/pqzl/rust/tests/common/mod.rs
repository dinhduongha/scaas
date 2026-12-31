//! Shared by tests/vectors.rs and tests/oracle_verify.rs: the frozen vectors (smartcontracts/vectors/pqz) as
//! (op, statement, proof) triples, and negative.json's inputs (pqz_kat.py's `apply_edits`).
#![allow(dead_code)]
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;

pub const PQZL_ID: [u8; 32] = pqzl::PROOF_SYSTEM_ID;

/// set.json's `core_only` (gen_set.py, from set.toml): a core_only set has no vectors, every other set has them
pub fn core_only() -> bool {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../params/sets")
        .join(pqzl::SET)
        .join("set.json");
    let j: Value = serde_json::from_str(
        &std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display())),
    )
    .unwrap();
    j["core_only"]
        .as_bool()
        .unwrap_or_else(|| panic!("{}: no boolean core_only", p.display()))
}

/// the committed vectors of this build's parameter set (owner 2026-10-21, one set per build): the frozen v3 set
/// n2048-kmax1024 at smartcontracts/vectors/pqz (what the contracts read until plan 5h Task 8d), any other set under
/// smartcontracts/vectors/pqz/<set>/; None for a core_only set. Decided by set.json, not by a missing file (8b review
/// m4): a set that is not core_only and has no proof_pqzl.json panics, so moved vectors cannot turn tests into skips.
pub fn vectors_dir() -> Option<PathBuf> {
    if core_only() {
        return None;
    }
    let base =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../smartcontracts/vectors/pqz");
    let d = if pqzl::SET == "n2048-kmax1024" {
        base
    } else {
        base.join(pqzl::SET)
    };
    assert!(
        d.join("proof_pqzl.json").is_file(),
        "set {} is not core_only (set.json) but {} has no proof_pqzl.json",
        pqzl::SET,
        d.display()
    );
    Some(d)
}

pub fn json(file: &str) -> Value {
    let p = vectors_dir()
        .unwrap_or_else(|| {
            panic!(
                "no vectors of set {} (smartcontracts/vectors/pqz/{0}/)",
                pqzl::SET
            )
        })
        .join(file);
    serde_json::from_str(
        &std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display())),
    )
    .unwrap()
}

pub fn hex(s: &Value) -> Vec<u8> {
    let s = s.as_str().expect("hex string").as_bytes();
    s.chunks(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).expect("hex"))
        .collect()
}

/// pqz_kat.py `with_id`: the statement under the PQZL proofSystemId
pub fn with_id(mut s: Vec<u8>) -> Vec<u8> {
    s[32..64].copy_from_slice(&PQZL_ID);
    s
}

/// pqz_kat.py OP_BYTE (forms; an R_TXM case name has op 7)
pub fn op_of(form: &str) -> u8 {
    match form.trim_end_matches('0') {
        "TRANSFER" | "TRANSFER-SPLIT" => 1,
        "BURN" | "REFRESH" => 2,
        "REGISTER" => 3,
        "DISCLOSE-SENDER" => 4,
        "DISCLOSE-RECEIVER" | "DISCLOSE-AUDITOR" => 5,
        _ => 7,
    }
}

/// every relation code of the core's own table (without the bench builds' R_TXM M = 16), so that the next relation is missed by
/// each test that asks for a row of every code
#[cfg(any(feature = "test-hooks", feature = "c-oracle"))]
pub fn codes() -> Vec<u8> {
    (0..=u8::MAX)
        .filter(|&c| pqzl::testkit::proof_c_field(c).is_some())
        .filter(|c| ![0x74, 0x7c].contains(c))
        .collect()
}

/// one honest row per relation code ([`codes`], all of them), the first of each
#[cfg(any(feature = "test-hooks", feature = "c-oracle"))]
pub fn per_code() -> Vec<Row> {
    let mut out: Vec<Row> = Vec::new();
    for r in pqzl_rows() {
        if !out.iter().any(|x| x.code == r.code) {
            out.push(r);
        }
    }
    let mut got: Vec<u8> = out.iter().map(|r| r.code).collect();
    got.sort();
    assert_eq!(got, codes(), "a row of every relation code");
    out
}

/// the proof cap of relation `code`'s statements: ops 18 and 19 have their own
pub fn max_proof_of(code: u8) -> usize {
    if pqzl::AUD2_FORMS.iter().any(|f| f.code == code) {
        pqzl::MAX_PROOF_AUD2
    } else {
        pqzl::MAX_PROOF
    }
}

/// `ctx` started again before every 100th input `i`: it keeps the keys of every relation it saw, over a gigabyte for all 40
pub fn renew(ctx: &mut pqzl::Ctx, i: usize) {
    if i % 100 == 0 {
        *ctx = pqzl::Ctx::new();
    }
}

/// the C core's arena for the largest of `rows` and no more: the core keeps the tables of every relation it ran until the arena
/// is full, and at n2048-kmax1024 the default one does not hold the largest form of op 18
#[cfg(feature = "c-oracle")]
pub fn c_arena_for(rows: &[Row]) {
    static SET: std::sync::Once = std::sync::Once::new(); // the tests of one binary share the core
    SET.call_once(|| {
        let need = rows
            .iter()
            .map(|r| pqzl::c_oracle::c_prove_arena(r.op, &r.stmt));
        pqzl::c_oracle::c_arena(need.max().expect("rows").next_multiple_of(16));
    });
}

/// the relation code of a form / R_TXM case (pqz_int.h)
pub fn rel_code(form: &str, case: Option<&str>) -> u8 {
    match form {
        "TRANSFER0" => 0x81,
        "TRANSFER-SPLIT" => 0x41,
        "TRANSFER-SPLIT0" => 0xc1,
        "TRANSFER-MULTI" => {
            let mut it = case.expect("R_TXM case")[1..].split('-');
            let m: u8 = it.next().unwrap().parse().unwrap();
            0x70 | ((it.next() == Some("on")) as u8) << 3 | m.trailing_zeros() as u8
        }
        f => op_of(f),
    }
}

/// statements by form (statement_*.json) and by R_TXM case, under the PQZL id
pub fn statements() -> HashMap<String, Vec<u8>> {
    let mut m = HashMap::new();
    for f in [
        "statement_transfer.json",
        "statement_burn.json",
        "statement_refresh.json",
        "statement_register.json",
        "statement_disclose.json",
        "statement_transfer_multi.json",
    ] {
        let j = json(f);
        // the op 7 disclosures (R0-1: statement_transfer_multi.json `disclosures`) by case, as the R_TXM rows
        for r in j["rows"].as_array().unwrap().iter().chain(
            j.get("disclosures")
                .and_then(Value::as_array)
                .into_iter()
                .flatten(),
        ) {
            let key = r
                .get("case")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r["form"].as_str().unwrap());
            let mut st = with_id(hex(&r["stmt"]));
            if key.starts_with("TRANSFER-SPLIT") {
                st[32..64].copy_from_slice(&pqzl::PROOF_SYSTEM_SPLIT_ID); // R_TXS / R_TXS0 (K3-0004)
            }
            m.insert(key.to_string(), st);
        }
    }
    m
}

/// one honest PQZL proof
pub struct Row {
    pub name: String,
    pub op: u8,
    pub code: u8,
    pub stmt: Vec<u8>,
    pub proof: Vec<u8>,
    /// the prover's inputs of the row
    pub wit: Vec<u8>,
    pub rnd32: [u8; 32],
}

/// every PQZL row of proof_pqzl.json (24) and fee0.json (4), then of proof_pqzl_split.json (R_TXS, R_TXS0), proof_pqzl_tax.json
/// (op 16's eight forms) and proof_pqzl_aud2.json (the 18 forms of ops 18 and 19, four disclosures); for a set without
/// vectors, one honest row per bench relation (pqzl::bench, the relations of pqz_bench.c), proved by the C core (feature
/// c-oracle) with a fixed rnd32: the Rust prover must give the same bytes
pub fn pqzl_rows() -> Vec<Row> {
    if vectors_dir().is_none() {
        return bench_rows();
    }
    let st = statements();
    let mut out = Vec::new();
    for r in json("proof_pqzl.json")["rows"].as_array().unwrap() {
        let form = r["form"].as_str().unwrap();
        let case = r.get("case").and_then(Value::as_str);
        let key = case.unwrap_or(form);
        out.push(Row {
            name: key.to_string(),
            op: r["op"].as_u64().unwrap() as u8,
            code: rel_code(form, case),
            stmt: st[key].clone(),
            proof: hex(&r["proof"]),
            wit: hex(&r["wit"]),
            rnd32: hex(&r["rnd32"]).try_into().unwrap(),
        });
    }
    for r in json("fee0.json")["rows"].as_array().unwrap() {
        let form = r["form"].as_str().unwrap();
        out.push(Row {
            name: format!("fee0 {form}"),
            op: r["op"].as_u64().unwrap() as u8,
            code: rel_code(form, None),
            stmt: with_id(hex(&r["stmt"])),
            proof: hex(&r["pqzl"]["proof"]),
            wit: hex(&r["wit"]),
            rnd32: hex(&r["rnd32"]).try_into().unwrap(),
        });
    }
    // these files hold the statement under its own id
    let (split, tax, aud2) = (
        json("proof_pqzl_split.json"),
        json("proof_pqzl_tax.json"),
        json("proof_pqzl_aud2.json"),
    );
    for (rows, disclosure) in [
        (&split["rows"], false),
        (&tax["rows"], false),
        (&aud2["rows"], false),
        (&aud2["disclosures"], true),
    ] {
        for r in rows.as_array().unwrap() {
            let name = r.get("case").unwrap_or(&r["form"]).as_str().unwrap();
            let op = r["op"].as_u64().unwrap() as u8;
            out.push(Row {
                name: name.to_string(),
                op,
                code: if disclosure { op } else { own_code(name) },
                stmt: hex(&r["stmt"]),
                proof: hex(&r["proof"]),
                wit: hex(&r["wit"]),
                rnd32: hex(&r["rnd32"]).try_into().unwrap(),
            });
        }
    }
    out
}

/// the relation code of a row of proof_pqzl_split.json, proof_pqzl_tax.json (`S.F.A.`, gen_set.py's 0x10 | SFA) or
/// proof_pqzl_aud2.json (the set's table)
fn own_code(name: &str) -> u8 {
    if let Some(f) = pqzl::AUD2_FORMS.iter().find(|f| f.name == name) {
        return f.code;
    }
    if name.starts_with("TRANSFER-SPLIT") {
        return rel_code(name, None);
    }
    let b = name.as_bytes();
    assert_eq!((b[0], b[2], b[4]), (b'S', b'F', b'A'), "{name}");
    0x10 | (b[1] - b'0') << 2 | (b[3] - b'0') << 1 | (b[5] - b'0')
}

#[cfg(all(feature = "bench", feature = "c-oracle"))]
fn bench_rows() -> Vec<Row> {
    let b = pqzl::bench::Bench::new().expect("bench setup");
    (0..pqzl::bench::NREL)
        .map(|rel| {
            let (op, code, stmt, wit) = b.instance(rel);
            let rnd32: [u8; 32] = core::array::from_fn(|i| (7 * rel + i) as u8);
            let proof = pqzl::c_oracle::c_prove(op, stmt, wit, &rnd32)
                .expect("C prove of a bench relation");
            // the vectors' row name of the relation, so lookups by name (memory.rs, vectors.rs) find the bench row
            let n = pqzl::bench::NAMES[rel];
            let name = match n {
                "R_REG" => "REGISTER".into(),
                "R_TX" => "TRANSFER".into(),
                "R_TX0" => "TRANSFER0".into(),
                "R_TXS" => "TRANSFER-SPLIT".into(),
                "R_TXS0" => "TRANSFER-SPLIT0".into(),
                "R_BURN" => "BURN".into(),
                "R_DS" => "DISCLOSE-SENDER".into(),
                "R_DR" => "DISCLOSE-RECEIVER".into(),
                _ => match n.strip_prefix("R_TXM").map(|m| (m, m.split_once('_'))) {
                    Some((_, Some((m, _)))) => format!("M{m}-off"),
                    Some((m, None)) => format!("M{m}-on"),
                    None => n.into(), // R_TX_TAX's forms, ops 18 and 19
                },
            };
            Row {
                name,
                op,
                code,
                stmt: stmt.to_vec(),
                proof,
                wit: wit.to_vec(),
                rnd32,
            }
        })
        .collect()
}

#[cfg(not(all(feature = "bench", feature = "c-oracle")))]
fn bench_rows() -> Vec<Row> {
    panic!(
        "set {} has no vectors: the rows come from pqzl::bench (features bench, c-oracle)",
        pqzl::SET
    )
}

/// negative.json's PQZL rows as precompile inputs u8(op) || be32(len) || stmt || proof (pqz_kat.py `apply_edits`),
/// then its split_rows (three-key spec K3-0004: id pqzl_split = the row of proof_pqzl_split.json, statement and proof; id
/// pqzl as above), its tax_rows (op 16) and negative_aud2.json's rows (ops 18, 19 and the disclosures), each on the case it
/// names; empty for a set without vectors (said once on stderr: the bench's adversarial verifies cover it there)
pub fn negative_inputs() -> Vec<(String, Vec<u8>)> {
    if vectors_dir().is_none() {
        eprintln!(
            "set {}: no negative.json yet (no vectors): no negative-vector rows",
            pqzl::SET
        );
        return Vec::new();
    }
    let j = json("negative.json");
    let st = statements();
    let mut proofs: HashMap<String, Vec<u8>> = HashMap::new();
    for r in json("proof_pqzl.json")["rows"].as_array().unwrap() {
        let key = r
            .get("case")
            .and_then(Value::as_str)
            .unwrap_or_else(|| r["form"].as_str().unwrap());
        proofs.insert(key.to_string(), hex(&r["proof"]));
    }
    let mut split: HashMap<String, (Vec<u8>, Vec<u8>)> = HashMap::new();
    for r in json("proof_pqzl_split.json")["rows"].as_array().unwrap() {
        split.insert(
            r["form"].as_str().unwrap().to_string(),
            (hex(&r["stmt"]), hex(&r["proof"])),
        );
    }
    let (tax, aud2) = (json("proof_pqzl_tax.json"), json("proof_pqzl_aud2.json"));
    let mut cases: HashMap<&str, (u8, Vec<u8>, Vec<u8>)> = HashMap::new();
    for rows in [&tax["rows"], &aud2["rows"], &aud2["disclosures"]] {
        for r in rows.as_array().unwrap() {
            cases.insert(
                r["case"].as_str().unwrap(),
                (
                    r["op"].as_u64().unwrap() as u8,
                    hex(&r["stmt"]),
                    hex(&r["proof"]),
                ),
            );
        }
    }
    let neg2 = json("negative_aud2.json");
    let own = [&j["tax_rows"], &neg2["rows"]].map(|r| r.as_array().unwrap());
    assert!(own.iter().all(|r| !r.is_empty()));
    let srows = j
        .get("split_rows")
        .and_then(Value::as_array)
        .into_iter()
        .flatten();
    let mut out = Vec::new();
    let old = j["rows"].as_array().unwrap().iter().chain(srows);
    let old = old
        .filter(|r| r["id"] == "pqzl" || r["id"] == "pqzl_split")
        .map(|r| (r, false));
    for (r, by_case) in old.chain(own.into_iter().flatten().map(|r| (r, true))) {
        let form = r["form"].as_str().unwrap_or("-");
        // an op 7 row or an op 7 disclosure (R0-1) by its case, the other rows by their form
        let key = r.get("case").and_then(Value::as_str).unwrap_or(form);
        let (mut op, mut s, mut p) = if by_case {
            cases[key].clone()
        } else if form == "-" {
            (0, vec![], vec![])
        } else if r["id"] == "pqzl_split" {
            (1, split[form].0.clone(), split[form].1.clone())
        } else {
            (op_of(form), st[key].clone(), proofs[key].clone())
        };
        let (mut lenf, mut raw, mut size) = (None, None, None);
        for e in r["edits"].as_array().unwrap() {
            let (k, v) = e.as_object().unwrap().iter().next().unwrap();
            let u = |i: usize| v[i].as_u64().unwrap() as usize;
            match k.as_str() {
                "op" => op = v.as_u64().unwrap() as u8,
                "proof_from" => p = proofs[v.as_str().unwrap()].clone(),
                "tax_proof_from" => p = cases[v.as_str().unwrap()].2.clone(),
                "proof_set" | "stmt_set" => {
                    let b = hex(&v[1]);
                    let x = if k == "proof_set" { &mut p } else { &mut s };
                    drop(x.splice(u(0)..(u(0) + b.len()).min(x.len()), b)); // as python's slice: may run past the end
                }
                "proof_copy" => {
                    let t = p[u(0)..u(0) + u(2)].to_vec();
                    p[u(1)..u(1) + u(2)].copy_from_slice(&t);
                }
                "proof_swap" => {
                    let a = p[u(0)..u(0) + u(2)].to_vec();
                    let b = p[u(1)..u(1) + u(2)].to_vec();
                    p[u(0)..u(0) + u(2)].copy_from_slice(&b);
                    p[u(1)..u(1) + u(2)].copy_from_slice(&a);
                }
                "stmt_resize" => s.resize(v.as_u64().unwrap() as usize, 0),
                "proof_resize" => p.resize(v.as_u64().unwrap() as usize, 0),
                "stmt_flip" => s[u(0)] ^= 1 << u(1),
                "proof_flip" => p[u(0)] ^= 1 << u(1),
                "len_field" => lenf = Some(v.as_u64().unwrap() as u32),
                "input_resize" => size = Some(v.as_u64().unwrap() as usize),
                "raw" => raw = Some(hex(v)),
                _ => panic!("edit {k}"),
            }
        }
        let mut b = raw.unwrap_or_else(|| {
            let mut b = vec![op];
            b.extend_from_slice(&lenf.unwrap_or(s.len() as u32).to_be_bytes());
            b.extend_from_slice(&s);
            b.extend_from_slice(&p);
            b
        });
        if let Some(n) = size {
            b.resize(n, 0);
        }
        use sha3::Digest;
        let sha: String = sha3::Sha3_256::digest(&b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect();
        assert_eq!(
            (b.len() as u64, sha.as_str()),
            (
                r["input_bytes"].as_u64().unwrap(),
                r["input_sha3"].as_str().unwrap()
            ),
            "{}",
            r["name"]
        );
        out.push((r["name"].as_str().unwrap().to_string(), b));
    }
    out
}

/// pqz-stmt `decode_input`'s split: (op, stmt, proof), `None` if the length field does not fit
pub fn split(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if b.len() < 5 {
        return None;
    }
    let n = u32::from_be_bytes([b[1], b[2], b[3], b[4]]) as usize;
    let rest = &b[5..];
    (n <= rest.len()).then(|| (b[0], &rest[..n], &rest[n..]))
}

/// tests/fixtures/cheating (export.sh): (case, op, statement, proof, accepted?). norm_z3_over / norm_z4_over come from
/// z34poc.sh (z3 / z4 inflated past their bounds, consistent with the commitments). Only the norm PoC's honest control
/// verifies: l2dom_honest is an honest witness proved by the pooled-slack prover, whose upsilon spread does not match
/// the per-block slack, so the fixed verifier rejects it too (check_tbox_fixes.sh requires that)
pub type Fixture = (&'static str, u8, Vec<u8>, Vec<u8>, bool);

/// the cheating fixtures' directory: n2048-kmax1024's at tests/fixtures/cheating, another set's under
/// tests/fixtures/cheating/<set>/ (export.sh)
pub fn cheating_dir() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cheating");
    if pqzl::SET != "n2048-kmax1024" {
        return dir.join(pqzl::SET);
    }
    dir
}

/// the evaluation-row cheating proofs (M8, `tests/eval_cheat.rs`: cheat mode 5 on a vector row with one public word
/// changed) with their ops
pub const EVAL_CHEATS: [(&str, u8); 9] = [
    ("eval_overspend", 1),
    ("eval_burn_amount", 2),
    ("eval_disclose_sender_amount", 4),
    ("eval_disclose_receiver_amount", 5),
    ("eval_auditor_window", 5),
    ("eval_txm_leg_sum", 7),
    ("eval_tax_overspend", 16),
    ("eval_aud2_overspend", 18),
    ("eval_tax_aud2_overspend", 19),
];

/// the bound cheats on the TRANSFER vector row (early audit 2026-12-02, Fable PQL-1 (a), (c), (e); `tests/bound_cheat.rs`):
/// (case, cheat mode, accepted?). h_0's coefficient 0 / d/2 is 1 (modes 6, 7); ||z1||^2 just below / above the z1 bound
/// (9, 10) and ||z3||^2 Bz3sqr's (11, 12), within the bound / 2^10; z4's coefficient 0 at Bz4 / Bz4 + 1 (13, 14)
pub const BOUND_CHEATS: [(&str, u32, bool); 8] = [
    ("bound_h_coeff0", 6, false),
    ("bound_h_coeff_half", 7, false),
    ("bound_z1_below", 9, true),
    ("bound_z1_above", 10, false),
    ("bound_z3_below", 11, true),
    ("bound_z3_above", 12, false),
    ("bound_z4_at", 13, true),
    ("bound_z4_above", 14, false),
];

/// the exact-l2 block cheats (Fable PQL-1 (b); `tests/bound_cheat.rs`): (bench relation, op, fixture prefix, blocks):
/// every block of R_TX and of R_TXM M = 2 with the auditor (the shape's `blk`: s_f, e_f, (r_g, e1_g) per group, the
/// legs' e2, v_f's, the auditor copies'), each alone just above its bound, the statement built from that witness
pub fn l2_cheats() -> [(usize, u8, &'static str, usize); 2] {
    let g = 2usize.div_ceil(pqzl::S_AUD);
    [(1, 1, "l2_tx", 7), (7, 7, "l2_txm2", 2 + 2 * g + 2 + 1 + 2)]
}

pub fn cheating() -> Vec<Fixture> {
    let dir = cheating_dir();
    let rd = |f: String| std::fs::read(dir.join(&f)).unwrap_or_else(|e| panic!("{f}: {e}"));
    [
        "l2dom_honest",
        "l2dom_s_over_A",
        "l2dom_s_over_B",
        "tx_over",
        "norm_honest",
        "norm_z21_big",
        "norm_z1_over",
        "norm_w_over",
        "norm_z3_over",
        "norm_z4_over",
    ]
    .into_iter()
    .map(|c| {
        (
            c,
            if c == "tx_over" { 1 } else { 3 },
            rd(format!("{c}.stmt")),
            rd(format!("{c}.proof")),
            c == "norm_honest",
        )
    })
    .chain(EVAL_CHEATS.into_iter().map(|(c, op)| {
        (
            c,
            op,
            rd(format!("{c}.stmt")),
            rd(format!("{c}.proof")),
            false,
        )
    }))
    .chain(
        BOUND_CHEATS
            .into_iter()
            .map(|(c, _, acc)| (c, 1, rd(format!("{c}.stmt")), rd(format!("{c}.proof")), acc)),
    )
    .chain(l2_cheats().into_iter().flat_map(|(_, op, pre, n)| {
        (0..n).map(move |z| {
            let c: &'static str = Box::leak(format!("{pre}_b{z}").into_boxed_str());
            (
                c,
                op,
                rd(format!("{c}.stmt")),
                rd(format!("{c}.proof")),
                false,
            )
        })
    }))
    .collect()
}
