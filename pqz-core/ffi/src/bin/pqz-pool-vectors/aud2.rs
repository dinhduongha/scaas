// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Stage `aud2`: the vectors of ops 20, 21 and 22, the pool's payouts with the second auditor (spec 2026-12-27-second-auditor
//! SAU-0026, SAU-0028), in files of their own beside the proofs stage's, which keep every byte (SAU-0074): `stmts-aud2.json` (a
//! row per variant and matrix), `proofs-aud2/` (every variant under `mds`, the dearest of each op under `p2`),
//! `negatives-aud2.json` (the proofs stage's mutations, those of the second auditor's fields beside them) and, at the set of
//! `cheat.json`, `cheat-aud2.json`. The statements are the honest fixtures' whole, their fixed `ctx` too: the structs behind
//! a `ctx` with a second auditor are the contracts'. UNAUDITED.
use super::*;
use pqz_stmt::pool::{aud2_variants, opening_only};
use pqzh_ligero::pool::fixture::cheats::aud2_cheats;

fn doc(gen: &str, more: Vec<String>, rows: &[String]) -> String {
    let mut h = vec![
        format!("  \"generator\": \"pqz-core/ffi/src/bin/pqz-pool-vectors/aud2.rs ({gen})\""),
        "  \"status\": \"UNAUDITED; fixed prover seed 32 x 0x03 under test-hooks: no proof here is zero knowledge\"".into(),
        format!("  \"set\": \"{SET}\""),
    ];
    h.extend(more);
    h.push(section("rows", rows));
    format!("{{\n{}\n}}\n", h.join(",\n"))
}

fn proof_doc(name: &str, pf: &[u8]) -> String {
    let kk = hex(&keccak(&[pf]));
    format!(
        "{{\n  \"name\": \"{name}\",\n  \"zeroKnowledge\": false,\n  \"proofKeccak\": \"{kk}\",\n  \"proof\": \"{}\"\n}}\n",
        hex(pf)
    )
}

/// the dearest of `op` under `m`, op 22's among the tags the precompile serves
fn dear(op: u8, m: PoolMatrix) -> (PoolName, Flags) {
    dearest_of(m, move |n, f| n.op() == op && !opening_only(&op_tag(n, f)))
}

/// every file of the stage, `(path under <set>, text)`; none at a set without a pool
pub fn files() -> Result<Vec<(String, String)>, String> {
    let (mut files, mut rows, mut neg) = (vec![], vec![], vec![]);
    let mut positives = 0;
    for (m, mname) in MATRICES {
        for (n, f) in aud2_variants() {
            let (fl, x) = (flags_name(f), honest(n, f, m));
            let name = format!("{} {fl} {mname}", n.name());
            let (st, tag) = (x.bytes(), op_tag(n, f));
            let pf = pqz_ffi::pool::prove_seeded(x.op, &st, &x.wit, SEED)
                .map_err(|e| format!("{name}: the honest prover: {e:?}"))?;
            if !pqz_ffi::pool::verify(x.op, &st, &pf).unwrap_or(false) {
                return Err(format!("{name}: its proof does not verify"));
            }
            let psid = x.stmt.header.psid;
            let max = pqz_ffi::pool::max_proof_len(x.op, &tag, &psid).expect("a pool relation");
            let is_dear = dear(x.op, m) == (n, f);
            let mut r = vec![
                ("relation", q(n.name())),
                ("flags", q(&fl)),
                ("matrix", q(mname)),
                ("op", x.op.to_string()),
                ("opTag", q(&hex(&tag))),
                ("psid", q(&hex(&psid))),
                ("openingOnly", opening_only(&tag).to_string()),
                ("stmtLen", st.len().to_string()),
                ("maxProofLen", max.to_string()),
                ("proofLen", pf.len().to_string()),
                ("proofKeccak", q(&hex(&keccak(&[&pf])))),
                ("dearest", is_dear.to_string()),
                ("zeroKnowledge", "false".into()),
            ];
            if m == PoolMatrix::Mds || is_dear {
                positives += 1;
                let file = format!("proofs-aud2/{}-{fl}-{mname}.bin.json", n.name());
                r.push(("proofFile", q(&file)));
                files.push((file.clone(), proof_doc(&name, &pf)));
                for (what, edits) in mutations(x.op, &st, &pf) {
                    neg.push(negative(&name, &file, x.op, (&st, &pf), &what, &edits)?);
                }
            }
            r.push(("stmt", q(&hex(&st))));
            rows.push(obj(&r));
        }
    }
    if rows.is_empty() {
        return Ok(files);
    }
    files.push(("stmts-aud2.json".into(), doc("stmts", vec![], &rows)));
    let more = vec![
        "  \"description\": \"as negatives.json: the honest precompile input of a positive of stmts-aud2.json (its proof in proofFile) with edits applied in order; every reader refuses it\"".into(),
        format!("  \"counts\": {{\"positives\":{positives},\"rows\":{}}}", neg.len()),
    ];
    files.push(("negatives-aud2.json".into(), doc("negatives", more, &neg)));
    if SET == "n2304-kmax4096" {
        files.push(("cheat-aud2.json".into(), doc("cheat", vec![], &cheats()?)));
    }
    Ok(files)
}

fn negative(
    name: &str,
    file: &str,
    op: u8,
    (st, pf): (&[u8], &[u8]),
    what: &str,
    edits: &[Edit],
) -> Result<String, String> {
    let (mut o, mut s2, mut p2) = (op, st.to_vec(), pf.to_vec());
    for e in edits {
        e.apply(&mut o, &mut s2, &mut p2);
    }
    let why = reason(o, &s2, &p2);
    if why == "ACCEPTED" {
        return Err(format!("{name}: {what}: accepted"));
    }
    let input = pqz_stmt::input(o, &s2, &p2);
    let ej: Vec<String> = edits.iter().map(Edit::json).collect();
    Ok(obj(&[
        ("name", q(&format!("{name}: {what}"))),
        ("op", op.to_string()),
        ("proofFile", q(file)),
        ("edits", format!("[{}]", ej.join(","))),
        ("inputBytes", input.len().to_string()),
        (
            "inputSha3",
            q(&hex(&<Sha3_256 as sha3::Digest>::digest(&input))),
        ),
        ("expect", q("0")),
        ("reason", q(&why)),
    ]))
}

/// a payment whose copy for the second auditor is not the payout's, each proof refused by the verifier; the proof in the row
fn cheats() -> Result<Vec<String>, String> {
    let p = pqzh_ligero::Params::proven();
    let mut rows = vec![];
    for r in aud2_cheats() {
        let pf = pqzh_ligero::pool::rel::prove_cheat(r.op, &r.stmt, &r.wit, SEED, &p, r.cheat)
            .map_err(|e| format!("{}: the cheat prover: {e}", r.name))?;
        if pqz_ffi::pool::verify(r.op, &r.stmt, &pf).unwrap_or(true) {
            return Err(format!("{}: the cheat proof is accepted", r.name));
        }
        rows.push(obj(&[
            ("name", q(&r.name)),
            ("op", r.op.to_string()),
            ("valid", "false".into()),
            ("zeroKnowledge", "false".into()),
            ("proofKeccak", q(&hex(&keccak(&[&pf])))),
            ("stmt", q(&hex(&r.stmt))),
            ("proof", q(&hex(&pf))),
        ]));
    }
    Ok(rows)
}

/// the stage's problems in `dir`, [] if none
pub fn check(dir: &Path) -> Vec<String> {
    let files = match files() {
        Ok(x) => x,
        Err(e) => return vec![e],
    };
    let mut bad = vec![];
    for (path, text) in &files {
        if fs::read_to_string(dir.join(path)).ok().as_deref() != Some(text.as_str()) {
            bad.push(format!("{path} differs"));
        }
    }
    for e in fs::read_dir(dir.join("proofs-aud2")).into_iter().flatten() {
        let p = format!("proofs-aud2/{}", e.unwrap().file_name().to_string_lossy());
        if !files.iter().any(|(x, _)| *x == p) {
            bad.push(format!("{p} not written by this stage"));
        }
    }
    bad
}
