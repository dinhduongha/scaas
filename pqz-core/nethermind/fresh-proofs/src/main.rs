//! `pqz-fresh-proofs <n>`: JSON lines {"id", "form", "op", "input"} — n fresh proofs (rnd32 = i ‖ 0x7f…) of every
//! fixture form and every built op 7 shape of both ids, of op 16's four S = 0 forms and of the second auditor's (ops 18, 19
//! and 5), and one proof of each variant of ops 17 and 20 to 22 per matrix (a set with a pool), each checked valid
//! through the precompile.
use pqz_ffi::*;

/// one line of the output, its input checked valid
fn emit(id: &str, form: &str, op: u8, stmt: &[u8], proof: &[u8]) {
    let input = stmt::input(op, stmt, proof);
    assert_eq!(precompile(&input), Ok(VALID), "{id} {form}");
    let hex: String = input.iter().map(|b| format!("{b:02x}")).collect();
    println!("{{\"id\": \"{id}\", \"form\": \"{form}\", \"op\": {op}, \"input\": \"{hex}\"}}");
}

fn fresh(n: u8, id: &str, form: &str, op: u8, stmt: &[u8], wit: &[u8]) {
    for i in 0..n {
        let mut rnd = [0x7fu8; 32];
        rnd[0] = i;
        emit(
            id,
            form,
            op,
            stmt,
            &prove(op, stmt, wit, &rnd).expect("prove"),
        );
    }
    eprintln!("{id} {form}: {n} fresh proofs");
}

/// op 17 (plan 2026-12-22-pqz-taxed-payment B1) and ops 20 to 22 (the second auditor's), but op 22's opening-only tags, never
/// the precompile's (SAU-0028): the vectors prove each matrix' dearest variant (and the mds ones), and a row is priced
/// on its own proof
#[cfg(not(feature = "set-n2816-kmax65536"))]
fn pool_fresh() {
    use pool::{fixture::honest, PoolMatrix};
    use stmt::pool::{aud2_variants, op_tag, opening_only, tax_variants};
    let aud2 = aud2_variants().filter(|&(n, f)| !opening_only(&op_tag(n, f)));
    for (name, flags) in tax_variants().chain(aud2) {
        for m in [PoolMatrix::Mds, PoolMatrix::P2] {
            let x = honest(name, flags, m);
            let st = x.bytes();
            let proof = pool::prove_seeded(x.op, &st, &x.wit, [0x7f; 32]).expect("prove");
            let id = if x.op == stmt::pool::OP_POOL_NOTE_OUT_TAX {
                "pqzh_pool_tax"
            } else {
                "pqzh_pool_aud2"
            };
            let form = format!(
                "{} A0C{}L0U{} {m:?}",
                name.name(),
                flags.c as u8,
                flags.u as u8
            );
            emit(id, &form, x.op, &st, &proof);
            eprintln!("{id} {form}: 1 fresh proof");
        }
    }
}

fn main() {
    let n: u8 = std::env::args()
        .nth(1)
        .and_then(|a| a.parse().ok())
        .unwrap_or(20);
    for (name, id) in [("pqzl", PQZL_ID), ("pqzh", PQZH_ID)] {
        if id == PQZH_ID && !PQZH {
            continue; // a set without PQZH (n2816-kmax65536): no PQZH prover in the build
        }
        for c in fixture::cases(&id).unwrap() {
            fresh(n, name, &format!("{:?}", c.form), c.op(), &c.stmt, &c.wit);
        }
        // op 7 (P6-ANON S8): every built (M, auditorOn) of the id
        for c in fixture::multi_cases(&id, 8).unwrap() {
            fresh(n, name, &c.name(), c.op(), &c.stmt, &c.wit);
        }
    }
    // op 16: PQZL_TAX_ID's forms (the split id's have no row)
    for c in fixture::tax_cases(false).unwrap() {
        let (s, f, a) = c.form;
        let form = format!("S{}F{}A{}", s as u8, f as u8, a as u8);
        fresh(
            n,
            "pqzl_tax",
            &form,
            stmt::tax::OP_TRANSFER_TAX,
            &c.stmt,
            &c.wit,
        );
    }
    // ops 18 and 19 under PQZL_AUD2_ID (the split id's forms have no row), and C's disclosure
    for (i, form) in stmt::aud2::AUD2_FORMS.iter().enumerate() {
        if form.split {
            continue;
        }
        let c = fixture::aud2_case(i).unwrap();
        let name = format!(
            "M{}F{}A{}",
            form.place.len(),
            form.fee as u8,
            form.aud as u8
        );
        fresh(n, "pqzl_aud2", &name, form.op, &c.stmt, &c.wit);
    }
    for (_, _, c) in fixture::aud2_disclose_cases().unwrap() {
        fresh(
            n,
            "pqzl_aud2",
            &format!("{:?}", c.form),
            c.op(),
            &c.stmt,
            &c.wit,
        );
    }
    #[cfg(not(feature = "set-n2816-kmax65536"))]
    pool_fresh();
}
