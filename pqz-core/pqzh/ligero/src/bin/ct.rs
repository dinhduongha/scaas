//! The constant-time check of the PQZH prover under valgrind memcheck (ctgrind; review P-B, the method of PQZL fix E,
//! pqzl/rust/src/bin/ct.rs): `ct [rels] [nprove]` proves with the witness and rnd32 marked secret (`ct::secret`) at
//! THE preset; memcheck reports every branch or address that depends on them, after the declassification points
//! (`ct::public` / the verdicts in the crate). `rels`: bit i = RELS[i] (0..6: R_REG, R_TX, R_BURN, R_DS, R_DR, R_TX0),
//! then the op 7 shapes of `multi_rels()` (bits 6..12), then the pool relations of PQP-0041's table in `PoolName::ALL`
//! order (bits 12..20: NOTE-IN, WITHDRAW, WITHDRAW-COMMIT, WITHDRAW-HIDDEN, NOTE-OUT, RAGEQUIT-PUB, RAGEQUIT-HID, LINK;
//! pqz-pool L1 Task 26a, PQP-0111's clarification of 2026-12-06), then the taxed payout's three shapes (bits 20..23:
//! NOTE-OUT-TAX, -FEE, -FEE2; spec 2026-12-22-pqz-pool-taxed-payment, plan task A13: every tag of the set, `U0` and
//! `U1`, over both matrices, `pool::fixture::tax`'s honest case), each its fixtures (`pool::fixture::honest`): `C0` and
//! `C1` where the name varies on `C` (controller call 37: the `C0` owner holds `ask` / `nk`), every other letter it
//! varies on set, over both matrices (MDS, P2), one proof each; every witness value marked secret (`mark`). Default
//! 4095 = the twelve PQZH relations; 1048575 = those and the eight pool relations; 8388607 = those and the taxed payout's three;
//! 1073741823 = all thirty, with the seven payouts with the second auditor (bits 23..30, spec 2026-12-27-second-auditor, ops 20 to 22).
//! A mask bit with no relation is refused (exit 2). Proof j uses
//! rnd32 = [j; 32], the seeds of ligero_bench's `fnv_by_seed`. Every proof must verify. Run by `runs/ct.sh` (feature `ctgrind` alone:
//! the pool's honest fixtures are built under it, never `test-hooks`, so the cheat hooks are the constant false and the
//! measured witness generation is the shipped one; L0+L1 review cx R-11 + Fable C-2; x86-64).
use pqz_stmt::pool::{Flags, PoolName};
use pqzh_ligero::client::{inputs, rel_name, setup};
use pqzh_ligero::pool::fixture::honest;
use pqzh_ligero::pool::fixture::At;
use pqzh_ligero::pool::rel::{
    self, ChangeWit, LinkWit, NoteInWit, NoteOutWit, OutWit, Owner, RagequitWit, Wit, WithdrawWit,
};
use pqzh_ligero::pool::tax::{NoteOutTaxWit, TaxGroupWit, TaxLegWit};
use pqzh_ligero::pool::PoolMatrix;
use pqzh_ligero::{ct, multi_rels, prove, verify, Params, Rel, RELS};

/// the pool witness's values marked secret: every value it holds (the existing relations mark their whole witness); a
/// shape the statement fixes (an `Option`'s presence, the ragequit owner's kind under `C`) stays public, a `Vec`'s
/// elements are marked, not its pointer and length. `ChangeWit`'s kind is the secret bit `x` (kept or passed) under `C1`
/// (`creator`): marked; under `C0` the statement fixes it (kept: `prove` refuses a passed change there), so only its
/// words are marked.
fn mark(w: &Wit, creator: bool) {
    // every struct destructured whole (Fable L-4): a field added to a witness does not build until it is marked here
    let out = |o: &OutWit| {
        let OutWit {
            digits,
            r,
            e1,
            e2_r,
            e2_a,
            e2_c,
        } = o;
        ct::secret(digits);
        ct::secret(&r[..]);
        ct::secret(&e1[..]);
        ct::secret(&e2_r[..]);
        for e in [e2_a, e2_c].into_iter().flatten() {
            ct::secret(&e[..]);
        }
    };
    match w {
        Wit::Withdraw(WithdrawWit {
            keys,
            rho,
            v,
            beta,
            label,
            idx,
            path,
            asp,
            change_v,
            change,
            link,
            cw,
            out: o,
        }) => {
            ct::secret(keys);
            ct::secret(rho);
            ct::secret(v);
            ct::secret(beta);
            ct::secret(label);
            ct::secret(idx);
            ct::secret(path);
            if let Some(a) = asp {
                ct::secret(a);
            }
            ct::secret(change_v);
            if creator {
                ct::secret::<ChangeWit>(change);
            } else {
                match change {
                    ChangeWit::Kept { rho2 } => ct::secret(rho2),
                    ChangeWit::Passed { a2 } => ct::secret(a2),
                }
            }
            if let Some(l) = link {
                ct::secret(l);
            }
            if let Some(c) = cw {
                ct::secret(c);
            }
            if let Some(o) = o {
                out(o);
            }
        }
        Wit::NoteIn(NoteInWit {
            r,
            e1,
            e2,
            digits,
            beta,
            p,
        }) => {
            ct::secret(&r[..]);
            ct::secret(&e1[..]);
            ct::secret(&e2[..]);
            ct::secret(digits);
            ct::secret(beta);
            ct::secret(p);
        }
        Wit::NoteOut(NoteOutWit { rho_w, out: o }) => {
            ct::secret(rho_w);
            out(o);
        }
        Wit::Ragequit(RagequitWit {
            v,
            beta,
            rho,
            owner,
            out: o,
        }) => {
            ct::secret(v);
            ct::secret(beta);
            ct::secret(rho);
            match owner {
                Owner::Keys(k) => ct::secret(k),
                Owner::Addr(a) => ct::secret(a),
            }
            if let Some(o) = o {
                out(o);
            }
        }
        Wit::NoteOutTax(NoteOutTaxWit {
            w,
            rho_w,
            legs,
            groups,
        }) => {
            ct::secret(w);
            ct::secret(rho_w);
            for TaxLegWit {
                digits,
                e2,
                e2_a,
                e2_c,
            } in legs
            {
                ct::secret(digits);
                ct::secret(&e2[..]);
                for e in [e2_a, e2_c].into_iter().flatten() {
                    ct::secret(&e[..]);
                }
            }
            for TaxGroupWit { r, e1 } in groups {
                ct::secret(&r[..]);
                ct::secret(&e1[..]);
            }
        }
        Wit::Link(LinkWit {
            digits,
            rho_l,
            r,
            e1,
            e2,
        }) => {
            ct::secret(digits);
            ct::secret(rho_l);
            ct::secret(&r[..]);
            ct::secret(&e1[..]);
            ct::secret(&e2[..]);
        }
    }
}

fn fnv(pf: &Result<Vec<u8>, &str>) -> u32 {
    pf.as_ref().map_or(0, |pf| {
        pf.iter()
            .fold(2166136261u32, |h, &b| (h ^ b as u32).wrapping_mul(16777619))
    })
}

fn main() {
    // the evidence is of the shipped shape (L0+L1 review cx R-11 + Fable C-2): a build with the cheat hooks is refused
    if cfg!(feature = "test-hooks") {
        eprintln!(
            "ct: built with test-hooks (the cheat hooks branch): build with feature ctgrind alone"
        );
        std::process::exit(2);
    }
    let a: Vec<String> = std::env::args().collect();
    let arg = |i: usize, d: u32| a.get(i).map_or(d, |s| s.parse().expect("a number"));
    let (rels, np) = (arg(1, 4095), arg(2, 1));
    let s = setup();
    let all: Vec<Rel> = RELS
        .iter()
        .map(|&f| Rel::Form(f))
        .chain(multi_rels())
        .collect();
    let taxed: Vec<_> = PoolName::TAX
        .into_iter()
        .chain(PoolName::AUD2)
        .chain(PoolName::TAX_AUD2)
        .collect();
    let n = all.len() + PoolName::ALL.len() + taxed.len();
    // a mask bit with no relation is refused by name (pqz-pool L1 Task 26a): a mask that proves nothing passes nothing
    if let Some(b) = (n..32).find(|&b| rels >> b & 1 == 1) {
        eprintln!(
            "ct: mask bit {b} names no relation (bits 0..{} are defined)",
            n - 1
        );
        std::process::exit(2);
    }
    let p = Params::proven();
    let mut fails = 0;
    for (_, &r) in all.iter().enumerate().filter(|&(i, _)| rels >> i & 1 == 1) {
        let (st, w) = inputs(&s, r);
        for j in 0..np {
            let rnd = [j as u8; 32];
            ct::secret(&w[..]);
            ct::secret(&rnd);
            let pf = prove(r.op(), &st, &w, rnd, &p);
            let ok = pf.as_ref().is_ok_and(|pf| verify(r.op(), &st, pf, &p));
            let len = pf.as_ref().map(|pf| pf.len());
            println!("{{\"rel\": \"{}\", \"run\": {j}, \"prove\": \"{len:?}\", \"verify\": {ok}, \"fnv\": \"{:08x}\"}}", rel_name(r), fnv(&pf));
            fails += !ok as u32;
        }
    }
    for (i, &pn) in PoolName::ALL.iter().enumerate() {
        if rels >> (all.len() + i) & 1 == 0 {
            continue;
        }
        let cs: &[bool] = if pn.varies().c {
            &[false, true]
        } else {
            &[false]
        };
        for (c, m) in cs
            .iter()
            .flat_map(|&c| [(c, PoolMatrix::Mds), (c, PoolMatrix::P2)])
        {
            let f = pn.norm(Flags {
                a: true,
                c,
                l: true,
                u: true,
            });
            let fx = honest(pn, f, m);
            let st = fx.bytes();
            for j in 0..np {
                let rnd = [j as u8; 32];
                mark(&fx.wit, f.c);
                ct::secret(&rnd);
                let pf = rel::prove(fx.op, &st, &fx.wit, rnd, &p);
                let ok = pf.as_ref().is_ok_and(|pf| rel::verify(fx.op, &st, pf, &p));
                let len = pf.as_ref().map(|pf| pf.len());
                println!("{{\"rel\": \"{} {f:?} {m:?}\", \"run\": {j}, \"prove\": \"{len:?}\", \"verify\": {ok}, \"fnv\": \"{:08x}\"}}", pn.name(), fnv(&pf));
                fails += !ok as u32;
            }
        }
    }
    // the taxed payout (op 17), then ops 20, 21 and 22: every tag the set has, over both matrices
    let base = all.len() + PoolName::ALL.len();
    for (n, f) in pqz_stmt::pool::tax_variants().chain(pqz_stmt::pool::aud2_variants()) {
        let i = taxed
            .iter()
            .position(|&t| t == n)
            .expect("a shape of ops 17 and 20 to 22");
        if rels >> (base + i) & 1 == 0 {
            continue;
        }
        for m in [PoolMatrix::Mds, PoolMatrix::P2] {
            let fx = honest(n, f, m);
            let st = fx.bytes();
            for j in 0..np {
                let rnd = [j as u8; 32];
                mark(&fx.wit, f.c);
                ct::secret(&rnd);
                let pf = rel::prove(fx.op, &st, &fx.wit, rnd, &p);
                let ok = pf.as_ref().is_ok_and(|pf| rel::verify(fx.op, &st, pf, &p));
                let len = pf.as_ref().map(|pf| pf.len());
                println!("{{\"rel\": \"{} {f:?} {m:?}\", \"run\": {j}, \"prove\": \"{len:?}\", \"verify\": {ok}, \"fnv\": \"{:08x}\"}}", n.name(), fnv(&pf));
                fails += !ok as u32;
            }
        }
    }
    println!("{{\"fails\": {fails}}}");
    std::process::exit((fails != 0) as i32);
}
