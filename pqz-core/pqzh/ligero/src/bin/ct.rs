//! The constant-time check of the PQZH prover under valgrind memcheck (ctgrind; review P-B, the method of PQZL fix E,
//! pqzl/rust/src/bin/ct.rs): `ct [rels] [nprove]` proves with the witness and rnd32 marked secret (`ct::secret`) at
//! THE preset; memcheck reports every branch or address that depends on them, after the declassification points
//! (`ct::public` / the verdicts in the crate). `rels`: bit i = RELS[i] (0..6: R_REG, R_TX, R_BURN, R_DS, R_DR, R_TX0),
//! then the op 7 shapes of `multi_rels()` (bits 6..12), then the pool relations of PQP-41's table in `PoolName::ALL`
//! order (bits 12..20: NOTE-IN, WITHDRAW, WITHDRAW-COMMIT, WITHDRAW-HIDDEN, NOTE-OUT, RAGEQUIT-PUB, RAGEQUIT-HID, LINK;
//! pqz-pool L1 Task 26a, PQP-111's clarification of 2026-12-06), each its fixtures (`pool::fixture::honest`): `C0` and
//! `C1` where the name varies on `C` (controller call 37: the `C0` owner holds `ask` / `nk`), every other letter it
//! varies on set, over both matrices (MDS, P2), one proof each; every witness value marked secret (`mark`). Default
//! 4095 = the twelve PQZH relations; 1048575 = all twenty. A mask bit with no relation is refused (exit 2). Proof j uses
//! rnd32 = [j; 32], the seeds of ligero_bench's `fnv_by_seed`. Every proof must verify. Run by `runs/ct.sh` (features `ctgrind`,
//! `test-hooks` for the pool fixtures; x86-64).
use pqz_stmt::pool::{Flags, PoolName};
use pqzh_ligero::client::{inputs, rel_name, setup};
use pqzh_ligero::pool::fixture::honest;
use pqzh_ligero::pool::rel::{self, ChangeWit, OutWit, Owner, Wit};
use pqzh_ligero::pool::PoolMatrix;
use pqzh_ligero::{ct, multi_rels, prove, verify, Params, Rel, RELS};

/// the pool witness's values marked secret: every value it holds (the existing relations mark their whole witness); a
/// shape the statement fixes (an `Option`'s presence, the ragequit owner's kind under `C`) stays public, a `Vec`'s
/// elements are marked, not its pointer and length. `ChangeWit`'s kind is the secret bit `x` (kept or passed) under `C1`
/// (`creator`): marked; under `C0` the statement fixes it (kept: `prove` refuses a passed change there), so only its
/// words are marked.
fn mark(w: &Wit, creator: bool) {
    let out = |o: &OutWit| {
        ct::secret(&o.digits);
        ct::secret(&o.r[..]);
        ct::secret(&o.e1[..]);
        ct::secret(&o.e2_r[..]);
        if let Some(e) = &o.e2_a {
            ct::secret(&e[..]);
        }
    };
    match w {
        Wit::Withdraw(w) => {
            ct::secret(&w.keys);
            ct::secret(&w.rho);
            ct::secret(&w.v);
            ct::secret(&w.beta);
            ct::secret(&w.label);
            ct::secret(&w.idx);
            ct::secret(&w.path);
            if let Some(a) = &w.asp {
                ct::secret(a);
            }
            ct::secret(&w.change_v);
            if creator {
                ct::secret::<ChangeWit>(&w.change);
            } else {
                match &w.change {
                    ChangeWit::Kept { rho2 } => ct::secret(rho2),
                    ChangeWit::Passed { a2 } => ct::secret(a2),
                }
            }
            if let Some(l) = &w.link {
                ct::secret(l);
            }
            if let Some(c) = &w.cw {
                ct::secret(c);
            }
            if let Some(o) = &w.out {
                out(o);
            }
        }
        Wit::NoteIn(w) => {
            ct::secret(&w.r[..]);
            ct::secret(&w.e1[..]);
            ct::secret(&w.e2[..]);
            ct::secret(&w.digits);
            ct::secret(&w.beta);
            ct::secret(&w.p);
        }
        Wit::NoteOut(w) => {
            ct::secret(&w.rho_w);
            out(&w.out);
        }
        Wit::Ragequit(w) => {
            ct::secret(&w.v);
            ct::secret(&w.beta);
            ct::secret(&w.rho);
            match &w.owner {
                Owner::Keys(k) => ct::secret(k),
                Owner::Addr(a) => ct::secret(a),
            }
            if let Some(o) = &w.out {
                out(o);
            }
        }
        Wit::Link(w) => {
            ct::secret(&w.digits);
            ct::secret(&w.rho_l);
            ct::secret(&w.r[..]);
            ct::secret(&w.e1[..]);
            ct::secret(&w.e2[..]);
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
    let a: Vec<String> = std::env::args().collect();
    let arg = |i: usize, d: u32| a.get(i).map_or(d, |s| s.parse().expect("a number"));
    let (rels, np) = (arg(1, 4095), arg(2, 1));
    let s = setup();
    let all: Vec<Rel> = RELS
        .iter()
        .map(|&f| Rel::Form(f))
        .chain(multi_rels())
        .collect();
    let n = all.len() + PoolName::ALL.len();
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
    println!("{{\"fails\": {fails}}}");
    std::process::exit((fails != 0) as i32);
}
