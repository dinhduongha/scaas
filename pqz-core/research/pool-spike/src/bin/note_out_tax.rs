// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Sizes of the taxed step B (`pool_spike::tax`) against today's `R_NOTE_OUT`; counts and bytes only, never a time.
//!
//!     note_out_tax counts          rows, triples, constraint weights, bound and statement of every form (no proof)
//!     note_out_tax prove <form>    one proof of a form of the table (`base`: the crate's own op 11), verified
//!     note_out_tax fit             the transaction of each form against 2^24 and a 60 M block [derived]
use pool_spike::tax::{build, fixture, prove, verify, FeeRows, Form, Lie, TaxRows, Words, PPM};
use pqz_stmt::pool::{Flags, PoolName};
use pqzh_ligero::pool::fixture::hidden::{Fx, OP_O};
use pqzh_ligero::pool::{max_proof_len_of, rel, PoolMatrix};
use pqzh_ligero::ring::N;
use pqzh_ligero::set::NAME;
use pqzh_ligero::Params;

const NET: u64 = 0x0012_3456_789a;
const AMOUNTS: [u64; 3] = [NET, NET / 10, 5_000];
const ONE: &[usize] = &[2];
const THREE: &[usize] = &[3];
const SPLIT: &[usize] = &[2, 1];

/// one payment that satisfies every form's rows: 10 % exact, a fee above both of its floors
fn words(tax: TaxRows) -> Words {
    Words {
        rate_lo: PPM / 10,
        floor: if tax == TaxRows::Floor { 777 } else { 0 },
        rate_hi: PPM / 10,
        cap: 0,
        min_amt: 1_000,
        fee_rate: 0,
        fee_floor: 5_000,
    }
}

fn forms() -> Vec<(&'static str, Form)> {
    let g = |groups| Form::new(groups, true);
    vec![
        ("2legs-1group", g(ONE)),
        (
            "2legs-1group-no-bounds",
            Form {
                tax: TaxRows::None,
                min: false,
                ..g(ONE)
            },
        ),
        (
            "2legs-1group-t1-only",
            Form {
                tax: TaxRows::Exact,
                ..g(ONE)
            },
        ),
        (
            "2legs-1group-t2-no-upper",
            Form {
                tax: TaxRows::Lower,
                ..g(ONE)
            },
        ),
        (
            "2legs-1group-t3-only",
            Form {
                tax: TaxRows::Floor,
                ..g(ONE)
            },
        ),
        ("2legs-1group-no-auditor", Form::new(ONE, false)),
        (
            "2legs-1group-p2",
            Form {
                m: PoolMatrix::P2,
                ..g(ONE)
            },
        ),
        ("3legs-1group", g(THREE)),
        (
            "3legs-1group-fee-floor-only",
            Form {
                fee: FeeRows::Floor,
                ..g(THREE)
            },
        ),
        ("3legs-2groups", g(SPLIT)),
        (
            "3legs-2groups-fee-floor-only",
            Form {
                fee: FeeRows::Floor,
                ..g(SPLIT)
            },
        ),
        (
            "3legs-2groups-no-bounds",
            Form {
                tax: TaxRows::None,
                min: false,
                fee: FeeRows::None,
                ..g(SPLIT)
            },
        ),
        ("3legs-2groups-no-auditor", Form::new(SPLIT, false)),
        (
            "3legs-2groups-p2",
            Form {
                m: PoolMatrix::P2,
                ..g(SPLIT)
            },
        ),
    ]
}

/// rows, triples, weights, ring blocks' coefficients, statement bytes of a form
fn shape(f: Form) -> (usize, usize, u64, usize) {
    let (s, w) = fixture(f, words(f.tax), &AMOUNTS[..f.legs()], Lie::None);
    let ell = Params::proven().ell;
    let b = build(&s, Some(&w), ell);
    assert_eq!(b.check(), Ok(()), "{f:?}");
    (b.m(), b.triples.len(), b.nweights(), s.bytes().len())
}

/// today's op 11 with the auditor copy: rows, triples, weights, statement bytes, bound
fn base(aud: bool) -> (usize, usize, u64, usize, usize) {
    let (stmt, wit) = Fx::new(false, aud).note_out();
    let p = Params::proven();
    let s = pqz_stmt::pool::decode_pool(OP_O, &stmt).expect("decodes");
    let b = rel::build(&s, Some(&wit), p.ell).expect("builds");
    b.check().expect("the witness");
    let bound = max_proof_len_of(OP_O, &stmt).unwrap();
    let f = Flags {
        a: false,
        c: false,
        l: false,
        u: aud,
    };
    assert_eq!(
        rel::rows(PoolName::NoteOut, f, PoolMatrix::Mds, p.ell),
        Some(b.m())
    );
    assert_eq!(bound, p.max_len_rows(b.m()));
    (b.m(), b.triples.len(), b.nweights(), stmt.len(), bound)
}

/// one form's transaction [derived]. `v`, `u`: the packed sizes (PQP-0027), an opening 1,648 B stored and 1,632 B of ABI
/// beyond the empty one (the contract spec's section 10); state gas 1,530 per stored byte, 183,600 per SSTORE2 account,
/// 97,920 per new slot (EIP-8037); the calldata floor 15,000 + 64 per byte
fn fit(name: &str, legs: usize, groups: usize, stmt: usize, bound: usize) {
    let bits = pqz_stmt::LOG2Q as usize;
    let (u, v) = (N * bits / 8, 2 * bits);
    let pad = |x: usize| x.div_ceil(32) * 32;
    let taxed = legs > 1;
    // op 11's ABI (pqz-core/nethermind/pool_ceilings.py) and, taxed, 48 words: ten of the rule block, two key versions,
    // two empty envelopes (8), the fields of three more `v`-type and one more `u`-type members (10), three empty openings
    let abi = 1_444 + if taxed { 48 * 32 } else { 0 };
    let wire = pad(bound) + abi + groups * u + legs * 2 * pad(v);
    // the price of today's op 11 row (Cauchy, auditor): runs/2026-12-13-t30-calib.md, the only known one; the work and
    // codec of pool_ceilings.py (the design set's codec where the set has none)
    let price = [
        ("n2048", 4_581_000),
        ("n2304", 5_900_000),
        ("n2560", 4_937_000),
    ]
    .iter()
    .find(|x| NAME.starts_with(x.0))
    .unwrap()
    .1;
    let exec = 1_110_000 + 195_772 * groups + 3 * (5 + stmt + bound).div_ceil(32);
    for (key, open) in [("registry-key", false), ("opening token", true)] {
        if open && legs == 3 && groups == 1 {
            continue; // the relayer would hold the payment group's seed (the note's section 4.5)
        }
        let openings = if !open {
            0
        } else if taxed {
            // each leg's holder, and the auditor once per group
            legs + groups
        } else {
            2
        };
        // an opening token is OFFCHAIN: a single-key mldsa65 verdict (3,328 B), its dearest built form
        let cd = wire + openings * 1_632 + if open { 3_328 } else { 0 };
        let floor = 15_000 + 64 * cd;
        let standard = 15_000 + 16 * cd + exec + if open { 151_712 } else { price };
        let regular = floor.max(standard);
        let (blob, blobs, slots, placeholder) = if !taxed {
            let b = 16 + u + 3 * v + 32 + 33 + 16 + if open { u + 2 * 1_648 } else { 0 };
            (b, 1, 5, if open { u + v } else { v })
        } else {
            // PTX-0034's main and fee blobs without the sender's `u_f`, `v_f` (the pool has no sender group), one record
            // word per blob; every further leg a pending slot and its count (at most two new slots)
            let main = 112 + u + 4 * v + if open { 3 * 1_648 + 32 + 25 } else { 0 };
            let extra = legs - 2;
            let fee = extra * (2 * v + 32 + if open { groups * 1_648 } else { 0 })
                + if groups == 2 {
                    u + if open { 17 } else { 0 }
                } else {
                    0
                };
            (main + fee, groups, 5 + 2 * (legs - 1) + groups, 0)
        };
        let state = 1_530 * (blob + blobs) + 183_600 * blobs + 97_920 * slots;
        let cap = 1i64 << 24;
        println!(
            "{NAME} | {name} | {key} | {cd} | {regular} | {} | {} | {blob} | {placeholder} | {state} | {} | {}",
            cap - regular as i64,
            if open {
                "-".into()
            } else {
                (floor as i64 - (standard - price) as i64).to_string()
            },
            regular + state,
            60_000_000 - (regular + state) as i64,
        );
    }
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let p = Params::proven();
    let one = |f: Form| {
        let s = shape(f);
        (s.0, s.1, s.2, s.3, p.max_len_rows(s.0))
    };
    match a.first().map(String::as_str) {
        Some("counts") => {
            println!("{NAME} | n {} k {} t {} l {} | N {N}", p.n, p.k, p.t, p.ell);
            println!("form | rows | triples | constraint weights | witness cells (rows x l) | statement B | proof bound B");
            let row = |n: &str, x: (usize, usize, u64, usize, usize)| {
                println!(
                    "{n} | {} | {} | {} | {} | {} | {}",
                    x.0,
                    x.1,
                    x.2,
                    x.0 * p.ell,
                    x.3,
                    x.4
                )
            };
            row("base (op 11, auditor)", base(true));
            row("base (op 11, no auditor)", base(false));
            for (n, f) in forms() {
                row(n, one(f));
            }
        }
        Some("prove") => {
            let name = a.get(1).expect("a form");
            eprintln!("{NAME} {name}: proving");
            let (len, bound) = if name == "base" {
                let (stmt, wit) = Fx::new(false, true).note_out();
                let pf =
                    rel::prove(OP_O, &stmt, &wit, pool_spike::run::seed(), &p).expect("proves");
                assert!(rel::verify(OP_O, &stmt, &pf, &p));
                (pf.len(), base(true).4)
            } else {
                let f = forms().into_iter().find(|x| x.0 == name).expect("a form").1;
                let (s, w) = fixture(f, words(f.tax), &AMOUNTS[..f.legs()], Lie::None);
                let pf = prove(&s, &w);
                assert_eq!(verify(&s, &pf), None);
                (pf.len(), one(f).4)
            };
            assert!(len <= bound);
            println!("{NAME} | {name} | proof {len} B, verified | bound {bound} B");
        }
        Some("fit") => {
            println!(
                "set | form | key class | calldata B | regular gas | under 2^24 | op price that still leaves the floor \
                 binding | stored B | of it zero placeholder B | state gas | regular + state | under 60 M"
            );
            let b = base(true);
            fit("base", 1, 1, b.3, b.4);
            for n in ["2legs-1group", "3legs-1group", "3legs-2groups"] {
                let f = forms().into_iter().find(|x| x.0 == n).unwrap().1;
                let s = one(f);
                fit(n, f.legs(), f.groups.len(), s.3, s.4);
            }
        }
        _ => panic!("counts | prove <form> | fit"),
    }
}
