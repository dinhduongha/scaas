// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Test-only (feature `test-hooks`): the taxed payment's fixtures that no honest build gives (spec
//! 2026-12-22-zether-taxed-payment, ZTX-0011, ZTX-0015, ZTX-0016). Each is a statement and a proof made over it, refused by
//! one check and accepted by the verifier without that check, beside a control through the same forging prover. The tests
//! verify them and `zether-cli tax-vectors` writes them for forge. Keys are the test seed's; nothing here is a secret.

use ark_ff::{Field, Zero};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;

use crate::bulletproofs::Gens;
use crate::curve::{generator, ua_of, Bls12381, Fr, G};
use crate::elgamal::Ciphertext;
use crate::keys::ZetherKey;
use crate::tax::{Amounts, Block, Check, PPM, W64};
use crate::tax_proof::hooks::{forge, Forge};
use crate::tax_proof::TaxPayment;
use crate::zether::{Binding, Header};

type C = Bls12381;

/// A statement and its proof.
pub type Pair = (Vec<u8>, Vec<u8>);

pub struct Case {
    pub id: String,
    /// The one check that refuses it.
    pub check: Check,
    /// That refusal's text in the reference verifier.
    pub refusal: &'static str,
    pub bad: Pair,
    pub control: Pair,
}

const MERGED: &str = "tax: the merged check";

pub fn fr(v: u128) -> Fr<C> {
    Fr::<C>::from(v)
}

/// Account 0 the sender, 1 the payee, 2 the tax account, 3 the fee payee, 9 the auditor.
pub fn key(account: u32) -> ZetherKey<C> {
    ZetherKey::conf(&[7u8; 64], 60, account).expect("a test key")
}

/// `acc` as an encryption of the field element `a` to account 0.
pub fn acc_of(a: Fr<C>) -> Ciphertext<C> {
    let (g, r) = (generator::<C>(), fr(987_654_321));
    Ciphertext {
        c: g * a + key(0).y * r,
        d: g * r,
    }
}

/// A payment of `a` from account 0 to 1, 2 and, with a fee leg, 3 under `b`'s terms, the party words set; the balance leaves
/// `b′ = extra` as far as a `u64` holds it.
pub fn payment(b: &Block, a: Amounts, auditor: bool, extra: u64) -> TaxPayment<C> {
    let (payee, tax, fee_payee) = (key(1), key(2), key(3));
    let fee_leg = b.fee_leg();
    let balance = a.total().saturating_add(extra as u128).min(W64 - 1) as u64;
    TaxPayment {
        header: Header {
            chain_id: 31337,
            chain_uid: [0x24; 32],
            token: [0x11; 20],
            binding: if auditor {
                Binding::Relayed([0x5d; 32])
            } else {
                Binding::Direct
            },
            send_counter: 3,
            acc_seq: 5,
            fee: a.fee.min(W64 - 1) as u64,
            beneficiary: if a.fee == 0 { [0; 32] } else { [0xbe; 32] },
            amount: 0,
            recipient: [0; 32],
            salt: [0; 16],
            memo_hash: [0; 32],
            valid_until_block: 1_000,
        },
        block: Block {
            payee: payee.ua(),
            tax_account: tax.ua(),
            fee_payee: if fee_leg { fee_payee.ua() } else { [0; 32] },
            env_hash: [0; 32],
            ..b.clone()
        },
        tax_class: 2,
        payee: (payee.y, a.n),
        tax: (tax.y, a.t),
        relay_fee: fee_leg.then_some((fee_payee.y, a.f)),
        token_auditor: if auditor { key(9).y } else { G::<C>::zero() },
        auditor,
        acc: acc_of(Fr::<C>::from(balance)),
        balance,
        reference: None,
        envelopes: Vec::new(),
    }
}

/// [`forge`] from account 0 with a seeded random source.
pub fn forged(g: &Gens<C>, p: &TaxPayment<C>, how: Forge<C>, seed: u64) -> Pair {
    forge(g, &key(0), p, how, &mut ChaCha20Rng::seed_from_u64(seed)).expect("the forging prover")
}

/// Leg values, `b′ = 17` and the header's fee as field elements, `C_acc` fabricated so that the balance equation holds.
fn over(g: &Gens<C>, b: &Block, v: Vec<Fr<C>>, class: u8, fee: Option<u128>, seed: u64) -> Pair {
    let mut p = payment(b, Amounts::default(), false, 0);
    let b_prime = fr(17);
    p.acc = acc_of(b_prime + v.iter().sum::<Fr<C>>() + fr(fee.unwrap_or(0)));
    p.tax_class = class;
    p.header.beneficiary = [0xbe; 32];
    let how = Forge {
        v: Some(v),
        b_prime: Some(b_prime),
        fee,
    };
    forged(g, &p, how, seed)
}

/// `(lo, floor, hi, cap)`, `minAmt`, and the fee words of a block with a fee leg.
pub fn terms(t: [u128; 4], min_amt: u128, fee: Option<[u128; 2]>) -> Block {
    Block {
        tax_rate_lo: t[0],
        tax_floor: t[1],
        tax_rate_hi: t[2],
        tax_cap: t[3],
        min_amt,
        fee_payee: [u8::from(fee.is_some()); 32],
        fee_rate_lo: fee.map_or(0, |f| f[0]),
        fee_floor: fee.map_or(0, |f| f[1]),
        ..Block::default()
    }
}

/// ZTX-0011: per check of the decoder the word out of its range, amounts valid under it, the proof made over it. The control
/// is the word at its top.
pub fn decoder_cases(g: &Gens<C>) -> Vec<Case> {
    let max = W64 - 1;
    let v = |b: &Block, v: [u128; 3]| -> Vec<Fr<C>> {
        let m = 2 + usize::from(b.fee_leg());
        v[..m].iter().map(|x| fr(*x)).collect()
    };
    let open = [0, 0, PPM, max];
    let t2 = [80_000, 0, 100_000, 0];
    let paid = [1_000, 90, 0];
    type Setting = (Block, [u128; 3]);
    let words: Vec<(Check, &'static str, Setting, Setting)> = vec![
        (
            Check::TaxRateLo,
            "tax: taxRateLo",
            (terms([PPM + 1, 0, PPM, 100], 0, None), [1_000, 1_000, 0]),
            (terms([PPM, 0, PPM, 100], 0, None), [1_000, 1_000, 0]),
        ),
        (
            Check::TaxFloor,
            "tax: taxFloor",
            (terms([0, W64, PPM, max], 0, None), [9, W64 + 5, 0]),
            (terms([0, max, PPM, max], 0, None), [9, max, 0]),
        ),
        (
            Check::TaxRateHi,
            "tax: taxRateHi",
            (terms([80_000, 0, PPM + 1, 0], 0, None), paid),
            (terms([80_000, 0, PPM, 0], 0, None), paid),
        ),
        (
            Check::TaxCap,
            "tax: taxCap",
            (terms([80_000, 0, 100_000, W64], 0, None), paid),
            (terms([80_000, 0, 100_000, max], 0, None), paid),
        ),
        (
            Check::MinAmt,
            "tax: minAmt",
            (terms(open, W64, None), [W64 + 7, 5, 0]),
            (terms(open, max, None), [max, 5, 0]),
        ),
        (
            Check::FeeRateLo,
            "tax: feeRateLo",
            (terms(open, 0, Some([PPM + 1, 0])), [1_000, 5, 1_000]),
            (terms(open, 0, Some([PPM, 0])), [1_000, 5, 1_000]),
        ),
        (
            Check::FeeFloor,
            "tax: feeFloor",
            (terms(open, 0, Some([0, W64])), [1_000, 5, W64 + 1]),
            (terms(open, 0, Some([0, max])), [1_000, 5, max]),
        ),
        (
            Check::FeeWords,
            "tax: a fee word without a fee leg",
            (
                Block {
                    fee_floor: 1,
                    ..terms(t2, 0, None)
                },
                paid,
            ),
            (terms(t2, 0, None), paid),
        ),
        (
            Check::FeeWords,
            "tax: a fee word without a fee leg",
            (
                Block {
                    fee_rate_lo: 1,
                    ..terms(t2, 0, None)
                },
                paid,
            ),
            (terms(t2, 0, None), paid),
        ),
    ];
    let mut cases: Vec<Case> = words
        .into_iter()
        .enumerate()
        .map(|(i, (check, refusal, bad, top))| Case {
            id: format!("{check:?} {}", i + 1),
            check,
            refusal,
            bad: over(g, &bad.0, v(&bad.0, bad.1), 2, None, 100 + i as u64),
            control: over(g, &top.0, v(&top.0, top.1), 16, None, 200 + i as u64),
        })
        .collect();
    let b = terms(t2, 0, None);
    let plain = |class, fee, seed| over(g, &b, v(&b, paid), class, fee, seed);
    for class in [0, 17] {
        cases.push(Case {
            id: format!("TaxClass {class}"),
            check: Check::TaxClass,
            refusal: "tax: taxClass",
            bad: plain(class, None, 300 + class as u64),
            control: plain(1, None, 320),
        });
    }
    cases.push(Case {
        id: "Fee".into(),
        check: Check::Fee,
        refusal: "tax: fee >= 2^64",
        bad: plain(1, Some(W64), 330),
        control: plain(1, Some(max), 331),
    });
    cases
}

/// ZTX-0015: per line of the rule one amount one unit outside it, `b′` valid but in the last; the control one unit inside.
pub fn rule_cases(g: &Gens<C>) -> Vec<Case> {
    let max = W64 - 1;
    let a = |n, t, f| Amounts { n, t, f, fee: 0 };
    let (t1, t3) = ([100_000, 0, 100_000, 0], [0, 5, PPM, max]);
    let rows = [
        (
            "(M) N = minAmt - 1",
            1,
            terms(t1, 500, None),
            a(499, 49, 0),
            a(500, 50, 0),
        ),
        (
            "(L) T one below a floor",
            2,
            terms(t3, 0, None),
            a(1_000, 4, 0),
            a(1_000, 5, 0),
        ),
        (
            "(F) F one below a floor",
            3,
            terms(t1, 0, Some([0, 7])),
            a(1_000, 100, 6),
            a(1_000, 100, 7),
        ),
        (
            "(L) T one below a rate",
            5,
            terms(t1, 0, None),
            a(1_000, 99, 0),
            a(1_000, 100, 0),
        ),
        (
            "(U) T one above",
            6,
            terms(t1, 0, None),
            a(1_000, 101, 0),
            a(1_000, 100, 0),
        ),
        (
            "(F) F one below a rate",
            7,
            terms(t1, 500, Some([10_000, 0])),
            a(1_000, 100, 9),
            a(1_000, 100, 10),
        ),
    ];
    let build = |b: &Block, a, seed| forged(g, &payment(b, a, true, 1), Forge::default(), seed);
    let mut cases: Vec<Case> = rows
        .into_iter()
        .enumerate()
        .map(|(i, (id, row, b, out, inside))| Case {
            id: id.into(),
            check: Check::Range(row),
            refusal: MERGED,
            bad: build(&b, out, 400 + i as u64),
            control: build(&b, inside, 420 + i as u64),
        })
        .collect();
    // the balance one short: the sender holds N + T - 1
    let b = terms(t1, 0, None);
    let exact = payment(&b, a(1_000, 100, 0), true, 0);
    let mut short = exact.clone();
    short.balance -= 1;
    short.acc = acc_of(Fr::<C>::from(short.balance));
    cases.push(Case {
        id: "the balance one short".into(),
        check: Check::Range(4),
        refusal: MERGED,
        bad: forged(g, &short, Forge::default(), 440),
        control: forged(g, &exact, Forge::default(), 441),
    });
    cases
}

/// ZTX-0015's wraparound rows: a leg that is a field element, no small integer, whose bound difference is the small
/// `Y ≡ 5` or `X ≡ 5 (mod r)`. Every other proof and the balance hold; the leg's own range proof alone refuses it. The
/// control is the honest leg beside it. Also the leg's value.
pub fn wrap_cases(g: &Gens<C>) -> Vec<(Case, Fr<C>)> {
    let t1 = [100_000, 0, 100_000, 0];
    let inv = |v: u128| fr(v).inverse().expect("not 0");
    let k = fr(5) - fr(PPM - 1);
    let t = (k + fr(100_000 * 1_000)) * inv(PPM); // Y = 10^6·T + 10^6 − 1 − ρ·N = 5 at N = 1,000
    let f = (k + fr(10_000 * 1_000)) * inv(PPM); // X = 10^6·F + 10^6 − 1 − p·N = 5
    let n = (fr(100 * PPM) - k) * inv(100_000); // Y = 5 for N at T = 100
    let (n0, t0, f0) = (fr(1_000), fr(100), fr(10));
    let fee = terms(t1, 0, Some([10_000, 0]));
    let no_fee = terms(t1, 0, None);
    [
        ("T*", 2, &no_fee, t, vec![n0, t], vec![n0, t0]),
        ("F*", 3, &fee, f, vec![n0, t0, f], vec![n0, t0, f0]),
        ("N*", 1, &no_fee, n, vec![n, t0], vec![n0, t0]),
    ]
    .into_iter()
    .map(|(id, row, b, value, bad, honest)| {
        let case = Case {
            id: id.into(),
            check: Check::Range(row),
            refusal: MERGED,
            bad: over(g, b, bad, 2, None, 500 + row as u64),
            control: over(g, b, honest, 2, None, 510 + row as u64),
        };
        (case, value)
    })
    .collect()
}

/// ZTX-0016: each pair of the sender's key and the three legs' made equal, the party words consistent, `(i, j)` in the id:
/// party `i` holds the key of party `j`, 0 the sender.
pub fn equal_key_cases(g: &Gens<C>) -> Vec<Case> {
    let b = terms([100_000, 0, 100_000, 0], 0, Some([0, 0]));
    let a = Amounts {
        n: 1_000,
        t: 100,
        f: 7,
        fee: 0,
    };
    let p = payment(&b, a, false, 1);
    let control = forged(g, &p, Forge::default(), 600);
    let keys = [0, 1, 2, 3].map(|i| key(i).y);
    [(1, 0), (2, 0), (3, 0), (2, 1), (3, 1), (3, 2)]
        .into_iter()
        .map(|(i, j)| {
            let mut q = p.clone();
            let (y, ua) = (keys[j], ua_of::<C>(&keys[j]));
            match i {
                1 => (q.payee.0, q.block.payee) = (y, ua),
                2 => (q.tax.0, q.block.tax_account) = (y, ua),
                _ => (q.relay_fee, q.block.fee_payee) = (Some((y, a.f)), ua),
            }
            Case {
                id: format!("{i} = {j}"),
                check: Check::EqualKeys,
                refusal: "tax: two equal keys",
                bad: forged(g, &q, Forge::default(), 601 + (4 * i + j) as u64),
                control: control.clone(),
            }
        })
        .collect()
}
