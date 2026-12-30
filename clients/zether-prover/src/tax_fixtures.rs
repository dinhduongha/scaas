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
use crate::tax::{Amounts, Block, Check, Equation, TaxStatement, PPM, W64};
use crate::tax_proof::hooks::{forge, Commitments, Edit, Forge};
use crate::tax_proof::TaxPayment;
use crate::zether::{Binding, Header, MultiTransferWitness};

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

pub(crate) const MERGED: &str = "tax: the merged check";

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

/// [`forged`] of the form with a second auditor under `y_c` (`None`: the built one), whose copy is of what the edit left of
/// leg 0's amount and `t_0`.
pub fn forged_as(
    g: &Gens<C>,
    y_c: Option<G<C>>,
    p: &TaxPayment<C>,
    mut how: Forge<C>,
    seed: u64,
) -> Pair {
    how.y_c = y_c;
    how.edit_second = how.edit_second.or_else(|| {
        Some(Box::new(|(y_c, c), _, w| {
            *c = generator::<C>() * w.v[0] + *y_c * w.t[0];
        }))
    });
    forged(g, p, how, seed)
}

/// Leg values, `b′ = 17` and the header's fee as field elements, `C_acc` fabricated so that the balance equation holds.
fn over(
    g: &Gens<C>,
    y_c: Option<G<C>>,
    b: &Block,
    v: Vec<Fr<C>>,
    class: u8,
    fee: Option<u128>,
    seed: u64,
) -> Pair {
    let mut p = payment(b, Amounts::default(), false, 0);
    let b_prime = fr(17);
    p.acc = acc_of(b_prime + v.iter().sum::<Fr<C>>() + fr(fee.unwrap_or(0)));
    p.tax_class = class;
    p.header.beneficiary = [0xbe; 32];
    let how = Forge {
        v: Some(v),
        b_prime: Some(b_prime),
        words: fee.map(|f| (9, word_of(f))).into_iter().collect(),
        ..Forge::default()
    };
    forged_as(g, y_c, &p, how, seed)
}

fn word_of(v: u128) -> [u8; 32] {
    let mut o = [0u8; 32];
    o[16..].copy_from_slice(&v.to_be_bytes());
    o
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
pub fn decoder_cases(g: &Gens<C>, y_c: Option<G<C>>) -> Vec<Case> {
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
            bad: over(g, y_c, &bad.0, v(&bad.0, bad.1), 2, None, 100 + i as u64),
            control: over(g, y_c, &top.0, v(&top.0, top.1), 16, None, 200 + i as u64),
        })
        .collect();
    let b = terms(t2, 0, None);
    let plain = |class, fee, seed| over(g, y_c, &b, v(&b, paid), class, fee, seed);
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
    // the domain and the length: a proof made over another op tag, another id or a longer statement (review OK-2)
    let p = payment(&b, amounts_of(paid), false, 1);
    let over_words = |words, tail| Forge {
        words,
        tail,
        ..Forge::default()
    };
    let (other_tag, other_id) = match y_c {
        None => (
            crate::zether::TransferMode::Hash.op_tag(),
            crate::curve::proof_system_id_multi::<C>(),
        ),
        Some(_) => (
            crate::tax::op_tag_tax(),
            crate::tax::proof_system_id_tax::<C>(),
        ),
    };
    for (check, refusal, how) in [
        (
            Check::OpTag,
            "opTag",
            over_words(vec![(0, other_tag)], vec![]),
        ),
        (
            Check::ProofSystemId,
            "proofSystemId",
            over_words(vec![(1, other_id)], vec![]),
        ),
        (
            Check::Length,
            "tax statement length",
            over_words(vec![], vec![0; 32]),
        ),
    ] {
        cases.push(Case {
            id: format!("{check:?}"),
            check,
            refusal,
            bad: forged_as(g, y_c, &p, how, 340),
            control: forged_as(g, y_c, &p, Forge::default(), 340),
        });
    }
    cases
}

/// ZTX-0013: per shift of rows 1 to 3 (`[minAmt]G`, `[T_lo]G` at `ρ_lo = 0`, `[F_lo]G` at `p_lo = 0`) a proof made for the
/// commitment without it: proven over words with the floor at 0, then the statement's word set, so the transcript holds the
/// floor and the range proof does not. The control is the same proof over the words it was made for.
pub fn shift_cases(g: &Gens<C>, y_c: Option<G<C>>) -> Vec<Case> {
    let max = W64 - 1;
    // (row, the block proven, the word index of the floor, its value in the statement)
    let rows: [(u8, &str, Block, usize, u128); 3] = [
        (
            1,
            "minAmt",
            terms([100_000, 0, 1_000_000, max], 0, None),
            23,
            500,
        ),
        (2, "T_lo", terms([0, 0, 1_000_000, max], 0, None), 20, 5),
        (
            3,
            "F_lo",
            terms([0, 0, 1_000_000, max], 0, Some([0, 0])),
            25,
            7,
        ),
    ];
    rows.into_iter()
        .enumerate()
        .map(|(i, (row, what, b, word, v))| {
            let p = payment(&b, amounts_of([1_000, 100, 50]), true, 60);
            let mut w = [0u8; 32];
            w[16..].copy_from_slice(&v.to_be_bytes());
            let seed = 900 + i as u64;
            let bad = Forge {
                words: vec![(word, w)],
                ..Forge::default()
            };
            Case {
                id: format!("{what} unshifted"),
                check: Check::Shift(row),
                refusal: MERGED,
                bad: forged_as(g, y_c, &p, bad, seed),
                control: forged_as(g, y_c, &p, Forge::default(), seed),
            }
        })
        .collect()
}

pub(crate) fn amounts_of(v: [u128; 3]) -> Amounts {
    let [n, t, f] = v;
    Amounts { n, t, f, fee: 0 }
}

/// A payment of 1,000 at 10 % with a hidden fee of 7 and a rest of 50.
pub(crate) fn plain_payment(auditor: bool) -> TaxPayment<C> {
    let b = terms([100_000, 0, 100_000, 0], 0, Some([0, 0]));
    payment(&b, amounts_of([1_000, 100, 7]), auditor, 50)
}

/// ZTX-0012: per equation of [`Equation`] a statement whose one value that equation ties is wrong, everything else true and
/// every range proof valid (review OC-1). What each would let through: E1 another account's debit, E2 a `D_out` no receiver
/// opens with, E3 a leg credited with another amount, E4 a debit below what is credited, E5 money from nothing, E6 and E6′ an
/// auditor copy of another amount, or one its key does not open.
pub fn sigma_cases(g: &Gens<C>, y_c: Option<G<C>>) -> Vec<Case> {
    use Equation::*;
    let delta = generator::<C>() * fr(5);
    let edits: Vec<(Equation, Edit<C>)> = vec![
        (
            E1,
            Box::new(move |st, w| {
                // the debit and the account under another key, C_acc fitted so that E5 holds for the witness's x
                let other = key(5).y;
                st.c_deb += (other - st.y_f) * w.s;
                st.acc.c += (other - st.y_f) * w.s;
                st.y_f = other;
            }),
        ),
        (
            E2,
            Box::new(move |st, w| {
                st.d_out += delta;
                st.acc.c -= delta * w.x;
            }),
        ),
        (
            E4,
            Box::new(move |st, w| {
                // debits 5 less than it credits and keeps the 5
                st.c_deb -= delta;
                w.b_prime += fr(5);
            }),
        ),
        (E5, Box::new(move |_, w| w.b_prime += fr(5))),
    ];
    // E3, E6 and E6′ hold per leg: one negative on each leg (review OA-1)
    let mut legs: Vec<(String, Equation, Edit<C>)> = Vec::new();
    for j in 0..3usize {
        legs.push((
            format!("E3_{j}"),
            E3,
            Box::new(move |st, _| st.legs[j].c_out += delta),
        ));
        legs.push((
            format!("E6_{j}"),
            E6,
            Box::new(move |st, _| st.legs[j].c_aud += delta),
        ));
        legs.push((
            format!("E6Prime_{j}"),
            E6Prime,
            Box::new(move |st, _| st.legs[j].d_aud += delta),
        ));
    }
    let edits: Vec<(String, Equation, Edit<C>)> = edits
        .into_iter()
        .map(|(e, f)| (format!("{e:?}"), e, f))
        .chain(legs)
        .collect();
    let p = plain_payment(true);
    let control = forged_as(g, y_c, &p, Forge::default(), 700);
    edits
        .into_iter()
        .enumerate()
        .map(|(i, (id, e, edit))| {
            let how = Forge {
                edit: Some(edit),
                ..Forge::default()
            };
            Case {
                id,
                check: Check::Sigma(e),
                refusal: MERGED,
                bad: forged_as(g, y_c, &p, how, 701 + i as u64),
                control: control.clone(),
            }
        })
        .collect()
}

/// ZTX-0016, CTR-ZTH-0037: per refusal by the points' bytes a statement with a proof over it: `s = 0`, a key `O`, `t_j = 0`,
/// a copy two legs share, and without the auditor a copy in the statement, a commitment or a response in the proof.
pub fn shape_cases(g: &Gens<C>, y_c: Option<G<C>>) -> Vec<Case> {
    let d_aud_zero = match y_c {
        None => "auditor on but D_aud = O",
        Some(_) => "D_aud = O",
    };
    let base = || generator::<C>();
    let zero = || Fr::<C>::zero();
    let o = || G::<C>::zero();
    let edit = |f: Edit<C>| Forge {
        edit: Some(f),
        ..Forge::default()
    };
    let commit = |f: Commitments<C>| Forge {
        commitments: Some(f),
        ..Forge::default()
    };
    // the copy of leg j under `t`, as the honest build makes it
    let copy = |st: &mut TaxStatement<C>, w: &mut MultiTransferWitness<C>, j: usize, t: Fr<C>| {
        w.t[j] = t;
        st.legs[j].c_aud = generator::<C>() * w.v[j] + st.y_a * t;
        st.legs[j].d_aud = generator::<C>() * t;
    };
    let off = "auditor off but C_aud or D_aud != O";
    let proof_off = "auditor off but A_aud, A_Daud or z_t != 0";
    let mut rows: Vec<(&str, bool, Check, &'static str, Forge<C>)> = vec![
        (
            "D_out = O",
            true,
            Check::DOutZero,
            "D_out = O",
            edit(Box::new(move |st, w| {
                w.s = zero();
                st.d_out = o();
                st.c_deb = base() * w.v.iter().sum::<Fr<C>>();
                for (l, v) in st.legs.iter_mut().zip(&w.v) {
                    l.c_out = base() * v;
                }
            })),
        ),
        (
            "Y_0 = O",
            true,
            Check::KeyZero,
            "Y = O",
            edit(Box::new(move |st, w| {
                st.legs[0].y_t = o();
                st.legs[0].c_out = base() * w.v[0];
            })),
        ),
        (
            "D_aud_1 = O",
            true,
            Check::DAudZero,
            d_aud_zero,
            edit(Box::new(move |st, w| copy(st, w, 1, zero()))),
        ),
    ];
    // every key and every leg's D_aud (review OA-1): Y_f, then Y_1 and Y_2 beside Y_0 above; D_aud_0 and D_aud_2
    rows.push((
        "Y_f = O",
        true,
        Check::KeyZero,
        "Y = O",
        edit(Box::new(move |st, w| {
            // the sender's key O and x = 0: its debit and account without their Y_f parts, so E1 and E5 hold
            st.acc.c -= st.acc.d * w.x;
            st.c_deb -= st.y_f * w.s;
            st.y_f = o();
            w.x = zero();
        })),
    ));
    for j in [1usize, 2] {
        let id = ["", "Y_1 = O", "Y_2 = O"][j];
        rows.push((
            id,
            true,
            Check::KeyZero,
            "Y = O",
            edit(Box::new(move |st, w| {
                st.legs[j].y_t = o();
                st.legs[j].c_out = base() * w.v[j];
            })),
        ));
    }
    for j in [0usize, 2] {
        let id = ["D_aud_0 = O", "", "D_aud_2 = O"][j];
        rows.push((
            id,
            true,
            Check::DAudZero,
            d_aud_zero,
            edit(Box::new(move |st, w| copy(st, w, j, zero()))),
        ));
    }
    for (j, k) in [(1, 0), (2, 0), (2, 1)] {
        let id = [
            "D_aud_1 = D_aud_0",
            "D_aud_2 = D_aud_0",
            "D_aud_2 = D_aud_1",
        ][j + k - 1];
        rows.push((
            id,
            true,
            Check::SharedCopy,
            "two legs share C_aud or D_aud",
            edit(Box::new(move |st, w| {
                let t = w.t[k];
                copy(st, w, j, t)
            })),
        ));
        let id = [
            "C_aud_1 = C_aud_0",
            "C_aud_2 = C_aud_0",
            "C_aud_2 = C_aud_1",
        ][j + k - 1];
        rows.push((
            id,
            true,
            Check::SharedCopy,
            "two legs share C_aud or D_aud",
            edit(Box::new(move |st, w| {
                // t_j with v_j + t_j·x_a = v_k + t_k·x_a
                let t = w.t[k] + (w.v[k] - w.v[j]) * key(9).x.inverse().expect("a key");
                copy(st, w, j, t)
            })),
        ));
    }
    for j in 0..3usize {
        let id = ["C_aud_0", "C_aud_1", "C_aud_2"][j];
        let f = edit(Box::new(move |st, _| st.legs[j].c_aud = base() * fr(7)));
        rows.push((id, false, Check::CopyWithoutAuditor, off, f));
        let id = ["D_aud_0", "D_aud_1", "D_aud_2"][j];
        let f = edit(Box::new(move |st, _| st.legs[j].d_aud = base() * fr(7)));
        rows.push((id, false, Check::CopyWithoutAuditor, off, f));
        let id = ["A_aud_0", "A_aud_1", "A_aud_2"][j];
        let f = commit(Box::new(move |l| l[j][2] = base() * fr(7)));
        rows.push((id, false, Check::ProofWithoutAuditor, proof_off, f));
        let id = ["A_Daud_0", "A_Daud_1", "A_Daud_2"][j];
        let f = commit(Box::new(move |l| l[j][3] = base() * fr(7)));
        rows.push((id, false, Check::ProofWithoutAuditor, proof_off, f));
    }
    // leg 0's D_aud, A_Daud and z_t are its second auditor's too: no field of the state's copy (SAU-0012)
    let own = ["D_aud_0", "A_Daud_0"];
    rows.retain(|r| y_c.is_none() || !own.contains(&r.0));
    let controls =
        [false, true].map(|a| forged_as(g, y_c, &plain_payment(a), Forge::default(), 750));
    let mut cases: Vec<Case> = rows
        .into_iter()
        .enumerate()
        .map(|(i, (id, auditor, check, refusal, how))| Case {
            id: id.into(),
            check,
            refusal,
            bad: forged_as(g, y_c, &plain_payment(auditor), how, 751 + i as u64),
            control: controls[usize::from(auditor)].clone(),
        })
        .collect();
    // z_tj is in no transcript but ρ's: anyone writes it into a finished proof
    let second = usize::from(y_c.is_some());
    for j in second..3 {
        let mut bad = controls[0].clone();
        let at = (6 + 5 * 3 + second) * 128 + 32 * (4 + 3 * j + 2);
        bad.1[at + 31] = 1;
        cases.push(Case {
            id: format!("z_t{j}"),
            check: Check::ProofWithoutAuditor,
            refusal: proof_off,
            bad,
            control: controls[0].clone(),
        });
    }
    cases
}

/// The token's own rules ([`TaxStatement::token_rules`]) broken alone in a statement with a proof over it. The verifier
/// accepts every one: a negative of a token rule is the token's test, never a verifier vector.
pub fn token_rule_pairs(g: &Gens<C>) -> Vec<(&'static str, Pair)> {
    let edit = |f: Edit<C>| Forge {
        edit: Some(f),
        ..Forge::default()
    };
    let rows: Vec<(&'static str, Edit<C>)> = vec![
        (
            "a payee word of another UA",
            Box::new(|st, _| st.block.payee = [1; 32]),
        ),
        (
            "a tax account word of another UA",
            Box::new(|st, _| st.block.tax_account = [1; 32]),
        ),
        (
            "a fee payee word of another UA",
            Box::new(|st, _| st.block.fee_payee = [1; 32]),
        ),
        (
            "direct with a binding word",
            Box::new(|st, _| st.header.binding = Binding::Unwrap([1; 32])),
        ),
        (
            "a memo hash of 0",
            Box::new(|st, _| st.header.memo_hash = [0; 32]),
        ),
        (
            "a fee without a beneficiary",
            Box::new(|st, w| {
                st.header.fee = 3;
                w.b_prime -= fr(3);
            }),
        ),
        ("an amount", Box::new(|st, _| st.header.amount = 1)),
        (
            "a recipient",
            Box::new(|st, _| st.header.recipient = [1; 32]),
        ),
        (
            "copies under a key that is not the token's",
            Box::new(|st, w| {
                st.y_a = key(8).y;
                for (l, (v, t)) in st.legs.iter_mut().zip(w.v.iter().zip(&w.t)) {
                    l.c_aud = generator::<C>() * v + st.y_a * t;
                }
            }),
        ),
    ];
    let mut pairs: Vec<_> = rows
        .into_iter()
        .enumerate()
        .map(|(i, (id, f))| (id, forged(g, &plain_payment(true), edit(f), 800 + i as u64)))
        .collect();
    let mut p = plain_payment(true);
    (p.payee.0, p.block.payee) = (key(9).y, key(9).ua());
    pairs.push((
        "the auditor's key as the payee's",
        forged(g, &p, Forge::default(), 820),
    ));
    let tag = Forge {
        words: vec![(5, [1; 32])],
        ..Forge::default()
    };
    pairs.push((
        "an unknown binding tag",
        forged(g, &plain_payment(true), tag, 821),
    ));
    pairs
}

/// ZTX-0015: per line of the rule one amount one unit outside it, `b′` valid but in the last; the control one unit inside.
pub fn rule_cases(g: &Gens<C>, y_c: Option<G<C>>) -> Vec<Case> {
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
    let build =
        |b: &Block, a, seed| forged_as(g, y_c, &payment(b, a, true, 1), Forge::default(), seed);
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
        bad: forged_as(g, y_c, &short, Forge::default(), 440),
        control: forged_as(g, y_c, &exact, Forge::default(), 441),
    });
    cases
}

/// ZTX-0015's wraparound rows: a leg that is a field element, no small integer, whose bound difference is the small
/// `Y ≡ 5` or `X ≡ 5 (mod r)`. Every other proof and the balance hold; the leg's own range proof alone refuses it. The
/// control is the honest leg beside it. Also the leg's value.
pub fn wrap_cases(g: &Gens<C>, y_c: Option<G<C>>) -> Vec<(Case, Fr<C>)> {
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
            bad: over(g, y_c, b, bad, 2, None, 500 + row as u64),
            control: over(g, y_c, b, honest, 2, None, 510 + row as u64),
        };
        (case, value)
    })
    .collect()
}

/// ZTX-0016: each pair of the sender's key and the three legs' made equal, the party words consistent, `(i, j)` in the id:
/// party `i` holds the key of party `j`, 0 the sender.
pub fn equal_key_cases(g: &Gens<C>, y_c: Option<G<C>>) -> Vec<Case> {
    let b = terms([100_000, 0, 100_000, 0], 0, Some([0, 0]));
    let a = Amounts {
        n: 1_000,
        t: 100,
        f: 7,
        fee: 0,
    };
    let p = payment(&b, a, false, 1);
    let control = forged_as(g, y_c, &p, Forge::default(), 600);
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
                bad: forged_as(g, y_c, &q, Forge::default(), 601 + (4 * i + j) as u64),
                control: control.clone(),
            }
        })
        .collect()
}
