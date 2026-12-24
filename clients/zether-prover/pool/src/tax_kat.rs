// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Test only (feature `test-hooks`): the taxed withdraw's vector rows (spec 2026-12-22-zether-pool-taxed-payment §5), for the
//! generator (`zether-pool-vectors tax`) and the wasm32 smoke. Seeded calls over the INSECURE test string; every row is judged
//! by the reference verifier when made. UNAUDITED.

use crate::kat::{domain, var, withdraw_wit, FEE};
use crate::plonk::{cp, fr_bytes, g1_bytes, ProvingKey, VerifyingKey};
use crate::sigma::{zether_ua, OpeningPok, Record, SigmaError};
use crate::tax_ctx::{
    prove_tax_withdraw_traced, verify_tax_withdraw, Payment, TaxWithdrawProof, TaxWithdrawStmt,
};
use crate::tax_range::ranged::{self, Proof};
use crate::tax_sigma::{link, Parties, TaxCredit, TaxEq, TaxForge, TaxSigma, TaxSkip};
use ark_bls12_381::{Fr, G1Affine};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{One, Zero};
use serde_json::{json, Value};
use zether_prover::tax::{Block, Check, PPM, W64};
use zether_prover::tax_build::{kem_public_key, EnvelopeTo, PayRef, Role};

const MAX: u128 = u64::MAX as u128;
const DIGEST: [u8; 32] = [0xd1; 32];

fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn fr(x: &Fr) -> String {
    hx(&fr_bytes(x))
}

fn g1(p: &G1Affine) -> String {
    hx(&g1_bytes(p))
}

fn g1s(p: &[G1Affine]) -> Vec<String> {
    p.iter().map(g1).collect()
}

fn f(x: u64) -> Fr {
    Fr::from(x)
}

/// Account `i`'s key: 0 the payee, 1 the tax account, 2 the fee payee, 3 another account, 9 the auditor.
fn key(i: u64) -> G1Affine {
    (G1Affine::generator() * f(0x7ec0 + i)).into_affine()
}

fn with_parties(b: Block, fee_leg: bool) -> Block {
    let ua = |i| zether_ua(&key(i));
    Block {
        payee: ua(0),
        tax_account: ua(1),
        fee_payee: if fee_leg { ua(2) } else { [0; 32] },
        ..b
    }
}

/// The transcript of a link or a PoK: every absorb with the state after it, the state after the challenge, `e`.
pub fn record_json(r: &Record) -> Value {
    json!({"init": r.init, "absorbs": r.absorbs.iter().zip(&r.states).map(|((l, d), s)| {
        json!({"label": l, "data": hx(d), "st": hx(s)})
    }).collect::<Vec<_>>(), "stAfterChallenge": hx(r.states.last().unwrap()),
        "e": fr(&r.e.expect("a challenge"))})
}

fn words_json(b: &Block) -> Value {
    let n = |x: u128| x.to_string();
    json!({"payee": hx(&b.payee), "taxAccount": hx(&b.tax_account), "feePayee": hx(&b.fee_payee),
        "taxRateLo": n(b.tax_rate_lo), "taxFloor": n(b.tax_floor), "taxRateHi": n(b.tax_rate_hi),
        "taxCap": n(b.tax_cap), "minAmt": n(b.min_amt), "feeRateLo": n(b.fee_rate_lo), "feeFloor": n(b.fee_floor)})
}

fn credit_json(c: &TaxCredit) -> Value {
    json!({"dW": g1(&c.d_w), "cCpW": g1(&c.ccp_w), "legs": c.legs.iter().map(|l| {
        json!({"c": g1(&l.c), "cA": g1(&l.c_a), "dA": g1(&l.d_a), "V": g1(&l.v)})
    }).collect::<Vec<_>>()})
}

fn sigma_json(s: &TaxSigma) -> Value {
    json!({"a1": g1(&s.a1), "a5": g1(&s.a5), "legs": s.legs.iter().map(|l| {
        json!({"a2": g1(&l.a2), "a3": g1(&l.a3), "a4": g1(&l.a4), "a6": g1(&l.a6), "zV": fr(&l.z_v), "zT": fr(&l.z_t),
            "zG": fr(&l.z_g)})
    }).collect::<Vec<_>>(), "zS": fr(&s.z_s), "zR0": fr(&s.z_r0), "zR1": fr(&s.z_r1)})
}

fn pok_json(p: &OpeningPok) -> Value {
    json!({"a": g1(&p.a), "zV": fr(&p.z_v), "zR0": fr(&p.z_r0), "zR1": fr(&p.z_r1)})
}

fn domain_json() -> Value {
    let d = domain();
    json!({"chainUid": hx(&d.chain_uid), "chainId": d.chain_id, "token": hx(&d.token)})
}

// ---- tax_proofs.json ----

/// The KEM seed of role `i`.
pub fn kem_seed(i: u8) -> [u8; 96] {
    std::array::from_fn(|j| 0x40 + 16 * i + (j / 32) as u8)
}

pub fn reference() -> PayRef {
    PayRef {
        salt: [0x51; 32],
        pay_no: [0x4e; 32],
    }
}

type Pair<'a> = &'a dyn Fn(u8) -> Result<(ProvingKey, VerifyingKey), String>;

/// `tax_proofs.json`: each tax mode and fee mode of ZTX-0013's table with and without the auditor copies, on circuit 9
/// (`LINEAGE` with the auditor link) and 12 (`CREATOR`) in turn, with both envelopes, the payee's alone and none in turn.
pub fn proofs(pair: Pair) -> Result<Value, String> {
    let e = |x: SigmaError| format!("{x:?}");
    let keys = [(9u8, pair(9)?), (12, pair(12)?)];
    let taxes = [
        ("T1 exact", (100_000, 0, 100_000, 0), 40),
        ("T2 bounded", (50_000, 3, 200_000, 7), 40),
        ("T2 without a cap", (50_000, 3, PPM, MAX), 40),
        ("T3", (0, 5, PPM, MAX), 40),
    ];
    let fees = [
        ("no fee leg", None, 0),
        ("fee (c)", Some((0, 3)), 4),
        ("fee (d)", Some((10_000, 0)), 4),
    ];
    let kem = |i: u8| kem_public_key(&kem_seed(i));
    let all = [(Role::Payee, 0u8, 3u64), (Role::TaxAccount, 1, 8)].map(|(role, i, v)| EnvelopeTo {
        role,
        kem_version: v,
        kem_pk: kem(i),
    });
    let m = reference();
    let mut rows = vec![];
    for (i, (tax, (lo, floor, hi, cap), t)) in taxes.into_iter().enumerate() {
        for (j, (fee, words, amount)) in fees.into_iter().enumerate() {
            for copies in [false, true] {
                let n = rows.len();
                let (id, (pk, vk)) = &keys[(i + j + usize::from(copies)) % 2];
                let (fee_rate_lo, fee_floor) = words.unwrap_or((0, 0));
                let block = with_parties(
                    Block {
                        tax_rate_lo: lo,
                        tax_floor: floor,
                        tax_rate_hi: hi,
                        tax_cap: cap,
                        min_amt: 100,
                        fee_rate_lo,
                        fee_floor,
                        pay_id: m.pay_id(),
                        ..Block::default()
                    },
                    words.is_some(),
                );
                let st = TaxWithdrawStmt {
                    domain: domain(),
                    pool_id: f(0x9001),
                    relayer: [0x22; 32],
                    fee: FEE,
                    valid_until: 500_000,
                    delivery_hash: [0xde; 32],
                    keys: (0..2 + u64::from(words.is_some())).map(key).collect(),
                    block,
                    tax_class: 1 + (n % 16) as u8,
                    y_a: Some(key(9)),
                    key_epoch: 3,
                    credit_copies: copies,
                };
                let envelopes = &all[..[2, 1, 0][n % 3]];
                let split = [400, t, amount];
                let pay = Payment {
                    split,
                    reference: Some(&m),
                    envelopes,
                };
                let mut wit = withdraw_wit();
                wit.w = split.iter().sum();
                let v = wit.v;
                let seed = [0x60 + n as u8; 32];
                let forge = TaxForge::default();
                let (out, _) =
                    prove_tax_withdraw_traced(pk, var(*id), &st, wit, &pay, Some(seed), &forge)
                        .map_err(e)?;
                verify_tax_withdraw(vk, var(*id), &st, &out).map_err(e)?;
                let mut row = proof_json(*id, vk, &st, &out)?;
                row["id"] = json!(format!(
                    "{tax}, {fee}, {} copies",
                    if copies { "with" } else { "no" }
                ));
                row["seed"] = json!(seed[0]);
                row["witness"] = json!({"v": v.to_string(), "N": split[0].to_string(), "T": split[1].to_string(),
                    "F": split[2].to_string()});
                rows.push(row);
            }
        }
    }
    let note = withdraw_wit();
    Ok(json!({
        "srs": "test-insecure",
        "reference": {"salt": hx(&m.salt), "payNo": hx(&m.pay_no), "payId": hx(&m.pay_id())},
        "kem": (0..2).map(|i| json!({"role": i, "kemSeed": hx(&kem_seed(i)), "kemPk": hx(&kem(i))})).collect::<Vec<_>>(),
        "note": {"ask": fr(&note.ask), "nk": fr(&note.nk), "rho": fr(&note.rho)},
        "rows": rows,
    }))
}

fn proof_json(
    id: u8,
    vk: &VerifyingKey,
    st: &TaxWithdrawStmt,
    o: &TaxWithdrawProof,
) -> Result<Value, String> {
    let p = &o.public;
    let version = |r| {
        let e = o.envelopes.iter().find(|e| e.role == r);
        e.map_or(0, |e| e.kem_version)
    };
    let has = |r| o.envelopes.iter().any(|e| e.role == r);
    let mut data = vec![];
    for e in &o.envelopes {
        data.extend_from_slice(&e.bytes);
        data.extend_from_slice(&e.kem_version.to_be_bytes());
    }
    let parties = st.parties(vk.cp_bases()[0]).map_err(|x| format!("{x:?}"))?;
    let mut args = words_json(&st.block);
    let more = json!({"root": fr(&p.root), "aspRoot": fr(&p.asp_root), "nullifier": fr(&p.nf),
        "changeLeaf": fr(&p.change_leaf), "wMemo": fr(&p.wmemo), "relayer": hx(&st.relayer), "fee": st.fee.to_string(),
        "validUntilBlock": st.valid_until.to_string(), "payId": hx(&st.block.pay_id), "taxClass": st.tax_class,
        "kemVersionPayee": version(Role::Payee).to_string(), "kemVersionTax": version(Role::TaxAccount).to_string()});
    args.as_object_mut()
        .expect("an object")
        .extend(more.as_object().expect("an object").clone());
    let mut row = json!({
        "circuitId": id, "domain": domain_json(), "poolId": fr(&st.pool_id), "deliveryHash": hx(&st.delivery_hash),
        "keys": g1s(&st.keys), "auditorKey": st.y_a.as_ref().map(g1), "keyEpoch": st.key_epoch,
        "creditCopies": st.credit_copies,
        "args": args,
        "digest": hx(&o.digest), "ctx": fr(&p.ctx),
        "public": p.inputs(var(id)).iter().map(fr).collect::<Vec<_>>(),
        "proof": hx(&o.proof.to_bytes()),
        "credit": credit_json(&o.credit), "sigma": sigma_json(&o.sigma), "pok": pok_json(&o.pok),
        "rangeProofs": hx(&o.range_proofs),
        "envelopes": o.envelopes.iter().map(|e| json!({"role": e.role as u8, "kemVersion": e.kem_version.to_string(),
            "bytes": hx(&e.bytes)})).collect::<Vec<_>>(),
        "splitMemo": hx(&o.split_memo),
        // ZPX-0012
        "stored": {"creditRecord": hx(&o.credit.record(&parties)), "taxRecord": {"taxClass": st.tax_class,
            "feeLeg": st.block.fee_leg(), "auditorOn": st.credit_copies, "envelopePayee": has(Role::Payee),
            "envelopeTax": has(Role::TaxAccount), "envelopeData": hx(&data)}},
    });
    if let Some(l) = &o.link {
        row["auditorLink"] = json!({"cA": g1(&l.c_a), "dA": g1(&l.d_a), "cCp": g1(&l.ccp), "a1": g1(&l.a1),
            "a2": g1(&l.a2), "a3": g1(&l.a3), "zL": fr(&l.z_l), "zT": fr(&l.z_t), "zR0": fr(&l.z_r0),
            "zR1": fr(&l.z_r1), "pok": pok_json(&l.pok)});
    }
    Ok(row)
}

// ---- tax_negative.json ----

fn parties(fee_leg: bool, copies: bool, bases: cp::Bases) -> Parties {
    Parties {
        domain: domain(),
        legs: (0..2 + u64::from(fee_leg))
            .map(|i| (key(i), zether_ua(&key(i))))
            .collect(),
        y_a: copies.then(|| key(9)),
        key_epoch: 3,
        bases,
    }
}

fn link_json(p: &Parties, b: &Block, o: &Proof) -> Value {
    json!({"keys": p.legs.iter().map(|l| g1(&l.0)).collect::<Vec<_>>(), "auditorKey": p.y_a.as_ref().map(g1),
        "keyEpoch": p.key_epoch, "words": words_json(b), "credit": credit_json(&o.credit), "sigma": sigma_json(&o.sigma),
        "rangeProofs": hx(&o.ranges)})
}

struct Negatives {
    bases: cp::Bases,
    rows: Vec<Value>,
}

/// One refused row: what is changed in its positive, the answer, and the check whose absence takes it.
struct Case<'a> {
    id: &'a str,
    of: &'a str,
    parties: Parties,
    block: Block,
    v: Vec<Fr>,
    w: Fr,
    forge: TaxForge,
    edit: Option<fn(&mut Proof)>,
    want: SigmaError,
    skip: Option<TaxSkip>,
}

impl Negatives {
    fn good(&mut self, id: &str, p: &Parties, b: &Block, v: &[Fr]) -> Result<(), String> {
        let w = v.iter().sum();
        let o = ranged::prove(p, &DIGEST, b, v, w, 7, &TaxForge::default())
            .map_err(|e| format!("{id}: {e:?}"))?;
        ranged::verify(p, &DIGEST, b, &o, &TaxSkip::default())
            .map_err(|e| format!("{id}: {e:?}"))?;
        let mut row = link_json(p, b, &o);
        row["id"] = json!(id);
        self.rows.push(row);
        Ok(())
    }

    fn bad(&mut self, c: Case) -> Result<(), String> {
        let (p, b) = (&c.parties, &c.block);
        if !self.rows.iter().any(|r| r["id"] == c.of) {
            return Err(format!("{}: no positive {}", c.id, c.of));
        }
        let mut o = ranged::prove(p, &DIGEST, b, &c.v, c.w, 7, &c.forge)
            .map_err(|e| format!("{}: {e:?}", c.id))?;
        if let Some(edit) = c.edit {
            edit(&mut o);
        }
        let r = ranged::verify(p, &DIGEST, b, &o, &TaxSkip::default());
        if r != Err(c.want) {
            return Err(format!("{}: {r:?}", c.id));
        }
        // the check named is the one that refuses it
        if let Some(skip) = &c.skip {
            ranged::verify(p, &DIGEST, b, &o, skip).map_err(|e| format!("{}: {e:?}", c.id))?;
        }
        let mut row = link_json(p, b, &o);
        row["id"] = json!(c.id);
        row["of"] = json!(c.of);
        row["refused"] = match c.want {
            SigmaError::Tax(name) => json!(name),
            e => json!(format!("{e:?}")),
        };
        self.rows.push(row);
        Ok(())
    }
}

/// `tax_negative.json`: links with their range proofs over a fixed digest, without a PLONK proof; `bases` are circuit 8's.
pub fn negatives(bases: cp::Bases) -> Result<Value, String> {
    let mut g = Negatives {
        bases,
        rows: vec![],
    };
    let unchecked = || TaxForge {
        unchecked: true,
        ..TaxForge::default()
    };
    let of_check = |c| TaxSkip {
        check: Some(c),
        ..TaxSkip::default()
    };
    let t1 = with_parties(
        Block {
            tax_rate_lo: 100_000,
            tax_rate_hi: 100_000,
            min_amt: 500,
            fee_rate_lo: 10_000,
            ..Block::default()
        },
        true,
    );
    let t3 = |fee_leg| {
        with_parties(
            Block {
                tax_rate_hi: PPM,
                tax_cap: MAX,
                ..Block::default()
            },
            fee_leg,
        )
    };
    let v = |n, t, x| vec![f(n), f(t), f(x)];
    let honest = v(1_000, 100, 10);
    let sum = |v: &[Fr]| v.iter().sum::<Fr>();
    let on = parties(true, true, bases);
    let off = parties(true, false, bases);
    let two = parties(false, true, bases);
    g.good("T1, three legs, copies", &on, &t1, &honest)?;
    g.good("T3, three legs, copies", &on, &t3(true), &honest)?;
    g.good("T3, three legs", &off, &t3(true), &honest)?;
    g.good("T3, two legs, copies", &two, &t3(false), &honest[..2])?;

    // every equation of the link
    let case = |id, of| Case {
        id,
        of,
        parties: on.clone(),
        block: t3(true),
        v: honest.clone(),
        w: sum(&honest),
        forge: TaxForge::default(),
        edit: None,
        want: SigmaError::BadTaxSigma,
        skip: None,
    };
    let three = "T3, three legs, copies";
    for (id, eq, leg) in [
        ("L1", TaxEq::L1, 0),
        ("L2, leg 0", TaxEq::L2, 0),
        ("L3, leg 1", TaxEq::L3, 1),
        ("L4, leg 2", TaxEq::L4, 2),
        ("L6, leg 1", TaxEq::L6, 1),
    ] {
        g.bad(Case {
            forge: TaxForge {
                bump: Some((eq, leg)),
                ..TaxForge::default()
            },
            skip: Some(TaxSkip {
                eq: Some(eq),
                ..TaxSkip::default()
            }),
            ..case(id, three)
        })?;
    }
    g.bad(Case {
        w: sum(&honest) + Fr::one(),
        skip: Some(TaxSkip {
            eq: Some(TaxEq::L5),
            ..TaxSkip::default()
        }),
        ..case("L5: the legs sum to w - 1", three)
    })?;
    g.bad(Case {
        w: honest[0],
        forge: TaxForge {
            l5_leg0: true,
            ..TaxForge::default()
        },
        skip: Some(TaxSkip {
            l5_leg0: true,
            ..TaxSkip::default()
        }),
        ..case("L5: leg 0 alone is w", three)
    })?;

    // the keys
    for (id, i, j) in [
        ("equal keys: payee and tax account", 0, 1),
        ("equal keys: payee and fee payee", 0, 2),
        ("equal keys: tax account and fee payee", 1, 2),
    ] {
        let mut p = on.clone();
        p.legs[j] = p.legs[i];
        let mut block = t3(true);
        [block.payee, block.tax_account, block.fee_payee] = [0, 1, 2].map(|k| p.legs[k].1);
        g.bad(Case {
            parties: p,
            block,
            forge: unchecked(),
            skip: Some(TaxSkip {
                equal_keys: true,
                ..TaxSkip::default()
            }),
            ..case(id, three)
        })?;
    }

    // the copies and the credit's points
    let of_copies = || {
        Some(TaxSkip {
            copies: true,
            ..TaxSkip::default()
        })
    };
    for (id, t) in [
        ("dA of leg 1 is O", [f(5), f(0), f(6)]),
        ("one copy on two legs", [f(5), f(6), f(5)]),
    ] {
        g.bad(Case {
            forge: TaxForge {
                t: Some(t.to_vec()),
                ..TaxForge::default()
            },
            skip: of_copies(),
            ..case(id, three)
        })?;
    }
    g.bad(Case {
        parties: off.clone(),
        edit: Some(|o| o.credit.legs[1].d_a = G1Affine::generator()),
        ..case("a copy without the auditor", "T3, three legs")
    })?;
    g.bad(Case {
        parties: off,
        edit: Some(|o| o.sigma.legs[0].z_t = Fr::one()),
        ..case("zT without the auditor", "T3, three legs")
    })?;
    g.bad(Case {
        forge: TaxForge {
            s: Some(Fr::zero()),
            ..TaxForge::default()
        },
        want: SigmaError::BadCredit,
        ..case("dW is O", three)
    })?;
    g.bad(Case {
        edit: Some(|o| o.credit.ccp_w = G1Affine::zero()),
        want: SigmaError::BadCredit,
        ..case("cCpW is O", three)
    })?;

    // the rule, one row of the list each
    for (id, v, row) in [
        ("N below minAmt", v(400, 40, 4), 1),
        ("T below its rate", v(1_000, 99, 10), 5),
        ("T above its rate", v(1_000, 101, 10), 6),
        ("F below its rate", v(1_000, 100, 9), 7),
    ] {
        g.bad(Case {
            block: t1.clone(),
            w: sum(&v),
            v,
            forge: unchecked(),
            skip: Some(of_check(Check::Range(row))),
            ..case(id, "T1, three legs, copies")
        })?;
    }

    // ZPX-0006: r - 5 beside w + 5
    let big = f(1_005);
    let t2 = Block {
        tax_rate_lo: 50_000,
        ..t3(false)
    };
    for (id, of, parties, block, v, row) in [
        (
            "T is r - 5",
            "T3, two legs, copies",
            &two,
            t3(false),
            vec![big, -f(5)],
            2,
        ),
        (
            "N is r - 5",
            "T3, two legs, copies",
            &two,
            t2,
            vec![-f(5), big],
            1,
        ),
        (
            "F is r - 5",
            three,
            &on,
            t3(true),
            vec![big, f(0), -f(5)],
            3,
        ),
    ] {
        g.bad(Case {
            parties: parties.clone(),
            block,
            w: sum(&v),
            v,
            forge: unchecked(),
            skip: Some(of_check(Check::Range(row))),
            ..case(id, of)
        })?;
    }

    // the words out of range
    let huge = f(u64::MAX) + f(6);
    type Word<'a> = (&'a str, fn(&mut Block), Vec<Fr>, Check);
    let words: [Word; 8] = [
        (
            "taxRateLo above 10^6",
            |b| b.tax_rate_lo = PPM + 1,
            v(1_000, 2_000, 10),
            Check::TaxRateLo,
        ),
        (
            "taxFloor is 2^64",
            |b| b.tax_floor = W64,
            vec![f(1_000), huge, f(10)],
            Check::TaxFloor,
        ),
        (
            "taxRateHi above 10^6",
            |b| b.tax_rate_hi = PPM + 1,
            v(1_000, 100, 10),
            Check::TaxRateHi,
        ),
        (
            "taxCap is 2^64",
            |b| b.tax_cap = W64,
            v(1_000, 100, 10),
            Check::TaxCap,
        ),
        (
            "minAmt is 2^64",
            |b| b.min_amt = W64,
            vec![huge, f(100), f(10)],
            Check::MinAmt,
        ),
        (
            "feeRateLo above 10^6",
            |b| b.fee_rate_lo = PPM + 1,
            v(1_000, 100, 2_000),
            Check::FeeRateLo,
        ),
        (
            "feeFloor is 2^64",
            |b| b.fee_floor = W64,
            vec![f(1_000), f(100), huge],
            Check::FeeFloor,
        ),
        (
            "a fee word without a fee leg",
            |b| b.fee_rate_lo = 1,
            v(1_000, 100, 10),
            Check::FeeWords,
        ),
    ];
    for (id, edit, v, check) in words {
        let fee_leg = check != Check::FeeWords;
        let mut block = t3(fee_leg);
        edit(&mut block);
        let v = v[..2 + usize::from(fee_leg)].to_vec();
        g.bad(Case {
            parties: if fee_leg { on.clone() } else { two.clone() },
            block,
            w: sum(&v),
            v,
            forge: TaxForge {
                words: Some(check),
                ..unchecked()
            },
            skip: Some(of_check(check)),
            ..case(
                id,
                if fee_leg {
                    three
                } else {
                    "T3, two legs, copies"
                },
            )
        })?;
    }
    let (b1, b2, b3) = g.bases;
    Ok(
        json!({"domain": domain_json(), "digest": hx(&DIGEST), "bases": g1s(&[b1, b2, b3]), "rows": g.rows}),
    )
}

// ---- tax_pool_transcript.json ----

/// `tax_pool_transcript.json`: the link's transcript for two and three legs with and without the copies, and the merged check's
/// weight. The bases are hashed to the curve here, so no key is made (the wasm32 smoke makes the same rows).
pub fn transcripts() -> Result<Value, String> {
    let base = |i: u8| {
        let p = zether_prover::curve::hash_to_g1_bls(&[i], b"zether-pool tax vectors");
        let b = zether_prover::curve::encode_point::<zether_prover::curve::Bls12381>(&p);
        crate::plonk::g1_from_bytes(&b.try_into().expect("128 bytes")).expect("a point")
    };
    let bases = (base(1), base(2), base(3));
    let mut rows = vec![];
    for fee_leg in [false, true] {
        for copies in [false, true] {
            let p = parties(fee_leg, copies, bases);
            let b = with_parties(
                Block {
                    tax_rate_lo: 100_000,
                    tax_rate_hi: 100_000,
                    ..Block::default()
                },
                fee_leg,
            );
            let v: Vec<Fr> = [1_000, 100, 10][..p.legs.len()]
                .iter()
                .map(|x| f(*x))
                .collect();
            let run = || -> Result<Value, SigmaError> {
                let w = v.iter().sum();
                let o = ranged::prove(&p, &DIGEST, &b, &v, w, 7, &TaxForge::default())?;
                ranged::verify(&p, &DIGEST, &b, &o, &TaxSkip::default())?;
                let rho = ranged::fold_rho(&p, &DIGEST, &b, (&o.credit, &o.sigma, &o.ranges))?;
                let mut row = link_json(&p, &b, &o);
                row["M"] = json!(v.len());
                row["copies"] = json!(copies);
                row["transcript"] = record_json(&link::record(&p, &DIGEST, &o.credit, &o.sigma));
                row["foldRho"] = json!(hx(&rho));
                Ok(row)
            };
            rows.push(run().map_err(|e| format!("{e:?}"))?);
        }
    }
    let (b1, b2, b3) = bases;
    Ok(
        json!({"domain": domain_json(), "digest": hx(&DIGEST), "bases": g1s(&[b1, b2, b3]), "rows": rows}),
    )
}
