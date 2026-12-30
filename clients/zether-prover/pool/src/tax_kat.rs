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
use ark_ff::{Field, One, PrimeField, Zero};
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

/// Account `i`'s key: 0 the payee, 1 the tax account, 2 the fee payee, 3 another account, 8 the second auditor, 9 the auditor.
fn key(i: u64) -> G1Affine {
    (G1Affine::generator() * f(0x7ec0 + i)).into_affine()
}

/// The second auditor with its UA, or none.
fn second_of(on: bool) -> Option<(G1Affine, [u8; 32])> {
    on.then(|| (key(8), zether_ua(&key(8))))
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
    let mut v = json!({"dW": g1(&c.d_w), "cCpW": g1(&c.ccp_w), "legs": c.legs.iter().map(|l| {
        json!({"c": g1(&l.c), "cA": g1(&l.c_a), "dA": g1(&l.d_a), "V": g1(&l.v)})
    }).collect::<Vec<_>>()});
    if let Some(p) = &c.c_a2 {
        v["legs"][0]["cA2"] = json!(g1(p));
    }
    v
}

fn sigma_json(s: &TaxSigma) -> Value {
    let mut v = json!({"a1": g1(&s.a1), "a5": g1(&s.a5), "legs": s.legs.iter().map(|l| {
        json!({"a2": g1(&l.a2), "a3": g1(&l.a3), "a4": g1(&l.a4), "a6": g1(&l.a6), "zV": fr(&l.z_v), "zT": fr(&l.z_t),
            "zG": fr(&l.z_g)})
    }).collect::<Vec<_>>(), "zS": fr(&s.z_s), "zR0": fr(&s.z_r0), "zR1": fr(&s.z_r1)});
    if let Some(p) = &s.a7 {
        v["a7"] = json!(g1(p));
    }
    v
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

/// `aud2_tax_proofs.json`: the taxed payout with a second auditor (SAU-0014) under circuits 9 and 12, with and without the state's
/// copies and the fee leg, and last a fee rate (d), whose range list is a 128-bit one; its key is account 8's.
pub fn second_proofs(pair: Pair) -> Result<Value, String> {
    proofs_of(pair, true)
}

/// `tax_proofs.json`: each tax mode and fee mode of ZTX-0013's table with and without the auditor copies, on circuit 9
/// (`LINEAGE` with the auditor link) and 12 (`CREATOR`) in turn, with both envelopes, the payee's alone and none in turn.
pub fn proofs(pair: Pair) -> Result<Value, String> {
    proofs_of(pair, false)
}

fn proofs_of(pair: Pair, second: bool) -> Result<Value, String> {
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
    for (i, &(tax, (lo, floor, hi, cap), t)) in taxes.iter().enumerate() {
        for (j, &(fee, words, amount)) in fees.iter().enumerate() {
            for copies in [false, true] {
                // with a second auditor the exact tax alone, and of the fee rate one row: its part does not read the terms
                if second && (i > 0 || (j == 2 && copies)) {
                    continue;
                }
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
                    second: second_of(second),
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
    if let Some((y_c, ua)) = &st.second {
        row["secondAuditorKey"] = json!(g1(y_c));
        row["args"]["secondAuditorUA"] = json!(hx(ua));
    }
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
        second: None,
        bases,
    }
}

fn link_json(p: &Parties, b: &Block, o: &Proof) -> Value {
    let mut v = json!({"keys": p.legs.iter().map(|l| g1(&l.0)).collect::<Vec<_>>(), "auditorKey": p.y_a.as_ref().map(g1),
        "keyEpoch": p.key_epoch, "words": words_json(b), "credit": credit_json(&o.credit), "sigma": sigma_json(&o.sigma),
        "rangeProofs": hx(&o.ranges)});
    if let Some((y_c, ua)) = &p.second {
        v["secondAuditorKey"] = json!(g1(y_c));
        v["secondAuditorUA"] = json!(hx(ua));
    }
    v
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
    /// With a second auditor: the rule `skip` drops, where it is no equation.
    rule: String,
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
        if p.second.is_some() {
            row["isolated"] = json!(c.skip.is_some());
            match c.skip {
                Some(TaxSkip { eq: Some(eq), .. }) => row["refusedAt"] = json!(format!("{eq:?}")),
                Some(TaxSkip { l5_leg0: true, .. }) => row["refusedAt"] = json!("L5"),
                Some(_) if c.rule.is_empty() => return Err(format!("{}: no rule named", c.id)),
                Some(_) => row["refusedRule"] = json!(c.rule),
                None => {}
            }
        }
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
        rule: String::new(),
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
    transcripts_as(false)
}

/// `aud2_tax_transcript.json`: the same forms with a second auditor (SAU-0014), each equation's fold weight beside `ρ`.
pub fn second_transcripts() -> Result<Value, String> {
    transcripts_as(true)
}

fn transcripts_as(second: bool) -> Result<Value, String> {
    let base = |i: u8| {
        let p = zether_prover::curve::hash_to_g1_bls(&[i], b"zether-pool tax vectors");
        let b = zether_prover::curve::encode_point::<zether_prover::curve::Bls12381>(&p);
        crate::plonk::g1_from_bytes(&b.try_into().expect("128 bytes")).expect("a point")
    };
    let bases = (base(1), base(2), base(3));
    let mut rows = vec![];
    for fee_leg in [false, true] {
        for copies in [false, true] {
            let p = Parties {
                second: second_of(second),
                ..parties(fee_leg, copies, bases)
            };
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
                if second {
                    let rho = Fr::from_be_bytes_mod_order(&rho);
                    let mut w = Fr::one();
                    let order = link::order(&p, &DIGEST, &o.credit, &o.sigma)?;
                    let weight = |(eq, leg)| {
                        let row = json!({"eq": format!("{eq:?}"), "leg": leg, "weight": fr(&w)});
                        w *= rho;
                        row
                    };
                    row["foldWeights"] = order.into_iter().map(weight).collect();
                }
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

// ---- the second auditor (SAU-0014) ----

/// `aud2_tax_negative.json`: links with a second auditor and their range proofs over a fixed digest, as [`negatives`].
pub fn second_negatives(bases: cp::Bases) -> Result<Value, String> {
    let mut g = Negatives {
        bases,
        rows: vec![],
    };
    let block = |fee_leg| {
        with_parties(
            Block {
                tax_rate_hi: PPM,
                tax_cap: MAX,
                ..Block::default()
            },
            fee_leg,
        )
    };
    let with = |fee_leg, copies| Parties {
        second: second_of(true),
        ..parties(fee_leg, copies, bases)
    };
    let v = vec![f(1_000), f(100), f(10)];
    let w: Fr = v.iter().sum();
    let (on, off) = (with(true, true), with(true, false));
    let (both, alone) = ("both auditors", "C alone");
    g.good(both, &on, &block(true), &v)?;
    g.good(alone, &off, &block(true), &v)?;
    g.good(
        "C alone, two legs",
        &with(false, false),
        &block(false),
        &v[..2],
    )?;
    let case = |id, of, p: &Parties| Case {
        id,
        of,
        parties: p.clone(),
        block: block(true),
        v: v.clone(),
        w,
        forge: TaxForge::default(),
        edit: None,
        want: SigmaError::BadTaxSigma,
        skip: None,
        rule: String::new(),
    };
    // every line, its point made for another value before the challenge; L3 of leg 0 without the state's copies is the one line
    // that holds dA_0 to the randomness of the second auditor's copy
    for (id, of, p, eq, leg) in [
        ("L1", both, &on, TaxEq::L1, 0),
        ("L2, leg 0", both, &on, TaxEq::L2, 0),
        ("L3, leg 0", both, &on, TaxEq::L3, 0),
        ("L3, leg 2", both, &on, TaxEq::L3, 2),
        ("L4, leg 0", both, &on, TaxEq::L4, 0),
        ("L6, leg 1", both, &on, TaxEq::L6, 1),
        ("L7: cA2 of another amount", both, &on, TaxEq::L7, 0),
        (
            "L7: cA2 of another amount, C alone",
            alone,
            &off,
            TaxEq::L7,
            0,
        ),
        (
            "L3: dA of another randomness, C alone",
            alone,
            &off,
            TaxEq::L3,
            0,
        ),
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
            ..case(id, of, p)
        })?;
    }
    g.bad(Case {
        w: w + Fr::one(),
        skip: Some(TaxSkip {
            eq: Some(TaxEq::L5),
            ..TaxSkip::default()
        }),
        ..case("L5: the legs sum to w - 1", alone, &off)
    })?;
    g.bad(Case {
        w: v[0],
        forge: TaxForge {
            l5_leg0: true,
            ..TaxForge::default()
        },
        skip: Some(TaxSkip {
            l5_leg0: true,
            ..TaxSkip::default()
        }),
        ..case("L5: leg 0 alone is w", both, &on)
    })?;
    // the second auditor's key is no party's
    for (id, i) in [
        ("Y_c is the payee's key", 0u64),
        ("Y_c is the tax account's key", 1),
        ("Y_c is the fee payee's key", 2),
        ("Y_c is the auditor's key", 9),
    ] {
        let p = Parties {
            second: Some((key(i), zether_ua(&key(i)))),
            ..on.clone()
        };
        g.bad(Case {
            forge: TaxForge {
                unchecked: true,
                ..TaxForge::default()
            },
            skip: Some(TaxSkip {
                equal_keys: true,
                ..TaxSkip::default()
            }),
            rule: "SecondKey".into(),
            ..case(id, both, &p)
        })?;
    }
    // L7 and the line before it off by opposite points: under one power of the fold their sum holds
    for (id, of, p, eq) in [
        (
            "L4 and L7 of leg 0 off by opposite points",
            both,
            &on,
            TaxEq::L4,
        ),
        (
            "L3 and L7 of leg 0 off by opposite points, C alone",
            alone,
            &off,
            TaxEq::L3,
        ),
    ] {
        g.bad(Case {
            forge: TaxForge {
                bump: Some((eq, 0)),
                against: true,
                ..TaxForge::default()
            },
            skip: Some(TaxSkip {
                own_weight: true,
                ..TaxSkip::default()
            }),
            rule: "L7OwnWeight".into(),
            ..case(id, of, p)
        })?;
    }
    // the points: each made before the challenge with every equation holding, so its own rule alone refuses it
    let x_c = f(0x7ec0 + 8); // of key(8), the second auditor
    let t_0 = |t| TaxForge {
        t: Some(vec![t, Fr::zero(), Fr::zero()]),
        ..TaxForge::default()
    };
    let k_0 = |k_v, k_t| TaxForge {
        k_0: Some((k_v, k_t)),
        ..TaxForge::default()
    };
    let inv = x_c.inverse().expect("a key");
    let (credit, sigma) = (SigmaError::BadCredit, SigmaError::BadTaxSigma);
    for (id, rule, want, forge) in [
        ("cA2 is O", "CA2Zero", credit, t_0(-v[0] * inv)),
        ("dA of leg 0 is O", "DAZero", credit, t_0(Fr::zero())),
        ("a3 of leg 0 is O", "A3Zero", sigma, k_0(f(6), Fr::zero())),
        ("a7 is O", "A7Zero", sigma, k_0(-f(6) * x_c, f(6))),
    ] {
        let zeros = |r: &Value| r.to_string().matches(&hx(&[0; 128])).count();
        g.bad(Case {
            forge,
            want,
            skip: Some(TaxSkip {
                identity: true,
                ..TaxSkip::default()
            }),
            rule: rule.into(),
            ..case(id, alone, &off)
        })?;
        let control = g.rows.iter().find(|r| r["id"] == alone).map(zeros);
        // the skip drops every rule of a point that is O: one more than the control has is this one's
        if g.rows.last().map(zeros) != control.map(|n| n + 1) {
            return Err(format!("{id}: not the one point that is O"));
        }
    }
    let blind = TaxSkip {
        copies: true,
        ..TaxSkip::default()
    };
    // leg 0's dA and a3 are the second auditor's too
    for (id, point, leg) in [
        ("cA of leg 0 without the auditor", "cA", 0),
        ("a4 of leg 0 without the auditor", "a4", 0),
        ("cA of leg 1 without the auditor", "cA", 1),
        ("dA of leg 1 without the auditor", "dA", 1),
        ("a3 of leg 1 without the auditor", "a3", 1),
        ("a4 of leg 1 without the auditor", "a4", 1),
        ("cA of leg 2 without the auditor", "cA", 2),
        ("dA of leg 2 without the auditor", "dA", 2),
        ("a3 of leg 2 without the auditor", "a3", 2),
        ("a4 of leg 2 without the auditor", "a4", 2),
    ] {
        g.bad(Case {
            forge: TaxForge {
                stray: Some((point, leg)),
                ..TaxForge::default()
            },
            skip: Some(blind),
            rule: format!("{}Presence", point.to_uppercase()),
            ..case(id, alone, &off)
        })?;
    }
    // no transcript before the fold's holds a response
    type Edit = fn(&mut Proof);
    let z_t: [(&str, Edit); 2] = [
        ("zT of leg 1 without the auditor", |o| {
            o.sigma.legs[1].z_t = Fr::one()
        }),
        ("zT of leg 2 without the auditor", |o| {
            o.sigma.legs[2].z_t = Fr::one()
        }),
    ];
    for (id, edit) in z_t {
        g.bad(Case {
            edit: Some(edit),
            skip: Some(blind),
            rule: "ZTPresence".into(),
            ..case(id, alone, &off)
        })?;
    }
    g.bad(Case {
        edit: Some(|o| o.sigma.a7 = Some(G1Affine::generator())),
        ..case("a7 changed", alone, &off)
    })?;
    let (b1, b2, b3) = g.bases;
    Ok(
        json!({"domain": domain_json(), "digest": hx(&DIGEST), "bases": g1s(&[b1, b2, b3]), "rows": g.rows}),
    )
}
