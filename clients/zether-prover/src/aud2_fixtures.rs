// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Test-only (feature `test-hooks`): the fixtures and the vector files of the forms with a second auditor (spec
//! 2026-12-27-second-auditor, SAU-0010 to SAU-0012, SAU-0050), for the tests and `zether-cli aud2-vectors`. A wrong value is in
//! the statement or the commitments when the challenge is drawn, every response honest, so one line fails and no other. Keys
//! are the test seed's; nothing here is a secret. UNAUDITED.

use ark_ff::{Field, Zero};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::{json, Value};

use crate::aud2::hooks::{failures, forge};
use crate::aud2::{
    direct_binding, op_tag_aud2, op_tag_label_aud2, proof_system_id_aud2, prove_transfer_second,
    verify_transfer_second, SecondPayment, SecondTransferProof, SecondTransferStatement,
};
use crate::bulletproofs::Gens;
use crate::curve::{
    encode_point, encode_scalar, generator, keccak256, ua_of, Bls12381, Fr, ZCurve, G,
};
use crate::envelope::NamedAuditor;
use crate::schnorr::{open_second_auditor, verify_second_opening, SecondEntry};
use crate::tax_fixtures::{acc_of, fr, key};
use crate::transcript::{hash_to_scalar, Op, Transcript};
use crate::zether::{Binding, Header, MultiTransferWitness, TransferMode};

type C = Bls12381;
type P = G<C>;

/// The second auditor's account; the state's auditor is 9, the payees 10, 11, ….
pub const SECOND: u32 = 8;
pub const AUDITOR: u32 = 9;

/// Changes the statement and the witness between the build and the proof.
type Edit = Box<dyn FnOnce(&mut SecondTransferStatement<C>, &mut MultiTransferWitness<C>)>;
/// Changes each leg's `V_j A_out_j A_aud_j A_Daud_j A_Vj` before they are absorbed.
type Commitments = Box<dyn FnOnce(&mut [[P; 5]])>;

pub fn rng(seed: u64) -> ChaCha20Rng {
    ChaCha20Rng::seed_from_u64(seed)
}

fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
fn pt(p: &P) -> String {
    hx(&encode_point::<C>(p))
}
fn sc(s: &Fr<C>) -> String {
    hx(&encode_scalar::<C>(s))
}

/// A payment of `values` from account 0, relayed with the state's copies, direct without them.
pub fn payment(mode: TransferMode, auditor: bool, values: &[u64]) -> SecondPayment<C> {
    let balance = 100_000;
    SecondPayment {
        header: Header {
            chain_id: 31337,
            chain_uid: [0x24; 32],
            token: [0x11; 20],
            binding: if auditor {
                Binding::Relayed([0x5d; 32])
            } else {
                Binding::Unwrap(direct_binding(&NamedAuditor {
                    ua: [0; 32],
                    check: 0,
                }))
            },
            send_counter: 3,
            acc_seq: 5,
            fee: 25,
            beneficiary: [0xbe; 32],
            amount: 0,
            recipient: [0; 32],
            salt: [0; 16],
            memo_hash: [0; 32],
            valid_until_block: 1_000,
        },
        decoy_fee: 0,
        mode,
        recipients: (values.iter().zip(10..))
            .map(|(v, i)| (key(i).y, *v))
            .collect(),
        y_a: if auditor { key(AUDITOR).y } else { P::zero() },
        y_c: key(SECOND).y,
        pay_id: [0x99; 32],
        acc: acc_of(fr(balance)),
        balance: balance as u64,
        signer_gas: 0,
    }
}

/// What refuses a negative: one line of the relation, or one refusal of the statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum By {
    Line(&'static str, usize),
    Statement(&'static str),
}

pub struct Case {
    pub id: String,
    pub by: By,
    /// Whether the state's copies are in; the control is the same payment unchanged.
    pub auditor: bool,
    pub statement: SecondTransferStatement<C>,
    pub proof: SecondTransferProof<C>,
}

/// The payment every negative starts from: two amounts that are not 0.
pub fn plain(auditor: bool) -> SecondPayment<C> {
    payment(TransferMode::Bundle, auditor, &[5_000, 70])
}

/// Leg `j`'s copies under `t`, as the honest build makes them.
fn copies(
    st: &mut SecondTransferStatement<C>,
    w: &mut MultiTransferWitness<C>,
    j: usize,
    t: Fr<C>,
) {
    let g = generator::<C>();
    w.t[j] = t;
    st.multi.legs[j].d_aud = g * t;
    st.c_aud2[j] = g * w.v[j] + st.y_c * t;
    if st.multi.auditor_on() {
        st.multi.legs[j].c_aud = g * w.v[j] + st.multi.y_a * t;
    }
}

/// SAU-0010, SAU-0011: per line and per refusal a statement with a proof made over it.
pub fn transfer_cases(g: &Gens<C>) -> Vec<Case> {
    const PARTY: &str = "SecondAuditorAsParty: Y_c is the sender's or a recipient's key";
    let b = || generator::<C>();
    let delta = b() * fr(5);
    let none = || -> Commitments { Box::new(|_| ()) };
    let mut rows: Vec<(String, By, bool, SecondPayment<C>, Edit, Commitments)> = Vec::new();
    for a in [true, false] {
        let on = if a { "" } else { ", no state's copy" };
        let mut row = |id: String, by, p, edit: Edit| {
            rows.push((format!("{id}{on}"), by, a, p, edit, none()));
        };
        row(
            "E1: another account's debit".into(),
            By::Line("E1", 0),
            plain(a),
            Box::new(|st, w| {
                let other = key(5).y;
                st.multi.c_deb += (other - st.multi.y_f) * w.s;
                st.multi.acc.c += (other - st.multi.y_f) * w.s;
                st.multi.y_f = other;
            }),
        );
        row(
            "E2: a D_out no payee opens with".into(),
            By::Line("E2", 0),
            plain(a),
            Box::new(move |st, w| {
                st.multi.d_out += delta;
                st.multi.acc.c -= delta * w.x;
            }),
        );
        row(
            "E4: debits less than it credits".into(),
            By::Line("E4", 0),
            plain(a),
            Box::new(move |st, w| {
                st.multi.c_deb -= delta;
                w.b_prime += fr(5);
            }),
        );
        row(
            "E5: money from nothing".into(),
            By::Line("E5", 0),
            plain(a),
            Box::new(|_, w| w.b_prime += fr(5)),
        );
        for j in 0..2usize {
            row(
                format!("E3_{j}: C_out of another amount"),
                By::Line("E3", j),
                plain(a),
                Box::new(move |st, _| st.multi.legs[j].c_out += delta),
            );
            row(
                format!("E6''_{j}: C_aud2 of another amount"),
                By::Line("E6''", j),
                plain(a),
                Box::new(move |st, _| st.c_aud2[j] += delta),
            );
            // the state's copy (when in) and C's are under t_j, D_aud under another: neither auditor opens its copy
            row(
                format!("E6'_{j}: D_aud of another t"),
                By::Line("E6'", j),
                plain(a),
                Box::new(move |st, _| st.multi.legs[j].d_aud += delta),
            );
            row(
                format!("D_aud_{j} = O"),
                By::Statement("auditor on but D_aud = O"),
                plain(a),
                Box::new(move |st, w| copies(st, w, j, Fr::<C>::zero())),
            );
            row(
                format!("C_aud2_{j} = O"),
                By::Statement("C_aud2 = O"),
                plain(a),
                Box::new(move |st, w| {
                    // t_j with v_j + t_j·x_c = 0
                    let t = -w.v[j] * key(SECOND).x.inverse().expect("a key");
                    copies(st, w, j, t)
                }),
            );
        }
        row(
            "one t on two legs".into(),
            By::Statement("two legs share C_aud or D_aud"),
            plain(a),
            Box::new(|st, w| {
                let t = w.t[0];
                copies(st, w, 1, t)
            }),
        );
        row(
            "one C_aud2 on two legs".into(),
            By::Statement("two legs share C_aud2"),
            plain(a),
            Box::new(|st, w| {
                // t_1 with v_1 + t_1·x_c = v_0 + t_0·x_c
                let t = w.t[0] + (w.v[0] - w.v[1]) * key(SECOND).x.inverse().expect("a key");
                copies(st, w, 1, t)
            }),
        );
        let with_key = |y_c| SecondPayment { y_c, ..plain(a) };
        let same = || -> Edit { Box::new(|_, _| ()) };
        row(
            "Y_c = O".into(),
            By::Statement("Y_c = O"),
            with_key(P::zero()),
            same(),
        );
        row(
            "Y_c is the sender's key".into(),
            By::Statement(PARTY),
            with_key(key(0).y),
            same(),
        );
        for j in 0..2 {
            row(
                format!("Y_c is payee {j}'s key"),
                By::Statement(PARTY),
                with_key(key(10 + j).y),
                same(),
            );
        }
    }
    rows.push((
        "Y_c = Y_a".into(),
        By::Statement("SecondAuditorAsParty: Y_c = Y_a"),
        true,
        SecondPayment {
            y_c: key(AUDITOR).y,
            ..plain(true)
        },
        Box::new(|_, _| ()),
        none(),
    ));
    for j in 0..2usize {
        rows.push((
            format!("E6_{j}: C_aud of another amount"),
            By::Line("E6", j),
            true,
            plain(true),
            Box::new(move |st, _| st.multi.legs[j].c_aud += delta),
            none(),
        ));
        rows.push((
            format!("C_aud_{j} without the state's auditor"),
            By::Statement("auditor off but C_aud or D_aud != O"),
            false,
            plain(false),
            Box::new(move |st, _| st.multi.legs[j].c_aud = delta),
            none(),
        ));
        rows.push((
            format!("A_aud_{j} without the state's auditor"),
            By::Line("auditor off but A_aud != O", j),
            false,
            plain(false),
            Box::new(|_, _| ()),
            Box::new(move |l| l[j][2] = delta),
        ));
    }
    rows.into_iter()
        .enumerate()
        .map(|(i, (id, by, auditor, p, edit, commitments))| {
            let (statement, proof) =
                forge(g, &key(0), &p, edit, commitments, &mut rng(900 + i as u64))
                    .expect("the forging prover");
            Case {
                id,
                by,
                auditor,
                statement,
                proof,
            }
        })
        .collect()
}

/// The two controls of [`transfer_cases`], without and with the state's copies.
pub fn transfer_controls(g: &Gens<C>) -> [(SecondTransferStatement<C>, SecondTransferProof<C>); 2] {
    [false, true].map(|a| {
        forge(g, &key(0), &plain(a), |_, _| (), |_| (), &mut rng(890)).expect("the forging prover")
    })
}

/// Refused by `c.by` and by nothing else: a refusal's statement has no line that fails, a line's statement no refusal.
pub fn only(g: &Gens<C>, c: &Case) -> Result<(), String> {
    let failed = failures(g, &c.statement, &c.proof).map_err(|e| format!("{}: {e}", c.id))?;
    let refused = c.statement.validate().err();
    let verdict = verify_transfer_second(g, &c.statement, &c.proof).err();
    let want = match c.by {
        By::Line(name, j) => (vec![(name, j)], None, crate::ZError::Verify(name)),
        By::Statement(what) => {
            let e = crate::ZError::BadStatement(what);
            (vec![], Some(e.clone()), e)
        }
    };
    if (failed.clone(), refused.clone()) != (want.0, want.1) {
        return Err(format!("{}: not alone: {failed:?} {refused:?}", c.id));
    }
    if verdict != Some(want.2) {
        return Err(format!("{}: {verdict:?}", c.id));
    }
    Ok(())
}

// ---- the files ----

/// The files of the forms with a second auditor in `smartcontracts/vectors/zether/`, `(name, value)`.
pub fn files() -> Vec<(String, Value)> {
    let g = Gens::<C>::new();
    vec![
        ("aud2_transfer.json".into(), transfer_json(&g)),
        ("aud2_transfer_negative.json".into(), negative_json(&g)),
        ("aud2_opening.json".into(), opening_json(&g)),
    ]
}

fn header_json(h: &Header) -> Value {
    let (relayed, binding) = match h.binding {
        Binding::Relayed(b) => (true, b),
        Binding::Unwrap(b) => (false, b),
        Binding::Direct => (false, [0; 32]),
    };
    json!({"chainId": h.chain_id.to_string(), "chainUid": hx(&h.chain_uid), "token": hx(&h.token), "relayed": relayed,
        "envelopeBinding": hx(&binding), "sendCounter": h.send_counter.to_string(), "accSeq": h.acc_seq.to_string(),
        "fee": h.fee.to_string(), "beneficiary": hx(&h.beneficiary), "salt": hx(&h.salt), "memoHash": hx(&h.memo_hash),
        "validUntilBlock": h.valid_until_block.to_string()})
}

fn witness_json(w: &MultiTransferWitness<C>) -> Value {
    let all = |v: &[Fr<C>]| v.iter().map(sc).collect::<Vec<_>>();
    json!({"x": sc(&w.x), "s": sc(&w.s), "v": all(&w.v), "t": all(&w.t), "bPrime": sc(&w.b_prime),
        "gammaV": all(&w.gamma_v), "gammaB": sc(&w.gamma_b)})
}

/// Every challenge with the transcript's state after it.
fn challenges_json(tr: &Transcript) -> Value {
    let ops = tr.ops.iter().zip(&tr.states);
    let l = ops.filter_map(|(op, st)| match op {
        Op::Challenge { label } => {
            Some(json!({"label": label, "state": hx(st), "value": sc(&hash_to_scalar::<C>(st))}))
        }
        Op::Absorb { .. } => None,
    });
    l.collect()
}

fn mode_name(m: TransferMode) -> &'static str {
    match m {
        TransferMode::Hash => "HASH",
        TransferMode::Bundle => "BUNDLE",
    }
}

fn transfer_json(g: &Gens<C>) -> Value {
    use TransferMode::*;
    let most = [7u64; 16];
    let forms: [(TransferMode, bool, &[u64]); 9] = [
        (Bundle, true, &[1_234]),
        (Bundle, false, &[1_234]),
        (Hash, true, &[1_234]),
        (Hash, false, &[1_234]),
        (Bundle, true, &[0, 70_000]),
        (Bundle, false, &[0, 70_000]),
        (Hash, true, &[5, 0, 900]),
        (Hash, false, &[5, 0, 900]),
        (Hash, true, &most),
    ];
    let row = |(i, (mode, auditor, values)): (usize, (TransferMode, bool, &[u64]))| {
        let mut p = payment(mode, auditor, values);
        p.decoy_fee = if values.len() > 1 { 2 } else { 0 };
        let (st, proof, w) =
            prove_transfer_second(g, &key(0), &p, &mut rng(0x6175_6432 + i as u64)).expect("a row");
        let (stmt, bytes) = (st.encode(), proof.encode());
        assert!(SecondTransferStatement::<C>::decode(&stmt).expect("decodes") == st);
        assert!(SecondTransferProof::<C>::decode(&bytes, values.len()).expect("decodes") == proof);
        let tr = verify_transfer_second(g, &st, &proof).expect("verifies");
        let m = &st.multi;
        let legs = m.legs.iter().zip(&st.c_aud2);
        json!({
            "id": format!("{}, M = {}, {}", mode_name(mode), values.len(), if auditor { "both auditors" } else { "C alone" }),
            "recordMode": mode_name(mode), "auditorOn": auditor, "M": values.len(), "decoyFee": p.decoy_fee.to_string(),
            "header": header_json(&m.header), "payId": hx(&st.pay_id),
            "yFrom": pt(&m.y_f), "yAuditor": pt(&m.y_a), "ySecondAuditor": pt(&st.y_c),
            "secondAuditorUA": hx(&ua_of::<C>(&st.y_c)), "accC": pt(&m.acc.c), "accD": pt(&m.acc.d),
            "dOut": pt(&m.d_out), "cDeb": pt(&m.c_deb),
            "legs": legs.map(|(l, c)| json!({"yTo": pt(&l.y_t), "cOut": pt(&l.c_out), "cAud": pt(&l.c_aud),
                "dAud": pt(&l.d_aud), "cAud2": pt(c)})).collect::<Vec<_>>(),
            "statement": hx(&stmt), "proof": hx(&bytes), "witness": witness_json(&w),
            "challenges": challenges_json(&tr),
            "record": hx(&st.record()), "memo": hx(&w.memo),
            "entryRef": hx(&st.second_entry(0, ua_of::<C>(&st.y_c)).expect("leg 0").entry_ref),
        })
    };
    let tag = |m| json!({"label": std::str::from_utf8(op_tag_label_aud2(m)).expect("ascii"), "tag": hx(&op_tag_aud2(m))});
    let bindings = [(None, 0u8), (Some(AUDITOR), 0), (Some(AUDITOR), 1), (Some(AUDITOR), 2)].map(|(a, check)| {
            let ua = a.map_or([0; 32], |a| key(a).ua());
            json!({"auditorUA": hx(&ua), "auditorCheck": check, "binding": hx(&direct_binding(&NamedAuditor { ua, check }))})
        });
    json!({
        "_comment": "Z_TX2 (SAU-0010): the transfer with a second auditor's copy on every leg, per record mode and with the state's copies (relayed) or without them (direct). statement = header ‖ payId ‖ yFrom ‖ yAuditor ‖ ySecondAuditor ‖ accC ‖ accD ‖ dOut ‖ cDeb ‖ be32(M) ‖ legs; proof = the built multi-recipient layout with A_aud2_j after A_Daud_j; record = R2 of SAU-0038. directBinding (SAU-0031): keccak256(keccak256(tag) ‖ auditorUA ‖ auditorCheck). Test keys only (m/12381/60/i/7 of the seed 0x07 × 64). Generated by zether-cli aud2-vectors; do not edit. UNAUDITED.",
        "curve": "bls12381",
        "proofSystemIdLabel": format!("{}/aud2", std::str::from_utf8(C::PROOF_SYSTEM_LABEL).expect("ascii")),
        "proofSystemIdAud2": hx(&proof_system_id_aud2::<C>()),
        "opTag": {"HASH": tag(Hash), "BUNDLE": tag(Bundle)},
        "directBinding": {"tag": "SCAAS-ZETHER-AUDITOR2-V1", "rows": bindings},
        "rows": forms.into_iter().enumerate().map(row).collect::<Vec<_>>(),
    })
}

fn negative_json(g: &Gens<C>) -> Value {
    let controls = transfer_controls(g).map(|(st, p)| {
        verify_transfer_second(g, &st, &p).expect("a control");
        json!({"auditorOn": st.multi.auditor_on(), "statement": hx(&st.encode()), "proof": hx(&p.encode())})
    });
    let rows: Vec<Value> = (transfer_cases(g).iter())
        .map(|c| {
            only(g, c).expect("one refusal alone");
            let (by, name, leg) = match c.by {
                By::Line(name, j) => ("line", name, Some(j)),
                By::Statement(what) => ("statement", what, None),
            };
            json!({"id": c.id, "by": by, "refusal": name, "leg": leg, "statement": hx(&c.statement.encode()),
                "proof": hx(&c.proof.encode()), "control": usize::from(c.auditor)})
        })
        .collect();
    json!({
        "_comment": "Z_TX2 negatives (SAU-0010, SAU-0011): each row a statement with a proof made over it, one value wrong when the challenge is drawn and every response honest. by = line: the reference verifier fails that line alone, on that leg; by = statement: every line holds and the verifier refuses the statement's points. control: the index of the same payment unchanged. Generated by zether-cli aud2-vectors; do not edit. UNAUDITED.",
        "curve": "bls12381",
        "controls": controls,
        "rows": rows,
    })
}

fn entry_json(e: &SecondEntry<C>) -> Value {
    json!({"chainId": e.chain_id.to_string(), "chainUid": hx(&e.chain_uid), "token": hx(&e.token),
        "entryRef": hx(&e.entry_ref), "leg": e.index, "cAud2": pt(&e.c_aud2), "dAud": pt(&e.d_aud),
        "secondAuditorUA": hx(&e.second_auditor)})
}

/// Openings of kind 4 that hold, and what one of them does not open: `(id, entry, amount, opening, holds)`.
pub fn openings(g: &Gens<C>) -> Vec<(String, SecondEntry<C>, u64, Vec<u8>, bool)> {
    let c = key(SECOND);
    let mut rows = Vec::new();
    for auditor in [true, false] {
        let p = plain(auditor);
        let (st, _, _) = prove_transfer_second(g, &key(0), &p, &mut rng(870)).expect("a payment");
        let form = if auditor { "both auditors" } else { "C alone" };
        let entry = |j| st.second_entry(j, c.ua()).expect("a leg");
        let open = |j: usize, k: &crate::keys::ZetherKey<C>, e: &SecondEntry<C>| {
            open_second_auditor(e, p.recipients[j].1, k, &mut rng(880 + j as u64)).expect("opens")
        };
        let o: Vec<Vec<u8>> = (0..2).map(|j| open(j, &c, &entry(j))).collect();
        for (j, o) in o.iter().enumerate() {
            let (v, o) = (p.recipients[j].1, o.clone());
            rows.push((format!("leg {j}, {form}"), entry(j), v, o, true));
        }
        let e = entry(0);
        let v = p.recipients[0].1;
        let mut bad = |id: &str, e, v, o: &[u8]| {
            rows.push((format!("{id}, {form}"), e, v, o.to_vec(), false));
        };
        bad("another amount", e.clone(), v + 1, &o[0]);
        bad("another leg's opening", e.clone(), v, &o[1]);
        let mut other = e.clone();
        other.index = 1;
        bad("the same copy named as another leg", other, v, &o[0]);
        let mut other = e.clone();
        other.entry_ref[31] ^= 1;
        bad("another entry", other, v, &o[0]);
        let mut other = e.clone();
        other.chain_id += 1;
        bad("another chain", other, v, &o[0]);
        let mut other = e.clone();
        other.second_auditor = key(AUDITOR).ua();
        bad("another second auditor's word", other, v, &o[0]);
    }
    rows
}

fn opening_json(g: &Gens<C>) -> Value {
    let rows: Vec<Value> = (openings(g).into_iter())
        .map(|(id, e, amount, opening, holds)| {
            assert_eq!(verify_second_opening(&e, amount, &opening).is_ok(), holds, "{id}");
            json!({"id": id, "entry": entry_json(&e), "amount": amount.to_string(), "opening": hx(&opening), "holds": holds})
        })
        .collect();
    json!({
        "_comment": "SAU-0050: the opening of the second auditor's copy, kind SECOND_AUDITOR (4). opening = abi.encode(bytes Yc, bytes A1, bytes A2, uint256 z); e = hashToScalar(keccak256(\"SCAAS-ZETHER-DISCLOSE-V2\" ‖ be32(chainId) ‖ chainUid ‖ token ‖ entryRef ‖ be32(leg) ‖ be32(amount) ‖ 0x04 ‖ G ‖ Yc ‖ dAud ‖ cAud2 ‖ A1 ‖ A2)); holds when toUA(Yc) = secondAuditorUA, [z]G = A1 + [e]Yc and [z]dAud = A2 + [e](cAud2 − [amount]G). Generated by zether-cli aud2-vectors; do not edit. UNAUDITED.",
        "curve": "bls12381",
        "kind": 4,
        "domainKeccak": hx(&keccak256(b"SCAAS-ZETHER-DISCLOSE-V2")),
        "rows": rows,
    })
}
