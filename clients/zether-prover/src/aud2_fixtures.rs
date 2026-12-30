// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Test-only (feature `test-hooks`): the fixtures and the vector files of the forms with a second auditor (spec
//! 2026-12-27-second-auditor, SAU-0010 to SAU-0012, SAU-0050), for the tests and `zether-cli aud2-vectors`. A wrong value is in
//! the statement or the commitments when the challenge is drawn, every response honest, so one line fails and no other. Keys
//! are the test seed's; nothing here is a secret. UNAUDITED.

use ark_ff::{BigInteger, Field, PrimeField, Zero};
use rand_chacha::rand_core::SeedableRng;
use rand_chacha::ChaCha20Rng;
use serde_json::{json, Value};

use crate::abi::{self, Tok};
use crate::aud2::hooks::{
    failures, failures_bytes, fold_of, forge, forge_bytes, verify_shared_weight,
};
use crate::aud2::{
    direct_binding, op_tag_aud2, op_tag_label_aud2, proof_system_id_aud2, prove_transfer_second,
    verify_transfer_second, verify_transfer_second_merged, SecondPayment, SecondTransferProof,
    SecondTransferStatement,
};
use crate::aud2_tax::{
    op_tag_tax_aud2, proof_system_id_tax_aud2, prove_tax_second, verify_tax_second,
    SecondTaxPayment, SecondTaxProof, SecondTaxStatement, OP_TAG_LABEL_AUD2,
};
use crate::bulletproofs::Gens;
use crate::curve::{
    encode_point, encode_scalar, generator, keccak256, proof_system_id_multi, ua_of, Bls12381, Fr,
    ZCurve, G,
};
use crate::envelope::NamedAuditor;
use crate::schnorr::{
    open_chaum_pedersen, open_second_auditor, verify_opening, verify_second_opening, Entry,
    OpeningKind, SecondEntry,
};
use crate::tax::{Amounts, Block, Check, Equation, TaxStatement};
use crate::tax_build::{EnvelopeTo, PayRef, Role};
use crate::tax_fixtures::{self, acc_of, forged_as, fr, key, terms, MERGED};
use crate::tax_proof::hooks::{self as tax_hooks, EditSecond, Forge};
use crate::transcript::{hash_to_scalar, Op, Transcript};
use crate::vectors::{block_json, cases_sharing, tax_kem};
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
        tx_gas_cap: None,
    }
}

/// What refuses a negative: one line of the relation, or one refusal of the statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum By {
    Line(&'static str, usize),
    Statement(&'static str),
    /// The merged check's own power for E6″ of that leg (SAU-0010): E6′ and E6″ are off by opposite points, so under one power
    /// their sum holds and the copy lands, though C cannot open it.
    OwnWeight(usize),
}

pub struct Case {
    pub id: String,
    pub by: By,
    /// Whether the state's copies are in; the control is the same payment unchanged.
    pub auditor: bool,
    pub statement: SecondTransferStatement<C>,
    pub proof: SecondTransferProof<C>,
}

/// The seed of every negative and of its control: a row is its control but for the change.
const SEED: u64 = 890;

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
                format!("E6'_{j} and E6''_{j} off by opposite points"),
                By::OwnWeight(j),
                plain(a),
                Box::new(move |st, _| {
                    st.multi.legs[j].d_aud += delta;
                    st.c_aud2[j] -= delta;
                }),
            );
            row(
                format!("D_aud_{j} = O"),
                By::Statement("D_aud = O"),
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
    for (id, i) in [
        ("Y_a is the sender's key", 0),
        ("Y_a is payee 0's key", 10),
        ("Y_a is payee 1's key", 11),
    ] {
        rows.push((
            id.into(),
            By::Statement("AuditorKeyAsParty: the auditor key is the sender or a recipient"),
            true,
            SecondPayment {
                y_a: key(i).y,
                ..plain(true)
            },
            Box::new(|_, _| ()),
            none(),
        ));
    }
    for a in [true, false] {
        let on = if a { "" } else { ", no state's copy" };
        for j in 0..2usize {
            rows.push((
                format!("E7_{j}: V_v not opened{on}"),
                By::Line("E7", j),
                a,
                plain(a),
                Box::new(|_, _| ()),
                Box::new(move |l| l[j][4] += delta),
            ));
        }
    }
    let mut cases: Vec<Case> = (rows.into_iter())
        .map(|(id, by, auditor, p, edit, commitments)| {
            let (statement, proof) = forge(g, &key(0), &p, edit, commitments, &mut rng(SEED))
                .expect("the forging prover");
            Case {
                id,
                by,
                auditor,
                statement,
                proof,
            }
        })
        .collect();
    for (auditor, on) in [(true, ""), (false, ", no state's copy")] {
        let (statement, mut proof) = forge(
            g,
            &key(0),
            &plain(auditor),
            |_, _| (),
            |_| (),
            &mut rng(SEED),
        )
        .expect("the forging prover");
        proof.multi.z_gb += fr(1);
        cases.push(Case {
            id: format!("E8: V_b not opened{on}"),
            by: By::Line("E8", 0),
            auditor,
            statement,
            proof,
        });
    }
    cases
}

/// The two controls of [`transfer_cases`], without and with the state's copies.
pub fn transfer_controls(g: &Gens<C>) -> [(SecondTransferStatement<C>, SecondTransferProof<C>); 2] {
    [false, true].map(|a| {
        forge(g, &key(0), &plain(a), |_, _| (), |_| (), &mut rng(SEED)).expect("the forging prover")
    })
}

/// Refused by `c.by` and by nothing else: a refusal's statement has no line that fails, a line's statement no refusal. The
/// merged check refuses each too; the one with E6″ under the power of E6′ takes a [`By::OwnWeight`] row and no line's.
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
        By::OwnWeight(j) => {
            let both = vec![("E6'", j), ("E6''", j)];
            (both, None, crate::ZError::Verify("E6'"))
        }
    };
    if (failed.clone(), refused.clone()) != (want.0, want.1) {
        return Err(format!("{}: not alone: {failed:?} {refused:?}", c.id));
    }
    if verdict != Some(want.2) {
        return Err(format!("{}: {verdict:?}", c.id));
    }
    if verify_transfer_second_merged(g, &c.statement, &c.proof).is_ok() {
        return Err(format!("{}: the merged check takes it", c.id));
    }
    let shared = verify_shared_weight(g, &c.statement, &c.proof).is_ok();
    if shared == matches!(c.by, By::Line(..)) {
        return Err(format!("{}: under a shared power: {shared}", c.id));
    }
    Ok(())
}

/// A statement of another domain or length, with the honest payment's proof made over those bytes.
pub struct DomainCase {
    pub id: String,
    pub auditor: bool,
    /// The decoder's refusal.
    pub refusal: &'static str,
    pub statement: Vec<u8>,
    pub proof: Vec<u8>,
    /// A verifier that reads the payment and absorbs these bytes finds no line that fails: the decoder alone refuses it.
    pub alone: bool,
}

/// SAU-0010: the built form's op tag, its id, 32 bytes more; then a fee word every line reads as the honest one; per form.
pub fn domain_cases(g: &Gens<C>) -> Vec<DomainCase> {
    type Bytes = fn(&mut Vec<u8>);
    let edits: [(&str, &str, Bytes); 3] = [
        ("the built op tag", "opTag", |b| {
            b[..32].copy_from_slice(&TransferMode::Bundle.op_tag())
        }),
        ("the built proof system id", "proofSystemId", |b| {
            b[32..64].copy_from_slice(&proof_system_id_multi::<C>())
        }),
        ("32 bytes more", "transfer statement length", |b| {
            b.extend([0; 32])
        }),
    ];
    let fee: (&str, &str, Bytes) = ("the fee plus r", "word does not fit uint64", |b| {
        let mut n = Fr::<C>::MODULUS;
        n.add_with_carry(&fr(plain(true).header.fee.into()).into_bigint());
        b[288..320].copy_from_slice(&n.to_bytes_be())
    });
    let mut rows = Vec::new();
    for edits in [&edits[..], &[fee]] {
        for auditor in [true, false] {
            let on = if auditor { "" } else { ", no state's copy" };
            for &(id, refusal, edit) in edits {
                let p = plain(auditor);
                let (statement, st, proof) =
                    forge_bytes(g, &key(0), &p, edit, &mut rng(SEED)).expect("the forging prover");
                let failed = failures_bytes(g, &statement, &st, &proof);
                rows.push(DomainCase {
                    id: format!("{id}{on}"),
                    auditor,
                    refusal,
                    statement,
                    proof: proof.encode(),
                    alone: failed.is_ok_and(|l| l.is_empty()),
                });
            }
        }
    }
    rows
}

// ---- the files ----

/// The files of the forms with a second auditor in `smartcontracts/vectors/zether/`, `(name, value)`.
pub fn files() -> Vec<(String, Value)> {
    let g = Gens::<C>::new();
    let wide = Gens::<C>::wide();
    vec![
        ("aud2_transfer.json".into(), transfer_json(&g)),
        ("aud2_transfer_negative.json".into(), negative_json(&g)),
        ("aud2_opening.json".into(), opening_json(&g)),
        ("aud2_tax.json".into(), tax_json(&wide)),
        ("aud2_tax_negative.json".into(), tax_negative_json(&wide)),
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

/// A direct call that names the state's auditor with `check` (SAU-0031).
fn to_auditor(p: &mut SecondPayment<C>, check: u8) {
    let ua = key(AUDITOR).ua();
    p.header.binding = Binding::Unwrap(direct_binding(&NamedAuditor { ua, check }));
}

fn transfer_json(g: &Gens<C>) -> Value {
    use TransferMode::*;
    let most = [7u64; 16];
    type More = fn(&mut SecondPayment<C>);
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
    let fourteen = [7u64; 14];
    let more: [(&str, TransferMode, bool, &[u64], More); 5] = [
        (", direct", Bundle, true, &[1_234], |p| to_auditor(p, 0)),
        (
            ", direct, the auditor's key checked",
            Hash,
            true,
            &[5, 900],
            |p| to_auditor(p, 1),
        ),
        (", no reference", Hash, true, &[1_234], |p| {
            p.pay_id = [0; 32]
        }),
        (", no reference", Hash, false, &[1_234], |p| {
            p.pay_id = [0; 32]
        }),
        // the most BUNDLE takes; a decoy fee would cost it a recipient under the gas cap
        ("", Bundle, true, &fourteen, |p| p.decoy_fee = 0),
    ];
    let forms = forms.map(|(mode, a, values)| ("", mode, a, values, (|_| ()) as More));
    let row = |(i, (what, mode, auditor, values, edit)): (usize, (&str, _, bool, &[u64], More))| {
        let mut p = payment(mode, auditor, values);
        p.decoy_fee = if values.len() > 1 { 2 } else { 0 };
        edit(&mut p);
        let (st, proof, w) =
            prove_transfer_second(g, &key(0), &p, &mut rng(0x6175_6432 + i as u64)).expect("a row");
        let (stmt, bytes) = (st.encode(), proof.encode());
        assert!(SecondTransferStatement::<C>::decode(&stmt).expect("decodes") == st);
        assert!(SecondTransferProof::<C>::decode(&bytes, values.len()).expect("decodes") == proof);
        let tr = verify_transfer_second(g, &st, &proof).expect("verifies");
        verify_transfer_second_merged(g, &st, &proof).expect("verifies merged");
        let (rho, weights) = fold_of(g, &st, &proof).expect("a valid proof");
        let weights = weights
            .iter()
            .map(|(e, w)| json!({"line": e, "weight": sc(w)}));
        let m = &st.multi;
        let legs = m.legs.iter().zip(&st.c_aud2);
        json!({
            "id": format!("{}, M = {}, {}{what}", mode_name(mode), values.len(), if auditor { "both auditors" } else { "C alone" }),
            "recordMode": mode_name(mode), "auditorOn": auditor, "M": values.len(), "decoyFee": p.decoy_fee.to_string(),
            "header": header_json(&m.header), "payId": hx(&st.pay_id),
            "yFrom": pt(&m.y_f), "yAuditor": pt(&m.y_a), "ySecondAuditor": pt(&st.y_c),
            "secondAuditorUA": hx(&ua_of::<C>(&st.y_c)), "accC": pt(&m.acc.c), "accD": pt(&m.acc.d),
            "dOut": pt(&m.d_out), "cDeb": pt(&m.c_deb),
            "legs": legs.map(|(l, c)| json!({"yTo": pt(&l.y_t), "cOut": pt(&l.c_out), "cAud": pt(&l.c_aud),
                "dAud": pt(&l.d_aud), "cAud2": pt(c)})).collect::<Vec<_>>(),
            "statement": hx(&stmt), "proof": hx(&bytes), "witness": witness_json(&w),
            "challenges": challenges_json(&tr),
            "foldRho": sc(&rho), "foldWeights": weights.collect::<Vec<_>>(),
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
        "_comment": "Z_TX2 (SAU-0010): the transfer with a second auditor's copy on every leg, per record mode and with the state's copies (relayed, or direct under the auditor's word) or without them (direct); payId 0 for no reference. statement = header ‖ payId ‖ yFrom ‖ yAuditor ‖ ySecondAuditor ‖ accC ‖ accD ‖ dOut ‖ cDeb ‖ be32(M) ‖ legs; proof = the built multi-recipient layout with A_aud2_j after A_Daud_j; record = R2 of SAU-0038. foldRho = the merged check's rho, challenge(absorb(state after sigma.c, \"fold.proof\", proof), \"fold.rho\"); foldWeights = the weight of each line in it, in order: the lines present take consecutive powers, E6''_j after E6'_j and before E7_j, and a line left out leaves no gap; the range proofs go on from the next power. directBinding (SAU-0031): keccak256(keccak256(tag) ‖ auditorUA ‖ auditorCheck). Test keys only (m/12381/60/i/7 of the seed 0x07 × 64). Generated by zether-cli aud2-vectors; do not edit. UNAUDITED.",
        "curve": "bls12381",
        "proofSystemIdLabel": format!("{}/aud2", std::str::from_utf8(C::PROOF_SYSTEM_LABEL).expect("ascii")),
        "proofSystemIdAud2": hx(&proof_system_id_aud2::<C>()),
        "opTag": {"HASH": tag(Hash), "BUNDLE": tag(Bundle)},
        "directBinding": {"tag": "SCAAS-ZETHER-AUDITOR2-V1", "rows": bindings},
        "rows": forms.into_iter().chain(more).enumerate().map(row).collect::<Vec<_>>(),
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
                By::OwnWeight(j) => ("ownWeight", "E6'", Some(j)),
            };
            json!({"id": c.id, "by": by, "refusal": name, "leg": leg, "isolated": true, "statement": hx(&c.statement.encode()),
                "proof": hx(&c.proof.encode()), "control": usize::from(c.auditor)})
        })
        .collect();
    let domain = domain_cases(g).into_iter().map(|c| {
        assert!(c.alone, "{}", c.id);
        json!({"id": c.id, "by": "decoder", "refusal": c.refusal, "isolated": true, "statement": hx(&c.statement),
            "proof": hx(&c.proof), "control": usize::from(c.auditor)})
    });
    json!({
        "_comment": "Z_TX2 negatives (SAU-0010, SAU-0011): each row a statement with a proof made over it, one value wrong when the challenge is drawn and every response honest (E8's alone moves a response, z_gb, which no other line reads). by = line: the reference verifier fails that line alone, on that leg; by = statement: every line holds and the verifier refuses the statement's points; by = ownWeight: E6'_j and E6''_j are off by opposite points, so a merged check that gives E6''_j the power of E6'_j accepts the row and the right one refuses it; its refusal is E6'_j, the first of the two that a verifier of each line alone meets. isolated: true in every row, one rule alone refusing. domain (by = decoder): a proof made over the statement's bytes with the built form's op tag or id, or 32 bytes more, or the fee word plus r, which every line reads as the honest fee; the decoder alone refuses each. control: the index of the same payment unchanged, drawn from the same seed. Generated by zether-cli aud2-vectors; do not edit. UNAUDITED.",
        "curve": "bls12381",
        "controls": controls,
        "domain": domain.collect::<Vec<_>>(),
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
        bad(
            "the same copy opened as the state's auditor's kind",
            e.clone(),
            v,
            &as_kind_2(&st, &e, v, &c),
        );
    }
    rows
}

/// C's copy opened under the kind `AUDITOR` (2), whose equations it satisfies, written in kind 4's encoding: the kind byte in
/// the challenge alone tells them apart.
pub fn as_kind_2(
    st: &SecondTransferStatement<C>,
    e: &SecondEntry<C>,
    amount: u64,
    c: &crate::keys::ZetherKey<C>,
) -> Vec<u8> {
    let leg = &st.multi.legs[e.index as usize];
    let built = Entry {
        chain_id: e.chain_id,
        chain_uid: e.chain_uid,
        token: e.token,
        entry_ref: e.entry_ref,
        index: e.index,
        y_t: leg.y_t,
        c_out: leg.c_out,
        d_out: st.multi.d_out,
        y_a: c.y,
        c_aud: e.c_aud2,
        d_aud: e.d_aud,
    };
    let kind = OpeningKind::Auditor;
    let two = open_chaum_pedersen(&built, amount, kind, c, &mut rng(882)).expect("opens");
    verify_opening(&built, amount, kind, &two).expect("holds as kind 2");
    let point = |i: usize| Tok::Bytes(two[128 + 160 * i..256 + 160 * i].to_vec());
    let z = Tok::Word(two[64..96].try_into().expect("a word"));
    abi::encode(&[Tok::Bytes(encode_point::<C>(&c.y)), point(0), point(1), z])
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

// ---- the taxed payment (SAU-0012) ----

/// A statement of `Z_TX_TAX2`, its proof, the one check that refuses it, beside its control ([`crate::tax_fixtures`]).
fn tax_case(
    g: &Gens<C>,
    (id, auditor, check, refusal): (String, bool, Check, &'static str),
    y_c: P,
    how: Forge<C>,
) -> tax_fixtures::Case {
    let own = Some(key(SECOND).y);
    let p = tax_fixtures::plain_payment(auditor);
    // one seed: the bad row is its control but for the change
    let seed = 1_000 + u64::from(auditor);
    let control = Forge::default();
    tax_fixtures::Case {
        id,
        check,
        refusal,
        bad: forged_as(g, Some(y_c), &p, how, seed),
        control: forged_as(g, own, &p, control, seed),
    }
}

/// What the form adds to the built one's negatives: its copy, its key, and leg 0 without the state's copy.
pub fn tax_cases(g: &Gens<C>) -> Vec<tax_fixtures::Case> {
    const PARTY: &str = "SecondAuditorAsParty: Y_c is the sender's or a recipient's key";
    let c = key(SECOND);
    let delta = generator::<C>() * fr(5);
    let x_c = c.x.inverse().expect("a key");
    let mut cases = Vec::new();
    let mut add = |id: &str, auditor: bool, check, refusal, y_c, how| {
        let on = if auditor { "" } else { ", no state's copy" };
        let row = (format!("{id}{on}"), auditor, check, refusal);
        cases.push(tax_case(g, row, y_c, how));
    };
    let second = |f: EditSecond<C>| Forge {
        edit_second: Some(f),
        ..Forge::default()
    };
    let edit = |f: tax_hooks::Edit<C>| Forge {
        edit: Some(f),
        ..Forge::default()
    };
    // the state's copies follow the t of their leg; C's is refitted by the forging prover
    let under = |st: &mut TaxStatement<C>, w: &mut MultiTransferWitness<C>, t: Fr<C>| {
        w.t[0] = t;
        st.legs[0].d_aud = generator::<C>() * t;
        if st.auditor_on() {
            st.legs[0].c_aud = generator::<C>() * w.v[0] + st.y_a * t;
        }
    };
    for a in [true, false] {
        let e6 = Check::Sigma(Equation::E6Second);
        add(
            "E6Second: C_aud2_0 of another amount",
            a,
            e6,
            MERGED,
            c.y,
            second(Box::new(move |s, _, _| s.1 += delta)),
        );
        add(
            "E6Second: the copy of leg 1's amount",
            a,
            e6,
            MERGED,
            c.y,
            second(Box::new(|s, _, w| {
                s.1 = generator::<C>() * w.v[1] + s.0 * w.t[0];
            })),
        );
        add(
            "E6Prime_0 and E6Second off by opposite points",
            a,
            Check::SecondWeight,
            MERGED,
            c.y,
            Forge {
                edit: Some(Box::new(move |st, _| st.legs[0].d_aud += delta)),
                ..second(Box::new(move |s, _, _| s.1 -= delta))
            },
        );
        add(
            "C_aud2_0 = O",
            a,
            Check::SecondCopyZero,
            "C_aud2 = O",
            c.y,
            edit(Box::new(move |st, w| under(st, w, -w.v[0] * x_c))),
        );
        for (id, y, refusal) in [
            ("Y_c = O", P::zero(), "Y_c = O"),
            ("Y_c is the sender's key", key(0).y, PARTY),
            ("Y_c is the payee's key", key(1).y, PARTY),
            ("Y_c is the tax account's key", key(2).y, PARTY),
            ("Y_c is the fee payee's key", key(3).y, PARTY),
        ] {
            add(id, a, Check::SecondKey, refusal, y, Forge::default());
        }
    }
    add(
        "Y_c = Y_a",
        true,
        Check::SecondKey,
        "SecondAuditorAsParty: Y_c = Y_a",
        key(AUDITOR).y,
        Forge::default(),
    );
    // leg 0's randomness point is C's alone here: under another t C opens nothing (row 17)
    add(
        "E6Prime_0: D_aud_0 of another t",
        false,
        Check::Sigma(Equation::E6Prime),
        MERGED,
        c.y,
        edit(Box::new(move |st, _| st.legs[0].d_aud += delta)),
    );
    add(
        "D_aud_0 = O",
        false,
        Check::DAudZero,
        "D_aud = O",
        c.y,
        edit(Box::new(move |st, w| under(st, w, Fr::<C>::zero()))),
    );
    cases
}

/// An honest taxed payment with a second auditor: direct without the state's copies, relayed with them.
pub fn tax_payment(b: &Block, a: Amounts, auditor: bool) -> SecondTaxPayment<C> {
    let mut tax = tax_fixtures::payment(b, a, auditor, 1_000);
    if !auditor {
        tax.header.binding = payment(TransferMode::Hash, false, &[1]).header.binding;
    }
    tax.block.pay_id = [0x99; 32];
    SecondTaxPayment {
        tax,
        y_c: key(SECOND).y,
    }
}

fn tax_json(g: &Gens<C>) -> Value {
    let t = [80_000, 7, 80_000, 7];
    let wide = [80_000, 0, 100_000, 50];
    let (two, three) = (terms(t, 1, None), terms(t, 1, Some([10_000, 0])));
    let amounts = |n: u128, t: u128, f: u128, fee| Amounts { n, t, f, fee };
    let forms = [
        (
            "M = 2, both auditors",
            &two,
            amounts(100_000, 8_007, 0, 0),
            true,
            false,
        ),
        (
            "M = 2, C alone, a public fee",
            &two,
            amounts(100_000, 8_007, 0, 25),
            false,
            false,
        ),
        (
            "M = 3, both auditors",
            &three,
            amounts(100_000, 8_007, 1_000, 0),
            true,
            false,
        ),
        (
            "M = 3, C alone",
            &three,
            amounts(100_000, 8_007, 1_000, 0),
            false,
            false,
        ),
        (
            "M = 2, C alone, a range of rates",
            &terms(wide, 0, None),
            amounts(100_000, 8_500, 0, 0),
            false,
            false,
        ),
        (
            "M = 2, both auditors, both envelopes",
            &two,
            amounts(100_000, 8_007, 0, 0),
            true,
            true,
        ),
    ];
    let row = |(i, (id, b, a, auditor, envelopes)): (
        usize,
        (&str, &Block, Amounts, bool, bool),
    )| {
        let mut p = tax_payment(b, a, auditor);
        if envelopes {
            let word = |s: &str| keccak256(format!("scaas.vectors.ztax.{s}").as_bytes());
            let (salt, pay_no) = (word("salt"), word("payNo"));
            let reference = PayRef { salt, pay_no };
            p.tax.block.pay_id = reference.pay_id();
            p.tax.reference = Some(reference);
            let to = [(Role::Payee, 3, 1), (Role::TaxAccount, 4, 2)];
            let to = to.map(|(role, kem_version, i)| EnvelopeTo {
                role,
                kem_version,
                kem_pk: tax_kem(i).1,
            });
            p.tax.envelopes = to.to_vec();
        }
        let mut r = rng(0x7461_7832 + i as u64);
        let t = prove_tax_second(g, &key(0), &p, &mut r).expect("a row");
        let (st, w) = (&t.statement, &t.witness);
        let (stmt, proof) = (st.encode(), t.proof.encode());
        assert!(SecondTaxStatement::<C>::decode(&stmt).expect("decodes") == *st);
        let ranges = b.ranges().expect("the block's list");
        assert!(SecondTaxProof::<C>::decode(&proof, &ranges).expect("decodes") == t.proof);
        let tr = verify_tax_second(g, &stmt, &proof).expect("verifies");
        let (rho, weights) = tax_hooks::fold_of(g, &stmt, &proof, true).expect("a valid proof");
        let weights = weights
            .iter()
            .map(|(e, w)| json!({"line": e, "weight": sc(w)}));
        let (x, h) = (&st.tax, &st.tax.header);
        let legs = x.legs.iter().enumerate().map(|(j, l)| {
            let c = if j == 0 { st.c_aud2 } else { P::zero() };
            json!({"yTo": pt(&l.y_t), "cOut": pt(&l.c_out), "cAud": pt(&l.c_aud), "dAud": pt(&l.d_aud), "cAud2": pt(&c)})
        });
        let env = t.envelopes.iter().map(|e| {
            json!({"role": e.role as u8, "kemVersion": e.kem_version.to_string(), "envelope": hx(&e.bytes)})
        });
        json!({
            "id": id, "feeLeg": b.fee_leg(), "auditorOn": auditor, "header": header_json(h), "words": block_json(&x.block),
            "taxClass": x.tax_class, "yFrom": pt(&x.y_f), "yAuditor": pt(&x.y_a), "ySecondAuditor": pt(&st.y_c),
            "secondAuditorUA": hx(&ua_of::<C>(&st.y_c)), "accC": pt(&x.acc.c), "accD": pt(&x.acc.d), "dOut": pt(&x.d_out),
            "cDeb": pt(&x.c_deb), "legs": legs.collect::<Vec<_>>(), "envelopes": env.collect::<Vec<_>>(),
            "statement": hx(&stmt), "proof": hx(&proof), "witness": witness_json(w),
            "challenges": challenges_json(&tr),
            "foldRho": sc(&rho), "foldWeights": weights.collect::<Vec<_>>(),
            "record": hx(&st.record()), "memo": hx(&w.memo),
            "entryRef": hx(&st.second_entry(ua_of::<C>(&st.y_c)).expect("leg 0").entry_ref),
        })
    };
    let label = std::str::from_utf8(OP_TAG_LABEL_AUD2).expect("ascii");
    json!({
        "_comment": "Z_TX_TAX2 (SAU-0012): the taxed payment with a second auditor's copy on the payee's leg, with the state's copies (relayed) or without them (direct, the binding word of aud2_transfer.json's directBinding). statement = ZTX-0011's with ySecondAuditor after yAuditor and cAud2 after leg 0's dAud (legs 1 and 2 have none, written here as O); proof = the built layout with A_aud2_0 after A_Daud_0; record = R2 of SAU-0038 with the byte 0x03. foldRho = the merged check's rho; foldWeights = the weight of each sigma line in it, in order: the lines present take consecutive powers, E6''_0 after E6'_0 and before E7_0, and a line left out leaves no gap. Test keys only (m/12381/60/i/7 of the seed 0x07 × 64). Generated by zether-cli aud2-vectors; do not edit. UNAUDITED.",
        "curve": "bls12381",
        "proofSystemIdLabel": format!("{}/tax/aud2", std::str::from_utf8(C::PROOF_SYSTEM_LABEL).expect("ascii")),
        "proofSystemIdTaxAud2": hx(&proof_system_id_tax_aud2::<C>()),
        "opTag": {"label": label, "tag": hx(&op_tag_tax_aud2())},
        "rows": forms.into_iter().enumerate().map(row).collect::<Vec<_>>(),
    })
}

/// Every negative of `Z_TX_TAX2` by its section of `aud2_tax_negative.json`, each refused by its check and by nothing else; `wrap`'s
/// with the field element each leg is.
pub fn tax_negatives(g: &Gens<C>) -> Vec<(&'static str, Vec<tax_fixtures::Case>, Vec<Fr<C>>)> {
    let y_c = Some(key(SECOND).y);
    let own = |c: &tax_fixtures::Case| {
        matches!(c.check, Check::OpTag | Check::ProofSystemId | Check::Length)
    };
    let (domain, decoder) = tax_fixtures::decoder_cases(g, y_c)
        .into_iter()
        .partition(own);
    let (wrap, values) = tax_fixtures::wrap_cases(g, y_c).into_iter().unzip();
    vec![
        ("second", tax_cases(g), vec![]),
        ("domain", domain, vec![]),
        ("decoder", decoder, vec![]),
        ("rule", tax_fixtures::rule_cases(g, y_c), vec![]),
        ("equalKeys", tax_fixtures::equal_key_cases(g, y_c), vec![]),
        ("sigma", tax_fixtures::sigma_cases(g, y_c), vec![]),
        ("shape", tax_fixtures::shape_cases(g, y_c), vec![]),
        ("shift", tax_fixtures::shift_cases(g, y_c), vec![]),
        ("wrap", wrap, values),
    ]
}

fn tax_negative_json(g: &Gens<C>) -> Value {
    let mut file = json!({
        "_comment": "Z_TX_TAX2 negatives (SAU-0011, SAU-0012), as tax_negative.json's: each `bad` a statement with a proof made over it, one value wrong when the challenge is drawn and every response honest, refused, and accepted by a verifier without `check` alone. second: the second auditor's copy and key, and leg 0's randomness point without the state's copy; check secondWeight: E6'_0 and E6''_0 off by opposite points, accepted by a merged check that gives E6''_0 the power of E6'_0. domain: the built taxed form's op tag or id, or 32 bytes more. decoder, rule, equalKeys, sigma, shape, shift: tax_negative.json's rows in this form. wrap: tax_wrap.json's, `value` the leg's field element; C_acc is fabricated, so the verifier is called on them directly. isolated: true in every row, `check` alone refusing it. `control` is an index into `controls`. Generated by zether-cli aud2-vectors; do not edit. UNAUDITED.",
        "curve": "bls12381",
    });
    for (section, cases, values) in tax_negatives(g) {
        let mut v = cases_sharing(cases);
        let rows = v["rows"].as_array_mut().expect("rows");
        for row in rows.iter_mut() {
            row["isolated"] = json!(true);
        }
        for (row, value) in rows.iter_mut().zip(&values) {
            row["value"] = json!(sc(value));
        }
        file[section] = v;
    }
    file
}
