// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! SAU-0073: the entries with a second auditor C through the lean route: their requests, the payments from a balance (ops 18 and 19) and
//! the disclosures of an entry with C. The payouts of the pool stand in `lean_pool_map.rs` and `lean_pool_checks.rs`. UNAUDITED.
#![recursion_limit = "256"]

mod common;
#[path = "common/lean.rs"]
mod lean;
#[path = "common/world.rs"]
mod world;

use common::{abi, json as read_json};
use lean::*;
use pqz_ffi::stmt::aud2::{Aud2Form, AUD2_FORMS, MAX_PROOF_AUD2, OP_TRANSFER_TAX_AUD2};
use pqz_ffi::{stmt, INVALID};
use scaas_pqz_verifier::lean::ENTRIES;
use world::*;

const REF: B256 = B256::repeat_byte(0xee);

fn seven() -> impl Iterator<Item = &'static str> {
    let all = ENTRIES.into_iter();
    all.filter(|e| e.ends_with("SecondAuditor"))
}

async fn answer(w: World, q: &Value) -> Result<Value, String> {
    Lean::new(w, all_valid(), &CONFIG).answer(q).await
}

async fn refused(w: World, q: &Value) -> Option<String> {
    answer(w, q).await.err()
}

// ------------------------------------------------------------------ the request

/// The paths of every value below `v`.
fn leaves(v: &Value, at: &str, out: &mut Vec<String>) {
    let deeper: Vec<(String, &Value)> = match v {
        Value::Object(o) => o.iter().map(|(k, v)| (k.clone(), v)).collect(),
        Value::Array(a) => a
            .iter()
            .enumerate()
            .map(|(i, v)| (i.to_string(), v))
            .collect(),
        _ => return out.push(at.to_owned()),
    };
    for (k, v) in deeper {
        leaves(v, &format!("{at}/{k}"), out);
    }
}

/// Every named value of each entry is in its `requestId`, in both encodings, and none can be left out; a value of another entry's is
/// refused.
#[test]
fn every_value_of_the_seven_is_bound_and_required() {
    assert_eq!(seven().count(), 7);
    for entry in seven() {
        let q = common::request(entry);
        let r = read_json(&q).unwrap_or_else(|e| panic!("{entry}: {e}"));
        let back = abi(&r.abi()).unwrap_or_else(|e| panic!("{entry} in ABI: {e}"));
        assert_eq!((back.id, back.op.entry), (r.id, entry));
        let mut paths = vec![];
        leaves(&q["op"]["args"], "/op/args", &mut paths);
        assert!(paths.len() > 6, "{entry}: {}", paths.len());
        for p in paths {
            let mut x = q.clone();
            let v = x.pointer_mut(&p).unwrap();
            *v = match &*v {
                Value::Number(n) => json!(n.as_u64().unwrap() ^ 1),
                v => {
                    let mut s = v.as_str().unwrap().to_owned();
                    let last = s.pop().unwrap();
                    s.push(if last == '1' { '2' } else { '1' });
                    json!(s)
                }
            };
            if p.ends_with("auditorCheck") {
                x.pointer_mut(&p).unwrap().clone_from(&json!(1));
            }
            let other = read_json(&x).unwrap_or_else(|e| panic!("{entry} {p}: {e}"));
            assert_ne!(other.id, r.id, "{entry} {p}");
            assert_eq!(abi(&other.abi()).unwrap().id, other.id, "{entry} {p}");
            // gone, and beside another
            let (of, k) = p.rsplit_once('/').unwrap();
            if let Some(o) = q.pointer(of).and_then(Value::as_object) {
                let mut x = q.clone();
                let mut less = o.clone();
                less.remove(k);
                *x.pointer_mut(of).unwrap() = less.into();
                assert_eq!(read_json(&x).err(), Some("BAD_REQUEST"), "{entry}: no {p}");
                let mut x = q.clone();
                x.pointer_mut(of).unwrap()["another"] = json!(1);
                assert_eq!(read_json(&x).err(), Some("BAD_REQUEST"), "{entry} {of}");
            }
        }
    }
}

/// The token's auditor stands in the payment's own struct: beside it, or a flag that is none, is refused, in ABI too.
#[test]
fn the_payments_with_c_name_the_auditor_once() {
    for entry in [TRANSFER_2, TAX_2] {
        let q = common::request(entry);
        for (at, v) in [
            ("auditorUA", json!(AUD)),
            ("auditorKeyVersion", json!("1")),
            ("auditorCheck", json!(0)),
            ("amount", json!("1")),
        ] {
            let mut x = q.clone();
            x["op"][at] = v;
            assert_eq!(read_json(&x).err(), Some("BAD_REQUEST"), "{entry} {at}");
        }
        let mut three = q.clone();
        for k in ["auditorUA", "auditorKeyVersion", "auditorCheck"] {
            three["op"][k] = q["op"]["args"]["a"][k].clone();
        }
        assert_eq!(read_json(&three).err(), Some("BAD_REQUEST"), "{entry}");
        let mut x = q.clone();
        x["op"]["args"]["a"]["auditorCheck"] = json!(3);
        assert_eq!(read_json(&x).err(), Some("BAD_REQUEST"), "{entry}: flag 3");
        // the same word in the ABI form
        let bytes = read_json(&q).unwrap().abi();
        let two = B256::with_last_byte(2);
        let at: Vec<usize> = (0..bytes.len() / 32)
            .filter(|i| {
                let w = |i: usize| bytes.get(32 * i..32 * (i + 1));
                w(*i) == Some(&two[..]) && w(i + 1) == Some(&[0x63; 32])
            })
            .collect();
        assert_eq!(at.len(), 1, "{entry}");
        let mut bad = bytes.clone();
        bad[32 * at[0] + 31] = 3;
        assert_eq!(abi(&bad).err(), Some("BAD_REQUEST"), "{entry}: flag 3");
    }
}

/// VS-0003: a payment with C is a debit, signed by `pqzAuth` with its `binding`; the six others are not and name none.
#[test]
fn the_seven_have_the_one_signature_of_their_class() {
    for entry in seven() {
        let q = common::request(entry);
        let debit = entry.starts_with("mtxConfidential");
        let own = if debit { "pqzAuth" } else { "requestSig" };
        assert_eq!(q["op"].get("binding").is_some(), debit, "{entry}");
        for f in ["pqzAuth", "poolAuth", "requestSig"] {
            let mut x = q.clone();
            let sig = x.as_object_mut().unwrap().remove(own).unwrap();
            x[f] = sig;
            let want = (f != own).then_some("BAD_REQUEST");
            assert_eq!(read_json(&x).err(), want, "{entry}: {f}");
        }
        let mut x = q.clone();
        if debit {
            x["op"].as_object_mut().unwrap().remove("binding");
        } else {
            x["op"]["binding"] = json!(B256::ZERO);
        }
        assert_eq!(read_json(&x).err(), Some("BAD_REQUEST"), "{entry}: binding");
    }
}

/// The kept route has no entry with a second auditor.
#[tokio::test]
async fn the_kept_route_knows_none_of_the_seven() {
    let st = transfer();
    let s = service(world(&st, &[]), no_proof());
    for entry in seven() {
        // without its openings, which that route's depth has no room for
        let op = json!({"entry": entry, "args": {}});
        let r = verdict(&s, &request(op, &st, b"proof")).await;
        assert_refused(&r, "UNKNOWN_ENTRY");
    }
}

// ------------------------------------------------------------------ the payments from a balance

/// Every form of the set gets its verdict on its token, under the id with a second auditor (the harness holds the verdict to the
/// statement's own word); on a token of the other flag its length is none, or a form's of that flag and its id is not the token's.
#[tokio::test]
async fn a_payment_with_c_gets_its_verdict_in_every_form() {
    assert!(AUD2_FORMS.len() > 8);
    for f in AUD2_FORMS {
        let (q, w) = payment_2(f);
        let v = answer(w, &q)
            .await
            .unwrap_or_else(|e| panic!("{}: {e}", f.name));
        let id = json!(second_id(f.split));
        assert_eq!(v["pqzVerdict"]["proofSystemId"], id, "{}", f.name);
        let (_, mut w) = payment_2(f);
        w.opening = !f.split;
        let got = refused(w, &q).await;
        let long = |g: &Aud2Form| (g.op, g.split, g.stmt) == (f.op, !f.split, f.stmt);
        let want = ["STATEMENT_LENGTH", "PROOF_SYSTEM"][usize::from(AUD2_FORMS.iter().any(long))];
        assert_eq!(got.as_deref(), Some(want), "{}", f.name);
    }
}

/// The set's own proofs of every form through the production check, and the same with one byte of the proof moved.
#[tokio::test]
async fn real_proofs_of_payments_with_c() {
    let taxed = |f: &&Aud2Form| f.op == OP_TRANSFER_TAX_AUD2;
    let forms = [
        AUD2_FORMS.iter().find(|f| !taxed(f) && !f.split && f.aud),
        AUD2_FORMS.iter().find(|f| !taxed(f) && f.split && f.aud),
        AUD2_FORMS.iter().find(|f| taxed(f) && !f.split && f.aud),
        AUD2_FORMS.iter().find(|f| taxed(f) && f.split && f.fee),
    ];
    for f in forms.map(Option::unwrap) {
        let (st, proof) = second_vector(f.name);
        assert_eq!((st.len(), &st[32..64]), (f.stmt, &second_id(f.split)[..]));
        let (q, mut w) = payment_2(f);
        // the vector's parties hold its keys at the versions the request names
        let mut at = if taxed(&f) { 1_024 } else { 672 };
        let a = &q["op"]["args"];
        let mut named = vec![(st_word(&st, stmt::H_FROM), 5)];
        named.extend(
            (0..f.place.len() as u8).map(|i| (B256::repeat_byte(0x10 + i), 20 + u64::from(i))),
        );
        if f.aud {
            named.push((AUD, 7));
        }
        named.push((SECOND, 10));
        for (ua, v) in named {
            w.keys
                .insert((ua, v), key(&st[at..at + PK], &[at as u8; 8]));
            w.current.insert(ua, v);
            at += PK;
        }
        w.statement = st.clone();
        let mut op = q["op"].clone();
        op["args"] = a.clone();
        op["args"]["t"]["fromUA"] = json!(st_word(&st, stmt::H_FROM));
        let asked = asking_op(&op, &st, &proof);
        let l = Lean::new(w, real_offchain(), &CONFIG);
        l.answer(&asked)
            .await
            .unwrap_or_else(|e| panic!("{}: {e}", f.name));
        let mut other = proof.clone();
        other[1000] ^= 1;
        let got = l.answer(&asking_op(&op, &st, &other)).await.err();
        assert_eq!(got.as_deref(), Some("VERDICT_ZERO"), "{}", f.name);
    }
}

/// SAU-0021: the id with a second auditor is in the statement of these entries and of no other's, and is the token's own.
#[tokio::test]
async fn neither_id_stands_for_the_other() {
    for f in AUD2_FORMS {
        let with = |id: [u8; 32]| {
            let (q, w) = payment_2(f);
            let mut st = w.statement.clone();
            st[32..64].copy_from_slice(&id);
            (
                asking_op(&q["op"], &st, b"proof"),
                World { statement: st, ..w },
            )
        };
        // the built id, and the taxed payment's, on the new entry
        for id in [
            stmt::PQZL_ID,
            stmt::PQZL_SPLIT_ID,
            stmt::tax::PQZL_TAX_ID,
            stmt::tax::PQZL_TAX_SPLIT_ID,
        ] {
            let (q, w) = with(id);
            let got = refused(w, &q).await;
            assert_eq!(got.as_deref(), Some("STATEMENT_PROOF_SYSTEM"), "{}", f.name);
        }
        // the other flag's
        let (q, w) = with(second_id(!f.split).0);
        let got = refused(w, &q).await;
        assert_eq!(got.as_deref(), Some("PROOF_SYSTEM"), "{}", f.name);
        // a token whose view names another set's, or the built one
        for id in [B256::from(stmt::PQZL_ID), B256::ZERO] {
            let (q, mut w) = payment_2(f);
            w.second_psid = Some(id);
            let got = refused(w, &q).await;
            assert_eq!(got.as_deref(), Some("PROOF_SYSTEM"), "{}", f.name);
        }
    }
    // the new ids on a built entry
    for id in [second_id(false), second_id(true)] {
        let mut st = transfer();
        st[32..64].copy_from_slice(&id[..]);
        let got = refused(world(&st, &[]), &asking(SINGLE, &st, b"")).await;
        assert_eq!(got.as_deref(), Some("STATEMENT_PROOF_SYSTEM"));
    }
}

/// VS-0018 step 7: every key of the statement, C's among them: a failing `R_REG`, another owner's, and other bytes in its place.
#[tokio::test]
async fn every_key_of_a_payment_with_c_is_checked() {
    for f in AUD2_FORMS {
        let taxed = f.op == OP_TRANSFER_TAX_AUD2;
        let first = if taxed { 1_024 } else { 672 };
        let n = f.place.len() + 2 + usize::from(f.aud);
        for i in 0..n {
            let (q, w) = payment_2(f);
            let bad = w.statement[first + i * PK..][..PK].to_vec();
            let h = pqz_key_hash(&bad);
            let pqz: Pqz = Arc::new(move |i: &[u8]| {
                let of = 5 + 96;
                let it = i[0] == stmt::OP_REGISTER && i[of..of + PK] == bad[..];
                Ok(if it { INVALID } else { VALID })
            });
            let got = Lean::new(w, pqz, &CONFIG).answer(&q).await.err();
            assert_eq!(got.as_deref(), Some("POP_INVALID"), "{} key {i}", f.name);
            let (q, mut w) = payment_2(f);
            w.owner.insert(h, LISTED);
            let got = refused(w, &q).await;
            assert_eq!(
                got.as_deref(),
                Some("KEY_OWNED_ELSEWHERE"),
                "{} {i}",
                f.name
            );
            let (q, w) = payment_2(f);
            let mut st = w.statement.clone();
            st[first + i * PK..][..PK].fill(0x77);
            let w = World {
                statement: st.clone(),
                ..w
            };
            let got = refused(w, &asking_op(&q["op"], &st, b"proof")).await;
            assert_eq!(got.as_deref(), Some("KEY_MISMATCH"), "{} {i}", f.name);
        }
    }
}

/// One form of each op.
fn two() -> [&'static Aud2Form; 2] {
    let of = |op: u8| {
        let mut all = AUD2_FORMS.iter();
        all.find(|f| f.op == op && f.aud && !f.split).unwrap()
    };
    [of(18), of(19)]
}

/// The digest holds C's words (SAU-0031): each moved after the signature, the registry refuses it.
#[tokio::test]
async fn the_signature_covers_every_word_of_both_auditors() {
    for f in two() {
        let (q, w) = payment_2(f);
        assert_eq!(refused(w, &q).await, None, "{}: control", f.name);
        let mut words = vec![
            ("auditorUA", json!(LISTED)),
            ("auditorKeyVersion", json!("6")),
            ("auditorCheck", json!(1)),
            ("secondAuditorUA", json!(LISTED)),
            ("secondAuditorKeyVersion", json!("9")),
        ];
        if f.op == 18 {
            words.push(("payId", json!(LISTED)));
            words.push(("recordMode", json!(0)));
        }
        for (k, v) in words {
            let mut x = q.clone();
            assert_ne!(x["op"]["args"]["a"][k], v, "{k}");
            x["op"]["args"]["a"][k] = v;
            let got = refused(payment_2(f).1, &x).await;
            assert_eq!(
                got.as_deref(),
                Some("SUBJECT_SIG_INVALID"),
                "{} {k}",
                f.name
            );
        }
        // the built struct's signature over the same statement
        let mut x = q.clone();
        let built = typed_as_built(&q);
        x["pqzAuth"]["signature"] = json!(built);
        let got = refused(payment_2(f).1, &x).await;
        assert_eq!(got.as_deref(), Some("SUBJECT_SIG_INVALID"), "{}", f.name);
    }
}

/// The seal of `q`'s sender over the built twin's digest.
fn typed_as_built(q: &Value) -> B256 {
    let mut b = q.clone();
    let taxed = q["op"]["entry"] == TAX_2;
    b["op"]["entry"] = json!(if taxed { TAX } else { SINGLE });
    b["op"]["args"] = q["op"]["args"]["t"].clone();
    for k in ["auditorUA", "auditorKeyVersion", "auditorCheck"] {
        b["op"][k] = q["op"]["args"]["a"][k].clone();
    }
    let (purpose, digest) = if taxed {
        let class = b["op"]["args"]["taxClass"].as_u64().unwrap() as u8;
        (TAX_AUTH, tax_digest(&b, 1_024, class))
    } else {
        (ZETHER_AUTH, debit_digest(&b))
    };
    seal(word(&q["subject"]), keccak256(purpose), digest)
}

/// SAU-0004: a payment's second auditor with another version or without a key, answered in the node's two classes by the contract's own
/// name; the token's auditor keeps its two.
#[tokio::test]
async fn refusals_of_the_view_by_the_contracts_names() {
    for f in two() {
        let asked = |k: &str, v: Value| {
            let (mut q, w) = payment_2(f);
            q["op"]["args"]["a"][k] = v;
            (by(q, A), w)
        };
        for (k, v, code) in [
            ("secondAuditorKeyVersion", "9", "SECOND_AUDITOR_KEY_MOVED"),
            ("secondAuditorKeyVersion", "11", "SECOND_AUDITOR_KEY_MOVED"),
            ("auditorKeyVersion", "6", "AUDITOR_KEY_MOVED"),
        ] {
            let (q, w) = asked(k, json!(v));
            assert_eq!(refused(w, &q).await.as_deref(), Some(code), "{k} {v}");
        }
        let (q, w) = asked("secondAuditorUA", json!(LISTED));
        let code = "SECOND_AUDITOR_REFUSED";
        assert_eq!(refused(w, &q).await.as_deref(), Some(code));
        let (q, w) = asked("auditorUA", json!(LISTED));
        assert_eq!(refused(w, &q).await.as_deref(), Some("AUDITOR_REFUSED"));
    }
    // by selector, and the name in the detail
    let f = two()[0];
    let selector = S::transferSecondAuditorStatementCall::SELECTOR;
    for (error, words, code) in [
        (
            "SecondAuditorKeyMissing(bytes32)",
            1,
            "SECOND_AUDITOR_REFUSED",
        ),
        (
            "SecondAuditorKeyMoved(bytes32,uint64,uint64)",
            3,
            "SECOND_AUDITOR_KEY_MOVED",
        ),
        ("SecondAuditorRequired()", 0, "STATEMENT_VIEW_REVERTED"),
        (
            "SecondAuditorAsParty(bytes32)",
            1,
            "STATEMENT_VIEW_REVERTED",
        ),
        ("RecordModeUnsupported(uint8)", 1, "STATEMENT_VIEW_REVERTED"),
        (
            "SecondAuditorPayeesOverCap(uint256,uint256)",
            2,
            "STATEMENT_VIEW_REVERTED",
        ),
    ] {
        let (q, mut w) = payment_2(f);
        let data = [&keccak256(error)[..4], &vec![0; 32 * words]].concat();
        (w.revert_data, w.reverts) = (data, HashMap::from([(selector, vec![0])]));
        let l = Lean::new(w, no_proof(), &CONFIG);
        let r = l.run(&q).await.unwrap();
        assert_eq!(result(&r).err().as_deref(), Some(code), "{error}");
        let v: Value = serde_json::from_slice(&r.result.unwrap()).unwrap();
        let detail = v["refusal"]["detail"].as_str().unwrap();
        let name = error.split_once('(').unwrap().0;
        assert!(detail.contains(name), "{error}: {detail}");
    }
    // `KeyReused` names the later party of the two (`PqzCore._distinct`): C's class where that is C, else what a built payment gives
    for f in two() {
        let selector = if f.op == 18 {
            S::transferSecondAuditorStatementCall::SELECTOR
        } else {
            let c = tax_second_statement_call(&tax_args(), &Default::default(), B256::ZERO);
            c[..4].try_into().unwrap()
        };
        for (ua, code) in [
            (SECOND, "SECOND_AUDITOR_REFUSED"),
            (AUD, "STATEMENT_VIEW_REVERTED"),
            (B256::repeat_byte(0x10), "STATEMENT_VIEW_REVERTED"),
        ] {
            let (q, mut w) = payment_2(f);
            let data = [&keccak256("KeyReused(bytes32)")[..4], &ua[..]].concat();
            (w.revert_data, w.reverts) = (data, HashMap::from([(selector, vec![0])]));
            let r = Lean::new(w, no_proof(), &CONFIG).run(&q).await.unwrap();
            assert_eq!(result(&r).err().as_deref(), Some(code), "{} {ua}", f.name);
            let v: Value = serde_json::from_slice(&r.result.unwrap()).unwrap();
            let detail = v["refusal"]["detail"].as_str().unwrap();
            assert!(
                detail.contains(&format!("KeyReused {{ ua: {ua} }}")),
                "{detail}"
            );
        }
    }
    // `KeyReused` of a built payment stays what it was
    let (st, proof) = vector("TRANSFER", None);
    let mut w = world(&st, &[A, B, AUD]);
    let data = [&keccak256("KeyReused(bytes32)")[..4], &[0; 32]].concat();
    let selector = T::transferSingleStatementCall::SELECTOR;
    (w.revert_data, w.reverts) = (data, HashMap::from([(selector, vec![0])]));
    let got = refused(w, &asking_op(&single(A, 0, B), &st, &proof)).await;
    assert_eq!(got.as_deref(), Some("STATEMENT_VIEW_REVERTED"));
}

/// The bound of a payment with C is its ids' own; the other payments' stays theirs.
#[tokio::test]
async fn proof_bound_of_the_ids_with_c() {
    for f in two() {
        for (n, want) in [
            (MAX_PROOF_AUD2, None),
            (MAX_PROOF_AUD2 + 1, Some("PROOF_TOO_LARGE")),
        ] {
            let (q, w) = payment_2(f);
            let q = asking_op(&q["op"], &w.statement.clone(), &vec![0; n]);
            assert_eq!(refused(w, &q).await.as_deref(), want, "{}: {n} B", f.name);
        }
    }
}

// ------------------------------------------------------------------ the disclosures

/// `PqzCore.entryRefOf` of `from`'s first debit.
fn first_entry_of(from: B256) -> B256 {
    let tag = keccak256("SCAAS-PQZ-ENTRY-V1");
    keccak256(
        (
            tag,
            U256::from(CHAIN_ID),
            CHAIN_UID,
            TOKEN,
            from,
            U256::ZERO,
        )
            .abi_encode(),
    )
}

/// A disclosure of `kind` of the entry with C, asked in `role` by `subject`, on the chain where the named key is `owner`'s. Role 1 is
/// the sender's, whose entry reference is its first.
fn disclosed(kind: u8, role: u8, subject: B256, owner: B256) -> (Value, World) {
    let (st, proof) = match kind {
        0 => vector("DISCLOSE-SENDER", None),
        1 => vector("DISCLOSE-RECEIVER", None),
        2 => vector("DISCLOSE-AUDITOR", None),
        _ => second_vector("DISCLOSE-AUD2-w0"),
    };
    let mut q = disclosure_2((&st, &proof), (0, kind, 4), role, subject);
    let mut w = disclosing_2(&st, owner);
    if role == 1 {
        let r = first_entry_of(A);
        q["op"]["args"]["entryRef"] = json!(r);
        q = by(q, subject);
        let second = w.seconds.remove(&REF).unwrap();
        w.seconds.insert(r, second);
        let leg = w.second_legs.remove(&(REF, 0)).unwrap();
        w.second_legs.insert((r, 0), leg);
    }
    (q, w)
}

/// SAU-0073: on a token without the opening each kind has its one role, C's the fourth; kinds 0 to 2 under the token's own id, kind 3
/// under `secondAuditorPsid()`. The harness holds the verdict to the statement's id.
#[tokio::test]
async fn each_kind_of_an_entry_with_c_has_its_role() {
    let parties = [A, B, AUD, SECOND];
    for kind in 0..4u8 {
        let owner = [B, B, AUD, SECOND][usize::from(kind)];
        for role in 0..6u8 {
            let party = parties.get(usize::from(role).wrapping_sub(1));
            let (q, w) = disclosed(kind, role, *party.unwrap_or(&SECOND), owner);
            let got = Lean::new(w, real_offchain(), &CONFIG).answer(&q).await;
            if role != kind + 1 {
                let got = got.err();
                assert_eq!(got.as_deref(), Some("SUBJECT_MISMATCH"), "{kind} {role}");
                continue;
            }
            let v = got.unwrap_or_else(|e| panic!("kind {kind}: {e}"));
            let id = if kind == 3 {
                second_id(false)
            } else {
                stmt::PQZL_ID.into()
            };
            assert_eq!(v["pqzVerdict"]["proofSystemId"], json!(id), "kind {kind}");
            // anybody else, signed by itself
            for other in parties.into_iter().filter(|p| Some(p) != party) {
                let (q, w) = disclosed(kind, role, other, owner);
                let got = refused(w, &q).await;
                assert_eq!(got.as_deref(), Some("SUBJECT_MISMATCH"), "{kind} {other}");
            }
        }
    }
}

/// C's copy under the built id, and a built kind under C's: word 1 is the kind's own; and the token's view of that id is read.
#[tokio::test]
async fn a_kind_under_the_other_id_is_refused() {
    for kind in 0..4u8 {
        let owner = [B, B, AUD, SECOND][usize::from(kind)];
        let subject = [A, B, AUD, SECOND][usize::from(kind)];
        let (q, w) = disclosed(kind, kind + 1, subject, owner);
        let mut st = w.statement.clone();
        let other = if kind == 3 {
            stmt::PQZL_ID.into()
        } else {
            second_id(false)
        };
        st[32..64].copy_from_slice(&other[..]);
        let w = World {
            statement: st.clone(),
            ..w
        };
        let mut x = q.clone();
        x["statement"] = json!(hx(&st));
        let got = refused(w, &by(x, subject)).await;
        assert_eq!(
            got.as_deref(),
            Some("STATEMENT_PROOF_SYSTEM"),
            "kind {kind}"
        );
        let (q, mut w) = disclosed(kind, kind + 1, subject, owner);
        w.second_psid = Some(B256::ZERO);
        let want = (kind == 3).then_some("PROOF_SYSTEM");
        assert_eq!(refused(w, &q).await.as_deref(), want, "kind {kind}");
    }
}

/// On an opening token the one kind is `SENDER_S`, which each of the four holders of a seed proves.
#[tokio::test]
async fn on_an_opening_token_every_role_proves_sender_s() {
    for (role, subject) in [(1, A), (2, B), (3, AUD), (4, SECOND)] {
        let of = |kind: u8| {
            let (mut q, mut w) = disclosed(kind, role, subject, B);
            (w.opening, w.own, w.psid) = (true, true, stmt::PQZL_SPLIT_ID.into());
            if kind < 3 {
                w.statement[32..64].copy_from_slice(&stmt::PQZL_SPLIT_ID);
                q["statement"] = json!(hx(&w.statement));
            }
            (by(q, subject), w)
        };
        let (q, w) = of(0);
        assert_eq!(refused(w, &q).await, None, "role {role}");
        for kind in [1, 2] {
            let (q, w) = of(kind);
            let got = refused(w, &q).await;
            assert_eq!(got.as_deref(), Some("SUBJECT_MISMATCH"), "{role} {kind}");
        }
        // kind 3's id is not an opening token's
        let (q, w) = of(3);
        assert_eq!(refused(w, &q).await.as_deref(), Some("PROOF_SYSTEM"));
    }
}

/// Role 3 only where the entry has the token's auditor's copies (`stateCopy`), whoever audits.
#[tokio::test]
async fn the_state_auditor_of_an_entry_without_its_copies_is_no_party() {
    let (q, mut w) = disclosed(2, 3, AUD, AUD);
    w.seconds.get_mut(&REF).unwrap().stateCopy = false;
    let got = refused(w, &q).await;
    assert_eq!(got.as_deref(), Some("SUBJECT_MISMATCH"));
}

/// SAU-0038: an entry's second auditor is read before its bytes. Each name takes its own entries: the built one on an entry with C and the
/// new one on an entry without are nobody's, and the built reader never sees an entry with C.
#[tokio::test]
async fn a_disclosure_takes_the_entries_of_its_own_name() {
    for role in 1..4u8 {
        let (kind, subject) = (role - 1, [A, B, AUD][usize::from(role) - 1]);
        let owner = [B, B, AUD][usize::from(kind)];
        let as_built = |mut q: Value| {
            q["op"]["entry"] = json!("verifyTransferAmount");
            by(q, subject)
        };
        // the built name on the entry with C
        let (q, mut w) = disclosed(kind, role, subject, owner);
        w.blob = blob(false, true, &[B, D]);
        let l = Lean::new(w, all_valid(), &CONFIG);
        let got = l.answer(&as_built(q)).await.err();
        assert_eq!(got.as_deref(), Some("SUBJECT_MISMATCH"), "role {role}");
        let calls: Vec<[u8; 4]> = l.world().calls.iter().map(|c| c.1).collect();
        assert!(calls.contains(&S::secondAuditorOfCall::SELECTOR));
        assert!(!calls.contains(&T::pqzEntryBlobCall::SELECTOR));
        // the new name on a built entry, and the built name there as the control
        let built = || {
            let (q, mut w) = disclosed(kind, role, subject, owner);
            (w.seconds, w.second_legs) = (HashMap::new(), HashMap::new());
            w.blob = blob(false, true, &[B, D]);
            (q, w)
        };
        let (q, w) = built();
        let got = refused(w, &q).await;
        assert_eq!(got.as_deref(), Some("SUBJECT_MISMATCH"), "role {role}");
        let (q, w) = built();
        assert_eq!(refused(w, &as_built(q)).await, None, "role {role}");
        // an entry with C: its legs are the token's own cut, no blob of it is read here
        let (q, w) = disclosed(kind, role, subject, owner);
        let l = Lean::new(w, all_valid(), &CONFIG);
        assert!(l.answer(&q).await.is_ok(), "role {role}: control");
        let blob = (TOKEN, T::pqzEntryBlobCall::SELECTOR);
        assert!(!l.world().calls.contains(&blob), "role {role}");
    }
    // C on a built entry, whatever the kind
    for kind in 0..4 {
        let (q, mut w) = disclosed(kind, 4, SECOND, SECOND);
        w.seconds = HashMap::new();
        let got = refused(w, &q).await;
        assert_eq!(got.as_deref(), Some("SUBJECT_MISMATCH"), "kind {kind}");
    }
    // the built name has no role 4: not for the state's auditor either, whom the entry's own read names
    for (kind, role) in [(2, 3), (3, 4)] {
        let (mut q, mut w) = disclosed(2, 3, AUD, AUD);
        (w.seconds, w.second_legs) = (HashMap::new(), HashMap::new());
        w.blob = blob(false, true, &[B, D]);
        q["op"]["entry"] = json!("verifyTransferAmount");
        (q["op"]["args"]["kind"], q["op"]["args"]["subjectRole"]) = (json!(kind), json!(role));
        let got = refused(w, &by(q, AUD)).await;
        let want = (role == 4).then_some("SUBJECT_MISMATCH");
        assert_eq!(got.as_deref(), want, "role {role}");
    }
}

/// The disclosed key is its owner's at the version the request names: the leg's for kinds 0 and 1, the auditor's, C's.
#[tokio::test]
async fn the_key_of_a_disclosure_is_its_owners_at_the_named_version() {
    for kind in 0..4u8 {
        let owner = [B, B, AUD, SECOND][usize::from(kind)];
        let subject = [A, B, AUD, SECOND][usize::from(kind)];
        let (q, w) = disclosed(kind, kind + 1, subject, LISTED);
        let got = refused(w, &q).await;
        assert_eq!(
            got.as_deref(),
            Some("KEY_MISMATCH"),
            "kind {kind}: another's"
        );
        let (mut q, mut w) = disclosed(kind, kind + 1, subject, owner);
        w.keys.insert((owner, 5), key(&[9; PK], &[9; 8]));
        q["op"]["args"]["keyVersion"] = json!("5");
        let got = refused(w, &by(q, subject)).await;
        assert_eq!(
            got.as_deref(),
            Some("KEY_MISMATCH"),
            "kind {kind}: version 5"
        );
    }
}

/// A view of an entry with C that reverts is the request's own fault, on one node.
#[tokio::test]
async fn an_entry_view_that_reverts_is_subject_mismatch() {
    for (kind, selector) in [
        (3, S::secondAuditorOfCall::SELECTOR),
        (1, S::secondAuditorLegCall::SELECTOR),
        (2, T::auditorUAOfCall::SELECTOR),
    ] {
        let (owner, subject) = ([B, AUD, SECOND][kind - 1], [B, AUD, SECOND][kind - 1]);
        let (q, mut w) = disclosed(kind as u8, kind as u8 + 1, subject, owner);
        (w.nodes, w.reverts) = (2, HashMap::from([(selector, vec![0, 1])]));
        let l = Lean::new(w, no_proof(), &CONFIG);
        assert_eq!(l.ask(&q).await, Err("SUBJECT_MISMATCH"), "kind {kind}");
        assert!(l.world().seen.iter().all(|s| s.0 == 0), "one node");
    }
}
