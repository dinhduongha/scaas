// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Task 2 (VS-0001, VS-0007, VS-0010): the request in both encodings, strictly; the result's one form per outcome; a
//! mailbox's request row. Each refusal beside the twin it differs from by one change.

mod common;

use alloy::primitives::{Bytes, B256, U256};
use axum::response::IntoResponse;
use common::*;
use scaas_pqz_verifier::abi::PqzVerdict;
use scaas_pqz_verifier::lean::{read, read_row, result_abi, result_json, Encoding, Held, Outcome};
use scaas_pqz_verifier::{refuse, Config};
use scaas_rpc::verify::{read_result, PqzKept, PqzOutcome};
use serde_json::{json as j, Value};

const SINGLE: &str = "mtxConfidentialTransferSingle";
const BAD: Option<&str> = Some("BAD_REQUEST");

/// The word at `at` (in words after the outer offset) of the ABI form.
fn word(b: &mut [u8], at: usize) -> &mut [u8] {
    &mut b[32 * (at + 1)..32 * (at + 2)]
}

/// Where `op` begins, in words after the outer offset.
fn op_at(b: &mut [u8]) -> usize {
    U256::from_be_slice(word(b, 5)).to::<usize>() / 32
}

#[test]
fn both_encodings_of_every_entry_decode_to_one_request() {
    for r in wire_rows() {
        let name = r["name"].as_str().unwrap();
        let a = json(&request(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        let b = abi(&a.abi()).unwrap_or_else(|e| panic!("{name} in ABI: {e}"));
        assert_eq!((a.id, a.abi()), (b.id, b.abi()), "{name}");
        assert_eq!(a.op.entry, b.op.entry);
    }
}

#[test]
fn nested_msig_auth_with_empty_key_data_decodes() {
    let mut q = request("mtxPoolDepositComplete/msig");
    q["requestSig"]["keyData"] = "0x".into();
    let r = json(&q).unwrap();
    let again = abi(&r.abi()).unwrap();
    for r in [&r, &again] {
        assert!(r.auth.keyData.is_empty());
        assert_eq!(r.auth.members[1].members.len(), 2);
    }
}

#[test]
fn nonzero_slot_the_entry_does_not_name_is_bad_request() {
    let good = json(&request(SINGLE)).unwrap().abi();
    // `Op`'s head after a dynamic `args`: entry, args, binding, amount, recipient, unwrap (4)
    for slot in 3..9 {
        let mut b = good.clone();
        let at = op_at(&mut b) + slot;
        word(&mut b, at)[31] = 1;
        assert_eq!(abi(&b).err(), BAD, "slot {slot} of a transfer");
    }
    let mut b = json(&request("mtxPoolWithdraw")).unwrap().abi();
    assert!(abi(&b).is_ok());
    let at = op_at(&mut b) + 2;
    word(&mut b, at)[31] = 1;
    assert_eq!(abi(&b).err(), BAD, "a binding on a withdraw");
}

#[test]
fn abi_that_does_not_reencode_is_bad_request() {
    let good = json(&request(SINGLE)).unwrap().abi();
    assert!(abi(&good).is_ok());
    assert_eq!(abi(&[&good[..], &[0; 32]].concat()).err(), BAD, "trailing");
    assert_eq!(abi(&good[..good.len() - 32]).err(), BAD, "cut");
    let mut dirty = good.clone();
    word(&mut dirty, 2)[0] = 1;
    assert_eq!(abi(&dirty).err(), BAD, "an address over 20 bytes");
    let mut v = good.clone();
    word(&mut v, 0)[30] = 1;
    assert_eq!(abi(&v).err(), BAD, "a uint8 over 8 bits");
    // `proof` at `statement`'s offset
    let mut one = good.clone();
    let at = word(&mut one, 6).to_vec();
    word(&mut one, 7).copy_from_slice(&at);
    assert_eq!(abi(&one).err(), BAD, "an offset used twice");
}

/// An array's offsets that all name one large element: refused by what the decoder may allocate, not after it copied each.
#[test]
fn abi_offsets_to_one_element_make_no_copies() {
    let mut q = request("mtxConfidentialTransfer");
    q["op"]["args"]["u"] = j!([format!("0x{}", "77".repeat(200_000))]);
    let good = json(&q).unwrap().abi();
    assert!(abi(&good).is_ok());
    // the array's length and offsets stand before its element: 6,000 of them, each the offset of the element's word
    let at = good.windows(64).position(|w| {
        w[..32] == U256::from(1).to_be_bytes::<32>()
            && w[32..] == U256::from(32).to_be_bytes::<32>()
    });
    let at = at.unwrap();
    let n = 6_000usize;
    let mut b = good[..at].to_vec();
    b.extend(U256::from(n).to_be_bytes::<32>());
    b.extend(U256::from(32 * n).to_be_bytes::<32>().repeat(n));
    b.extend(&good[at + 64..]);
    assert_eq!(abi(&b).err(), BAD);
}

#[test]
fn unknown_entry_is_unknown_entry_400() {
    let mut q = request(SINGLE);
    let good = json(&q).unwrap().abi();
    q["op"]["entry"] = "mtxNoSuchEntry".into();
    assert_eq!(json(&q).err(), Some("UNKNOWN_ENTRY"));
    let name = SINGLE.as_bytes();
    let at = good.windows(name.len()).position(|w| w == name).unwrap();
    let mut b = good;
    b[at] = b'x';
    assert_eq!(abi(&b).err(), Some("UNKNOWN_ENTRY"));
    let status = refuse("UNKNOWN_ENTRY", "").into_response().status();
    assert_eq!(status.as_u16(), 400);
}

// ------------------------------------------------------------------ strict JSON (R30-4)

#[test]
fn strict_json_duplicate_key() {
    let t = request(SINGLE).to_string();
    assert!(text(&t).is_ok());
    for (one, twice) in [
        (r#""v":1"#, r#""v":1,"v":1"#),
        // inside `op.args`, which is read by its entry
        (r#""u":""#, r#""u":"0x01","u":""#),
    ] {
        assert!(t.contains(one), "{one}");
        assert_eq!(text(&t.replacen(one, twice, 1)).err(), BAD, "{twice}");
    }
}

#[test]
fn strict_json_inactive_field() {
    let empty = j!({"keyData": "0x", "signature": "0x", "members": []});
    let zero = j!(format!("{}", B256::ZERO));
    for (entry, at, field, v) in [
        (SINGLE, "/op", "amount", j!("0")),
        (SINGLE, "/op", "recipient", zero.clone()),
        (SINGLE, "", "poolAuth", empty.clone()),
        (SINGLE, "", "requestSig", empty),
        ("mtxUnshield", "/op", "auditorUA", zero.clone()),
        ("mtxPoolWithdraw", "/op", "binding", zero),
        ("mtxPoolWithdraw", "/op", "auditorCheck", j!(0)),
    ] {
        let mut q = request(entry);
        assert!(json(&q).is_ok(), "{entry}");
        q.pointer_mut(at).unwrap()[field] = v;
        assert_eq!(json(&q).err(), BAD, "{entry}: {field}");
    }
}

#[test]
fn strict_json_field_missing_null_or_an_array() {
    for at in ["/pqzAuth", "/op/binding", "/op/args/ownTag", "/subject"] {
        let mut q = request(SINGLE);
        *q.pointer_mut(at).unwrap() = Value::Null;
        assert_eq!(json(&q).err(), BAD, "{at} null");
        let (parent, key) = at.rsplit_once('/').unwrap();
        let o = q.pointer_mut(parent).unwrap().as_object_mut().unwrap();
        o.remove(key).unwrap();
        assert_eq!(json(&q).err(), BAD, "{at} absent");
    }
    // serde reads a struct from an array of its fields
    let mut q = request("mtxPoolDepositComplete");
    q["requestSig"]["members"] = j!([[1, [], "0x01"]]);
    assert_eq!(json(&q).err(), BAD, "a member as an array");
    q["requestSig"] = j!({"keyData": "0x", "signature": "0x01", "members": [{"index": 1, "members": [], "sig": "0x01"}]});
    assert!(json(&q).is_ok());
}

#[test]
fn strict_json_number_is_a_plain_integer() {
    let t = request(SINGLE).to_string();
    let one = r#""chainId":1,"#;
    assert!(t.contains(one) && text(&t).is_ok());
    for n in ["1.0", "1e0", "-1", r#""1""#, "01"] {
        let x = t.replacen(one, &format!(r#""chainId":{n},"#), 1);
        assert_eq!(text(&x).err(), BAD, "chainId {n}");
    }
}

#[test]
fn strict_json_decimal_string() {
    for at in [
        "/expiresAt",
        "/op/auditorKeyVersion",
        "/op/args/p",
        "/op/args/shieldIn",
    ] {
        let mut q = request(SINGLE);
        for good in ["0", "7"] {
            *q.pointer_mut(at).unwrap() = good.into();
            assert!(json(&q).is_ok(), "{at}: {good}");
        }
        for bad in ["007", "+5", "-5", " 5", "0x5", "", "5.0"] {
            *q.pointer_mut(at).unwrap() = bad.into();
            assert_eq!(json(&q).err(), BAD, "{at}: {bad:?}");
        }
    }
}

/// R29-1: the wide integers of a burn and an unwrap.
const WIDE: [(&str, &str); 3] = [
    ("mtxUnshield", "/op/amount"),
    ("mtxUnshieldUnwrap", "/op/unwrap/amount"),
    ("mtxUnshieldUnwrap", "/op/unwrap/minOut"),
];

#[test]
fn amounts_above_2_pow_53_as_decimal_strings() {
    for (entry, at) in WIDE {
        let id = |n: &str| {
            let mut q = request(entry);
            *q.pointer_mut(at).unwrap() = n.into();
            let r = json(&q).unwrap();
            assert_eq!(abi(&r.abi()).unwrap().id, r.id, "{at}");
            r.id
        };
        // two neighbours a double cannot tell apart
        assert_ne!(id("9007199254740992"), id("9007199254740993"), "{at}");
    }
}

#[test]
fn json_number_there_is_bad_request() {
    for (entry, at) in WIDE.into_iter().chain([
        ("verifyTransferAmount", "/op/args/amount"),
        ("mtxPoolWithdraw", "/op/args/w/amount"),
        ("mtxPoolWithdraw", "/op/args/w/nullifier/w0"),
    ]) {
        let mut q = request(entry);
        assert!(json(&q).is_ok());
        *q.pointer_mut(at).unwrap() = 5.into();
        assert_eq!(json(&q).err(), BAD, "{at}");
    }
}

// ------------------------------------------------------------------ the result (VS-0010)

fn verdict() -> PqzVerdict {
    PqzVerdict {
        token: [0x11; 20].into(),
        chainId: U256::from(22779),
        proofSystemId: [0x22; 32].into(),
        statementHash: [0x33; 32].into(),
        proofHash: [0x44; 32].into(),
        pqzVerifierEpoch: 2,
        validUntil: 1_800_000_420,
    }
}

const ID: B256 = B256::repeat_byte(0x1d);
const WRITER: B256 = B256::repeat_byte(0x3e);

fn outcomes() -> [Outcome; 3] {
    outcomes_held(None)
}

fn outcomes_held(held: Option<Held>) -> [Outcome; 3] {
    [
        Outcome::Verdict {
            verdict: verdict(),
            key_data: Bytes::new(),
            signature: vec![0x55; 65].into(),
            held,
        },
        Outcome::Part {
            verdict: verdict(),
            index: 3,
            sig: vec![0x55; 65].into(),
            held,
        },
        Outcome::refusal("VERDICT_ZERO", "not \"accepted\"\n"),
    ]
}

#[test]
fn fixed_json_form_of_each_outcome_and_its_size() {
    let x = |b: &str, n: usize| format!("0x{}", b.repeat(n));
    let head = format!(
        r#"{{"v": 1, "requestId": "{}", "writer": "{}", "outcome": "#,
        x("1d", 32),
        x("3e", 32)
    );
    let v = format!(
        r#""pqzVerdict": {{"token": "{}", "chainId": 22779, "proofSystemId": "{}", "statementHash": "{}", "proofHash": "{}", "pqzVerifierEpoch": 2, "validUntil": "1800000420"}}"#,
        x("11", 20),
        x("22", 32),
        x("33", 32),
        x("44", 32)
    );
    let sig = x("55", 65);
    let want = [
        format!(
            r#"{head}"verdict", {v}, "pqzVerdictSig": {{"keyData": "0x", "signature": "{sig}", "members": []}}}}"#
        ),
        format!(r#"{head}"part", {v}, "part": {{"index": 3, "members": [], "sig": "{sig}"}}}}"#),
        format!(
            r#"{head}"refusal", "refusal": {{"error": "VERDICT_ZERO", "code": "VERDICT_ZERO", "detail": "not \"accepted\"\n"}}}}"#
        ),
    ];
    for ((o, want), size) in outcomes().iter().zip(&want).zip([790, 767, 287]) {
        let got = result_json(ID, WRITER, o);
        assert_eq!(&got, want);
        assert_eq!(got.len(), size);
        assert!(read_result(got.as_bytes()).is_ok());
    }
    // a refusal's text: at most 300 characters, no URL
    let Outcome::Refusal { detail, .. } = Outcome::refusal("X", &"é".repeat(400)) else {
        unreachable!()
    };
    assert_eq!(detail.chars().count(), 300);
    let Outcome::Refusal { detail, .. } = Outcome::refusal("X", "at https://node.example/key")
    else {
        unreachable!()
    };
    assert_eq!(detail, "");
}

/// VS-0081: the two fields stand last in both encodings, the rest as it is without them; a refusal has neither; and what the writers
/// do not write, no reader takes.
#[test]
fn a_kept_proof_is_said_at_the_results_end() {
    let plain = outcomes();
    let not = |why: &str| PqzKept::NotKept(why.into());
    for (held, text, want) in [
        (Held::Yes, r#", "kept": true}"#, PqzKept::Kept),
        (
            Held::FULL,
            r#", "kept": false, "keptReason": "PROOF_STORE_FULL"}"#,
            not("PROOF_STORE_FULL"),
        ),
        (
            Held::OFF,
            r#", "kept": false, "keptReason": "PROOFS_NOT_KEPT"}"#,
            not("PROOFS_NOT_KEPT"),
        ),
    ] {
        for (o, p) in outcomes_held(Some(held)).iter().zip(&plain).take(2) {
            let (json, abi) = (result_json(ID, WRITER, o), result_abi(ID, WRITER, o));
            let (json_p, abi_p) = (result_json(ID, WRITER, p), result_abi(ID, WRITER, p));
            assert_eq!(json, format!("{}{text}", json_p.strip_suffix('}').unwrap()));
            // the version, the two ids, the outcome and the verdict's seven words
            assert_eq!(abi[32..32 * 12], abi_p[32..32 * 12]);
            let p = read_result(&abi_p).unwrap();
            assert_eq!(p.kept, None);
            for b in [json.as_bytes(), &abi] {
                let r = read_result(b).unwrap();
                assert_eq!((r.kept, &r.outcome), (Some(want.clone()), &p.outcome));
            }
        }
    }
    let with = |o: usize, more: &str| {
        let t = result_json(ID, WRITER, &plain[o]);
        read_result(format!("{}{more}}}", t.strip_suffix('}').unwrap()).as_bytes())
    };
    assert!(with(0, r#", "kept": true"#).is_ok(), "the control");
    for (o, more) in [
        (0, r#", "kept": false"#),
        (0, r#", "kept": true, "keptReason": "PROOF_STORE_FULL""#),
        (0, r#", "kept": false, "keptReason": """#),
        (0, r#", "keptReason": "PROOF_STORE_FULL""#),
        (2, r#", "kept": true"#),
        (2, r#", "kept": false, "keptReason": "PROOF_STORE_FULL""#),
    ] {
        assert!(with(o, more).is_err(), "{o}: {more}");
    }
    // in ABI `kept` is the head's fifteenth word; without it the empty reason is none
    let yes = result_abi(ID, WRITER, &outcomes_held(Some(Held::Yes))[0]);
    let mut no = yes.clone();
    let kept = &mut no[32 * 15 + 31];
    assert_eq!(std::mem::take(kept), 1);
    assert!(read_result(&yes).is_ok() && read_result(&no).is_err());
}

#[test]
fn one_canonical_abi_result_per_outcome() {
    for (o, tag) in outcomes().iter().zip(1u8..) {
        let b = result_abi(ID, WRITER, o);
        assert_eq!(
            b[32 + 3 * 32..][..32],
            U256::from(tag).to_be_bytes::<32>(),
            "the outcome's tag"
        );
        let r = read_result(&b).unwrap();
        assert_eq!((r.request_id, r.writer), (ID.0, WRITER.0));
        let named = match r.outcome {
            PqzOutcome::Verdict { .. } => 1,
            PqzOutcome::Part { index: 3, .. } => 2,
            PqzOutcome::Refusal { ref code } if code == "VERDICT_ZERO" => 3,
            ref o => panic!("{o:?}"),
        };
        assert_eq!(named, tag);
    }
}

/// R28-4: a field the outcome does not name, set, and every reader refuses the result.
#[test]
fn member_result_with_nonzero_inactive_verdict_sig_refused() {
    let part = result_abi(ID, WRITER, &outcomes()[1]);
    assert!(read_result(&part).is_ok());
    // the head: v, requestId, writer, outcome, the verdict's 7 words, then the offset of `pqzVerdictSig`; its first `bytes` is empty
    let at = U256::from_be_slice(&part[32 * 12..][..32]).to::<usize>();
    let key_data = 32 + at + 3 * 32;
    let mut b = part[..key_data].to_vec();
    b.extend(U256::from(1).to_be_bytes::<32>());
    b.extend([&[7u8][..], &[0; 31]].concat());
    b.extend(&part[key_data + 32..]);
    for w in [32 + at + 32, 32 + at + 64, 32 * 13, 32 * 14] {
        let n = U256::from_be_slice(&b[w..w + 32]) + U256::from(32);
        b[w..w + 32].copy_from_slice(&n.to_be_bytes::<32>());
    }
    assert!(read_result(&b).is_err());
}

// ------------------------------------------------------------------ a request row

fn row(q: &Value) -> Value {
    j!({"v": 1, "verifier": q["verifier"], "expiresAt": q["expiresAt"], "request": q})
}

fn row_of(v: &Value) -> Option<B256> {
    read_row(v.to_string().as_bytes(), Encoding::Json, SIG_MAX).map(|r| r.id)
}

#[test]
fn row_of_another_outer_version_skipped() {
    let q = request(SINGLE);
    let id = json(&q).unwrap().id;
    let good = row(&q);
    assert_eq!(row_of(&good), Some(id));
    for (at, v) in [
        ("/v", j!(2)),
        ("/verifier", j!(B256::ZERO)),
        ("/expiresAt", j!("1800000300")),
    ] {
        let mut x = good.clone();
        *x.pointer_mut(at).unwrap() = v;
        assert_eq!(row_of(&x), None, "{at}");
    }
}

/// VS-0032: `signedForm` on the signed form of a debit alone; decoded, checked for its shape and used for nothing.
#[test]
fn signed_form_on_a_signed_debit_alone() {
    let form = j!({"envelope": {"from": B256::repeat_byte(1), "batch": "0", "nonce": "5", "validUntil": "9", "mode": 1,
            "relayer": format!("0x{}", "22".repeat(20)), "fee": "0", "feeRecipient": format!("0x{}", "00".repeat(20))},
        "auth": {"keyData": "0x", "signature": "0x77", "members": []}});
    let with = |entry: &str, change: &dyn Fn(&mut Value)| {
        let mut x = row(&request(entry));
        x["signedForm"] = form.clone();
        change(&mut x);
        row_of(&x)
    };
    let id = json(&request(SINGLE)).unwrap().id;
    assert_eq!(with(SINGLE, &|_| ()), Some(id), "outside the id");
    assert_eq!(with("mtxPoolWithdraw", &|_| ()), None);
    let direct = |x: &mut Value| x["request"]["op"]["binding"] = j!(B256::ZERO);
    assert_eq!(with(SINGLE, &direct), None, "a direct form");
    let fee = |x: &mut Value| x["signedForm"]["envelope"]["fee"] = 0.into();
    assert_eq!(with(SINGLE, &fee), None, "a number for a uint256");
}

#[test]
fn chain_id_above_2_pow_53_refuses_the_start() {
    let cfg = include_str!("../pqz-verifier.example.toml");
    let cfg = &cfg.replace("0x000000", "0x000001");
    let line = cfg.lines().find(|l| l.starts_with("chain_id")).unwrap();
    let at = |n: u64| Config::parse(&cfg.replace(line, &format!("chain_id = {n}")));
    let named = |e: anyhow::Error| e.to_string().contains("2^53");
    assert!(!at((1 << 53) - 1).is_err_and(named));
    assert!(at(1 << 53).is_err_and(named));
}

#[test]
fn abi_row_equals_its_json_twin() {
    use alloy::sol_types::SolValue;
    let r = json(&request(SINGLE)).unwrap();
    let whole = r.abi();
    let mut b = U256::from(32).to_be_bytes::<32>().to_vec();
    b.extend((U256::from(1), r.verifier, U256::from(r.expires_at)).abi_encode());
    b.extend(U256::from(5 * 32).to_be_bytes::<32>());
    b.extend(U256::from(5 * 32 + whole.len() - 32).to_be_bytes::<32>());
    b.extend(&whole[32..]);
    // an empty `signedForm`: eight words, the offset of its `auth`, an empty `UASig`
    b.extend([0; 8 * 32]);
    for n in [9 * 32, 96, 128, 160, 0, 0, 0] {
        b.extend(U256::from(n).to_be_bytes::<32>());
    }
    let read = |b: &[u8]| read_row(b, Encoding::Abi, SIG_MAX).map(|r| r.id);
    assert_eq!(read(&b), Some(r.id));
    assert_eq!(read(&[&b[..], &[0; 32]].concat()), None);
    b[63] = 2;
    assert_eq!(read(&b), None, "another outer version");
    let _ = read_result(&b).is_err();
    assert!(self::read(&whole, Encoding::Json, SIG_MAX).is_err());
}
