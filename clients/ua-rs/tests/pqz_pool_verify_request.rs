// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L3 Task 21 (PQP-0113, PQP-0104, PQP-0114; VS-0002, VS-0003, VS-0004): `requestId`, the `PqzVerifyRequest` of every
//! pool class and subject against clientkeys' rows, and the signature: made by VS-0003's subject over live proofs, and by no one
//! once one check fails, the signer's key not used. UNAUDITED.
// a build without a pool has no request of one (`PqzSetMismatch`)
#![cfg(not(feature = "pqz-set-n2816-kmax65536"))]
#[path = "support/pool_link.rs"]
mod pool_link;
#[path = "support/pool_sink.rs"]
mod pool_sink;
mod pqz_chain;
use pool_link::{key_record, link_record, mode_word, nf_key, Page, Spender, AUD, DOMAIN};
use pool_sink::{pk_pool, sink};
use pqz_chain::{
    h, hx, merge, of_pool, pack, pool_record_slot, slot, Chain, CHAIN_ID, REG, TOKEN, UID,
};
use pqz_ffi::pqzl::{enc, keygen, Key};
use pqz_ffi::stmt::{self as st, Disclose, Form, Stmt};
use scaas_ua::facade::pqz::{Mode, PqzKey, Verification};
use scaas_ua::facade::pqz_pool::{
    deposit_lines, pqz_direct_calldata, pqz_key_hash, pqz_request_abi, pqz_request_entries,
    pqz_request_id, pqz_request_op, pqz_request_row_abi, pqz_statement_calldata, pqz_verdict_op,
    sign_verify_request, verify_request_typed_data, Elem, PqzPoolCompleteArgs,
    PqzPoolDepositComplete, PqzPoolDomain, PqzPoolIssueRead, PqzPoolKeyRecord, PqzPoolLinkAuditor,
    PqzPoolModes, PqzPoolOutput, PqzPoolOwnNote, PqzPoolPayTo, PqzPoolPayoutWords,
    PqzPoolReaderKey, PqzPoolRecordWords, PqzPoolRequest, PqzPoolRequestOrigin, PqzPoolRules,
    PqzPoolSender, PqzPoolSignature, PqzPoolSigner, PqzPoolSpend, PqzPoolStep1Args,
    PqzPoolStep1Shown, PqzPoolStep1Terms, PqzPoolStepARecord, PqzPoolStepBArgs, PqzPoolStepBTo,
    PqzPoolToken, PqzPoolVerifiedProof, PqzPoolVerifier, PqzPoolVerifyClass, PqzPoolVerifyOf,
    PqzPoolVerifyShown, PqzPoolWithdrawBuilt,
};
use scaas_ua::ua_portable::{MsigMember, MsigStructure};
use scaas_ua::verify::{native_ecdsa, verify};
use scaas_ua::wallet::entries::{unsigned_entry, unsigned_id, unsigned_rows};
use scaas_ua::wallet::{
    Error, KeyRef, Network, Result, SignRequest, Signer, Slot, StoreId, UaKey, Wallet,
};
use scaas_ua::{derive_ua, keccak256, ua_auth_digest, ua_message, Domain};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::OnceLock;

type Word = [u8; 32];
const WORDS: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const PAYEE: &str =
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";
const KIND: u16 = 0x0131;
const NOW: u64 = 1_800_000_000;
const REGISTRY: Domain = Domain {
    generation: 1,
    chain_id: CHAIN_ID,
    registry: REG,
    chain_uid: UID,
};
const VERIFIER: PqzPoolVerifier = PqzPoolVerifier {
    ua: [0x5E; 32],
    epoch: 2,
    now: NOW,
    request_max_secs: 600,
    valid_max_secs: 3600,
    reads_agreed: true,
};

fn wallet(words: &str) -> Wallet {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    Wallet::from_mnemonic(words, "").unwrap()
}
fn ua_of(k: &UaKey) -> Word {
    derive_ua(KIND, &k.key_data(), false).unwrap()
}
fn digest(v: &Value) -> Elem {
    let b = [h(&v["w0"]), h(&v["w1"])].concat();
    core::array::from_fn(|i| u64::from_be_bytes(b[8 * i..8 * i + 8].try_into().unwrap()))
}
fn tag() -> Word {
    keccak256(b"scaas.ua.purpose.pqz-verify-request.v1")
}

/// A key whose signatures are counted.
struct Counted<'a>(&'a dyn Signer, AtomicU32);
impl<'a> Counted<'a> {
    fn new(k: &'a dyn Signer) -> Self {
        Counted(k, AtomicU32::new(0))
    }
    fn count(&self) -> u32 {
        self.1.load(Ordering::SeqCst)
    }
}
impl Signer for Counted<'_> {
    fn key_ref(&self) -> KeyRef {
        self.0.key_ref()
    }
    fn wallet_store(&self) -> Option<StoreId> {
        self.0.wallet_store()
    }
    fn sign_request(&self, req: &SignRequest) -> Result<Vec<u8>> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.sign_request(req)
    }
}

// ------------------------------------------------------------------------------------------------------ clientkeys' rows

fn rows() -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/pqz-pool/{}/typed-signer.json",
        env!("CARGO_MANIFEST_DIR"),
        st::SET
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn list<'a>(v: &'a Value, k: &str) -> &'a Vec<Value> {
    v[k].as_array().unwrap()
}
fn arr<const N: usize>(v: &Value) -> [u8; N] {
    h(v).try_into().unwrap()
}
fn class(v: &Value) -> PqzPoolVerifyClass {
    match v.as_str().unwrap() {
        "poolNoteIn" => PqzPoolVerifyClass::NoteIn,
        "poolNoteOut" => PqzPoolVerifyClass::NoteOut,
        "disclose" => PqzPoolVerifyClass::Disclose,
        c => panic!("{c}"),
    }
}
fn domain_of(d: &Value) -> PqzPoolDomain {
    PqzPoolDomain {
        contract: arr(&d["contract"]),
        chain_id: d["chainId"].as_u64().unwrap(),
        chain_uid: arr(&d["chainUid"]),
    }
}
/// The rows of `disclose` or of the other two classes, every value recomputed; their names.
fn checked_rows(disclose: bool) -> Vec<String> {
    let f = rows();
    let mut seen = vec![];
    for r in list(&f, "verifyRequests") {
        if (r["class"] == "disclose") != disclose {
            continue;
        }
        let (name, q, id) = (
            r["name"].as_str().unwrap(),
            &r["request"],
            arr(&r["requestId"]),
        );
        assert_eq!(pqz_request_id(q), Ok(id), "{name}");
        let td = verify_request_typed_data(&domain_of(&r["domain"]), class(&r["class"]), &id, q);
        let td = td.unwrap();
        assert_eq!(td.struct_hash().unwrap(), arr(&r["hashStruct"]), "{name}");
        let digest = td.digest().unwrap();
        assert_eq!(digest, arr(&r["digest"]), "{name}");
        assert_eq!(tag(), arr(&r["purposeTag"]), "{name}");
        assert_eq!(scaas_ua::pqz_verify_request_purpose_tag(), tag());
        for s in list(r, "signs") {
            let want: Word = arr(&s["message"]);
            if s["form"] == "uaAuth" {
                let g = &s["registry"];
                let d = Domain {
                    generation: 1,
                    chain_id: g["chainId"].as_u64().unwrap(),
                    registry: arr(&g["registry"]),
                    chain_uid: arr(&g["chainUid"]),
                };
                assert_eq!(
                    ua_auth_digest(&d, &arr(&q["subject"]), &tag(), &digest),
                    want
                );
            } else {
                let kind = s["kind"].as_u64().unwrap() as u16;
                assert_eq!(ua_message(kind, &tag(), &digest).unwrap(), want, "{name}");
            }
        }
        seen.push(name.to_string());
    }
    seen
}

#[test]
fn verify_request_rows() {
    assert_eq!(
        checked_rows(false),
        [
            "complete/depositor",
            "withdraw/relayer",
            "withdraw/recipient",
            "stepA/recipient",
            "hidden/recipient",
            "stepB/relayer",
            "link/recipient"
        ]
    );
}
#[test]
fn disclose_rows() {
    assert_eq!(
        checked_rows(true),
        ["disclose/receiver", "disclose/auditor"]
    );
}

/// Each row of `verifyIds`: the first request with one field set.
fn moved(auth: bool) -> usize {
    let f = rows();
    let base = &f["verifyRequests"][0];
    let mut n = 0;
    for r in list(&f, "verifyIds") {
        let field = r["field"].as_str().unwrap();
        if (field == "requestSig") != auth {
            continue;
        }
        let q = merge(base["request"].clone(), json!({field: r["value"]}));
        let id = pqz_request_id(&q).unwrap();
        assert_eq!(id, arr::<32>(&r["requestId"]), "{field}");
        assert_eq!(id == arr::<32>(&base["requestId"]), auth, "{field}");
        n += 1;
    }
    n
}
#[test]
fn request_id_ignores_authentication_field() {
    assert_eq!(moved(true), 1);
}
#[test]
fn request_id_moves_with_each_bound_field() {
    assert_eq!(moved(false), 10);
}

/// RFP-0004: every row run, its exact outcome, nothing given on a refusal; the count held.
#[test]
fn verify_request_refusals() {
    let f = rows();
    let base = &f["verifyRequests"][0];
    let l = list(&f, "verifyRefusals");
    for r in l {
        let d = domain_of(&base["domain"]);
        let id = arr(&r["requestId"]);
        let got = verify_request_typed_data(&d, class(&r["class"]), &id, &base["request"])
            .map(|t| t.digest().unwrap());
        let want = match r["error"].as_str() {
            None => Ok(arr(&r["digest"])),
            Some("Argument") => Err(Error::Argument),
            Some(e) => panic!("{e}"),
        };
        assert_eq!(got, want, "{}", r["name"]);
    }
    assert_eq!(l.len(), 3);
    // what no row says: a field this request does not have, another version, an entry with its own signature
    let q = &base["request"];
    let mut half = q.clone();
    half.as_object_mut().unwrap().remove("expiresAt");
    let mut less = q.clone();
    less["op"]["args"]["n"]
        .as_object_mut()
        .unwrap()
        .remove("depositNo");
    for (what, x) in [
        ("an unknown field", merge(q.clone(), json!({"note": "0x"}))),
        ("another version", merge(q.clone(), json!({"v": 2}))),
        ("a field missing", half),
        ("a field null", merge(q.clone(), json!({"subject": null}))),
        ("a named field of the struct missing", less),
        (
            "a ragequit's arguments missing",
            merge(
                q.clone(),
                json!({"op": {"entry": "mtxPoolRagequit", "args": {}}}),
            ),
        ),
    ] {
        assert_eq!(pqz_request_id(&x), Err(Error::Argument), "{what}");
    }
}

/// `q` without its top-level or `op` field `k`.
fn without(q: &Value, op: bool, k: &str) -> Value {
    let mut q = q.clone();
    let o = if op { &mut q["op"] } else { &mut q };
    o.as_object_mut().unwrap().remove(k).unwrap();
    q
}

/// VS-0002, VS-0003, VS-0007: every entry, those the operation's own `pqzAuth` or `poolAuth` authenticates among them (the debits,
/// step 1, the ragequit), and an `msig`'s step 2: `requestId` with and without the authentication, and the ABI form.
#[test]
fn own_signature_requests_have_an_id_and_an_abi_form() {
    let f = rows();
    let l = list(&f, "verifyWire");
    for r in l {
        let (name, auth, q) = (&r["name"], r["auth"].as_str().unwrap(), &r["request"]);
        let id: Word = arr(&r["requestId"]);
        assert_eq!(pqz_request_id(q), Ok(id), "{name}");
        let bare = without(q, false, auth);
        assert_eq!(pqz_request_id(&bare), Ok(id), "{name}: not in the id");
        let abi = pqz_request_abi(q).unwrap();
        assert_eq!(Some(abi.len() as u64), r["abiBytes"].as_u64(), "{name}");
        assert_eq!(keccak256(&abi), arr(&r["abiKeccak256"]), "{name}");
        // the one field its entry names, and one signature in it
        let other = ["poolAuth", "pqzAuth"][usize::from(auth == "poolAuth")];
        let none = json!({"keyData": "0x", "signature": "0x", "members": []});
        let mut deep = q.clone();
        deep[auth]["members"] = json!(vec![json!({"index": 1, "members": [], "sig": "0x"}); 17]);
        for (what, x) in [
            ("no authentication", bare.clone()),
            ("an empty one", merge(bare.clone(), json!({auth: none}))),
            ("another's", merge(bare, json!({other: q[auth]}))),
            ("two", merge(q.clone(), json!({other: q[auth]}))),
            ("17 slots", deep),
        ] {
            assert_eq!(pqz_request_abi(&x), Err(Error::Argument), "{name}: {what}");
        }
    }
    assert_eq!(l.len(), 18);
}

/// VS-0005: the version tag of an `msig` and of a member `msig` is at most 8 bytes, in a request and in a row's signed form.
#[test]
fn a_version_tag_over_8_bytes_is_in_no_request() {
    let f = rows();
    let long = |sig: &Value, member: bool| {
        let mut s = sig.clone();
        let nine = json!(hx(&[1; 9]));
        if member {
            let l = s["members"].as_array_mut().unwrap().iter_mut();
            let m = l.into_iter().find(|m| m["members"] != json!([]));
            m.unwrap()["sig"] = nine;
        } else {
            s["signature"] = nine;
        }
        s
    };
    let mut wire = list(&f, "verifyWire").iter();
    let q = wire.rfind(|r| r["name"] == "mtxPoolDepositComplete/msig");
    let q = &q.unwrap()["request"];
    let row = &list(&f, "verifyStoreRows")[0]["row"];
    assert!(pqz_request_abi(q).is_ok() && pqz_request_row_abi(row).is_ok());
    for member in [false, true] {
        let mut x = q.clone();
        x["requestSig"] = long(&q["requestSig"], member);
        let got = pqz_request_abi(&x);
        assert_eq!(got, Err(Error::Argument), "a request's, member {member}");
        let mut x = row.clone();
        x["signedForm"]["auth"] = long(&row["signedForm"]["auth"], member);
        let got = pqz_request_row_abi(&x);
        assert_eq!(got, Err(Error::Argument), "a row's, member {member}");
    }
}

/// VS-0032: a store's row in ABI, with a signed form and without; nothing in it but the request's own copies and an own signature.
#[test]
fn a_store_row_has_an_abi_form() {
    let f = rows();
    let l = list(&f, "verifyStoreRows");
    for r in l {
        let abi = pqz_request_row_abi(&r["row"]).unwrap();
        assert_eq!(
            Some(abi.len() as u64),
            r["abiBytes"].as_u64(),
            "{}",
            r["name"]
        );
        assert_eq!(keccak256(&abi), arr(&r["abiKeccak256"]), "{}", r["name"]);
    }
    assert_eq!(l.len(), 2);
    let (row, other) = (&l[0]["row"], &l[1]["row"]);
    let form = &row["signedForm"];
    let none = json!({"keyData": "0x", "signature": "0x", "members": []});
    let with = |v: Value| merge(row.clone(), v);
    for (what, x) in [
        ("another version", with(json!({"v": 2}))),
        (
            "another verifier",
            with(json!({"verifier": hx(&[0x77; 32])})),
        ),
        ("another expiry", with(json!({"expiresAt": "1"}))),
        ("a field beside", with(json!({"more": 1}))),
        (
            "no signature",
            with(json!({"signedForm": merge(form.clone(), json!({"auth": none}))})),
        ),
        (
            "no auth",
            with(json!({"signedForm": {"envelope": form["envelope"]}})),
        ),
        (
            "a field in the form",
            with(json!({"signedForm": merge(form.clone(), json!({"accHint": "0x"}))})),
        ),
        (
            "a step 2's",
            merge(other.clone(), json!({"signedForm": form})),
        ),
    ] {
        assert_eq!(pqz_request_row_abi(&x), Err(Error::Argument), "{what}");
    }
}

/// VS-0001, VS-0007, VS-0032: a direct call and a store row are of a whole request in its own form; each row one change of an accepted
/// one.
#[test]
fn form_refusals() {
    let f = rows();
    let row = &list(&f, "verifyStoreRows")[0]["row"];
    let mut direct = row["request"].clone();
    direct["op"]["binding"] = json!(hx(&[0; 32]));
    let l = list(&f, "verifyFormRefusals");
    for r in l {
        let call = r["of"] == "call";
        let run = |x: &Value| match call {
            true => pqz_direct_calldata(x, &f["verifyVerdict"]),
            false => pqz_request_row_abi(x),
        };
        let mut x = if call { direct.clone() } else { row.clone() };
        assert!(run(&x).is_ok(), "{}: its control", r["name"]);
        let path: Vec<&str> = r["path"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k.as_str().unwrap())
            .collect();
        let (k, above) = path.split_last().unwrap();
        let at = above.iter().fold(&mut x, |x, k| &mut x[*k]);
        let at = at.as_object_mut().unwrap();
        match r.get("value") {
            Some(v) => at.insert((*k).into(), v.clone()),
            None => at.remove(*k),
        };
        assert_eq!(run(&x), Err(Error::Argument), "{}", r["name"]);
        assert_eq!(r["error"], "Argument");
    }
    assert_eq!(l.len(), 6);
}

/// VS-0007's Change of 2026-12-26: a payment's auditor is in its `<Args>`; the rows clientkeys and the service read too.
fn payments() -> Vec<Value> {
    let f = include_str!("../../../smartcontracts/vectors/pqz/verify_request.json");
    let f: Value = serde_json::from_str(f).unwrap();
    let l = list(&f, "payments").to_vec();
    assert_eq!(
        l.iter()
            .map(|r| r["op"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [1, 7, 16]
    );
    l
}
fn auditor() -> [(&'static str, Value); 3] {
    let ua = json!(hx(&[0x5a; 32]));
    [
        ("auditorUA", ua),
        ("auditorKeyVersion", json!("3")),
        ("auditorCheck", json!(1)),
    ]
}

#[test]
fn payment_request_rows_agree() {
    for r in payments() {
        let q = &r["request"];
        assert_eq!(pqz_request_id(q), Ok(arr(&r["requestId"])), "{}", r["op"]);
        assert_eq!(pqz_request_abi(q), Ok(h(&r["abi"])), "{}", r["op"]);
    }
}

#[test]
fn request_id_moves_with_each_auditor_field() {
    // two values beside the row's own: a word left out or pinned gives one id for both
    let others = [json!(hx(&[0x6b; 32])), json!("4"), json!(2)];
    for r in payments() {
        for ((k, v), other) in auditor().into_iter().zip(&others) {
            let mut x = r["request"].clone();
            x["op"][k] = other.clone();
            let two = (pqz_request_id(&x).unwrap(), pqz_request_abi(&x).unwrap());
            x["op"][k] = v;
            assert_ne!(pqz_request_id(&x).unwrap(), two.0, "{}: {k}", r["op"]);
            assert_ne!(pqz_request_abi(&x).unwrap(), two.1, "{}: {k}", r["op"]);
            assert_ne!(
                pqz_request_id(&x).unwrap(),
                arr(&r["requestId"]),
                "{}: {k}",
                r["op"]
            );
            assert_ne!(
                pqz_request_abi(&x).unwrap(),
                h(&r["abi"]),
                "{}: {k}",
                r["op"]
            );
        }
    }
}

#[test]
fn payment_without_an_auditor_field_is_bad_request() {
    for r in payments() {
        for (k, _) in auditor() {
            let x = without(&r["request"], true, k);
            assert_eq!(pqz_request_id(&x), Err(Error::Argument), "{}: {k}", r["op"]);
        }
        let mut x = r["request"].clone();
        x["op"]["auditorCheck"] = json!(3);
        assert_eq!(
            pqz_request_id(&x),
            Err(Error::Argument),
            "{}: above 2",
            r["op"]
        );
    }
}

#[test]
fn auditor_field_on_another_entry_is_bad_request() {
    let f = rows();
    for r in list(&f, "verifyWire") {
        let q = &r["request"];
        if q["op"].get("auditorUA").is_some() {
            continue;
        }
        for (k, v) in auditor() {
            let mut x = q.clone();
            x["op"][k] = v;
            assert_eq!(
                pqz_request_id(&x),
                Err(Error::Argument),
                "{}: {k}",
                r["name"]
            );
        }
    }
}

/// VS-0007, VS-0020: an `op` whose values have any form their types take is written as the service's own rows are, whichever route asks,
/// and is the same request.
#[test]
fn an_op_is_spelled_as_the_service_reads_it() {
    /// Each number a decimal string and each decimal string a `0x` number: what no row holds.
    fn other(v: &mut Value) {
        match v {
            Value::Number(n) => *v = n.to_string().into(),
            Value::Array(a) => a.iter_mut().for_each(other),
            Value::Object(o) => o
                .iter_mut()
                .filter(|(k, _)| *k != "entry")
                .for_each(|(_, v)| other(v)),
            Value::String(s) if !s.starts_with("0x") => {
                let mut w = [0u8; 32];
                for d in s.bytes() {
                    let mut carry = u32::from(d - b'0');
                    for b in w.iter_mut().rev() {
                        carry += u32::from(*b) * 10;
                        *b = carry as u8;
                        carry >>= 8;
                    }
                }
                *v = hx(&w).into();
            }
            _ => {}
        }
    }
    let p = "/../../smartcontracts/vectors/pqz/verdict_wire.json";
    let f = std::fs::read_to_string(format!("{}{p}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let f: Value = serde_json::from_str(&f).unwrap();
    let mut met = std::collections::BTreeSet::new();
    for r in list(&f["lean"], "requests") {
        let body = &r["body"];
        let mut x = body.clone();
        other(&mut x["op"]);
        assert_ne!(x["op"], body["op"], "{}", r["name"]);
        assert_eq!(
            pqz_request_op(&x["op"]).unwrap(),
            body["op"],
            "{}",
            r["name"]
        );
        assert_eq!(pqz_request_id(&x).unwrap(), pqz_request_id(body).unwrap());
        met.insert(body["op"]["entry"].as_str().unwrap());
    }
    assert_eq!(met.len(), pqz_request_entries().count());
    let mut kept = 0;
    for r in list(&f, "requests") {
        let op = &r["body"]["op"];
        // a probe has none, a disclosure of this route is of another form, and the SDK always names the binding
        if op.get("binding").is_none() || op["entry"] == "verifyTransferAmount" {
            continue;
        }
        let mut x = op.clone();
        other(&mut x);
        assert_eq!(pqz_verdict_op(&x).unwrap(), *op, "{}", r["name"]);
        kept += 1;
    }
    assert_eq!(kept, 14, "seven entries, direct and signed");
    for op in [json!(7), json!({"entry": "none", "args": {}})] {
        assert_eq!(pqz_request_op(&op), Err(Error::Argument));
    }
}

/// VS-0003: the statement view of every entry, by the selectors of the token's ABI; its arguments are the direct call's own up to the
/// proof, `binding` last where the view takes one. A disclosure alone has none here.
#[test]
fn an_operation_has_its_statement_view() {
    const VIEWS: [(&str, &str); 16] = [
        ("mtxConfidentialPayWithTax", "0x08a51b58"),
        ("mtxConfidentialTransferSingle", "0x422d9eb6"),
        ("mtxConfidentialTransferSingleCompact", "0x422d9eb6"),
        ("mtxConfidentialTransfer", "0xd70229ff"),
        ("mtxConfidentialTransferCompact", "0xd70229ff"),
        ("mtxUnshield", "0xda8c9eed"),
        ("mtxUnshieldUnwrap", "0x8e4ccf2e"),
        ("mtxPoolDepositHidden", "0xfe15708b"),
        ("mtxPoolRagequit", "0xe0e9ce9b"),
        ("mtxPoolDepositComplete", "0xb331a93d"),
        ("mtxPoolWithdraw", "0x2a7f1cfd"),
        ("mtxPoolWithdrawStepA", "0xf570c3f5"),
        ("mtxPoolWithdrawHidden", "0xae647193"),
        ("mtxPoolWithdrawStepB", "0xdcedb503"),
        ("mtxPoolLink", "0xf16718b0"),
        ("mtxPoolPayWithTax", "0x7267a860"),
    ];
    let f = rows();
    let mut met = std::collections::BTreeSet::new();
    for w in list(&f, "verifyWire") {
        let op = &w["request"]["op"];
        let entry = op["entry"].as_str().unwrap();
        let Some((_, sel)) = VIEWS.iter().find(|(e, _)| *e == entry) else {
            assert_eq!(pqz_statement_calldata(op), Err(Error::Argument), "{entry}");
            continue;
        };
        let call = pqz_statement_calldata(op).unwrap();
        assert_eq!(hx(&call[..4]), *sel, "{entry}");
        assert_eq!(call.len() % 32, 4, "{entry}");
        // each field is in the call: one changed or left out is another call or none
        for k in op.as_object().unwrap().keys().filter(|k| *k != "entry") {
            let mut x = op.clone();
            x.as_object_mut().unwrap().remove(k);
            assert_eq!(
                pqz_statement_calldata(&x),
                Err(Error::Argument),
                "{entry} {k}"
            );
        }
        if let Some(b) = op.get("binding") {
            let mut x = op.clone();
            x["binding"] = json!(hx(&[0x5a; 32]));
            assert_ne!(b, &x["binding"]);
            assert_ne!(pqz_statement_calldata(&x).unwrap(), call, "{entry}");
        }
        met.insert(entry.to_owned());
    }
    assert_eq!(met.len(), VIEWS.len(), "{met:?}");
}

/// CTR-PQZ-0028: each entry's direct call, the entry's own parameters with the verdict last; no signed form, no disclosure.
#[test]
fn a_request_has_its_direct_call() {
    let f = rows();
    let (l, verdict) = (list(&f, "verifyCalls"), &f["verifyVerdict"]);
    let wire = list(&f, "verifyWire");
    let of = |n: &Value| wire.iter().find(|r| r["name"] == *n).unwrap()["request"].clone();
    for r in l {
        let (name, mut q) = (&r["name"], of(&r["name"]));
        if q["op"].get("binding").is_some() {
            assert_eq!(
                pqz_direct_calldata(&q, verdict),
                Err(Error::Argument),
                "{name}: signed"
            );
            q["op"]["binding"] = json!(hx(&[0; 32]));
        }
        let call = pqz_direct_calldata(&q, verdict).unwrap();
        assert_eq!(hx(&call[..4]), r["selector"], "{name}");
        assert_eq!(Some(call.len() as u64), r["callBytes"].as_u64(), "{name}");
        assert_eq!(keccak256(&call), arr(&r["callKeccak256"]), "{name}");
        let unsigned = json!({"pqzVerdict": verdict["pqzVerdict"]});
        assert_eq!(
            pqz_direct_calldata(&q, &unsigned),
            Err(Error::Argument),
            "{name}"
        );
    }
    assert_eq!(l.len(), 17);
    // a pool entry's named form is the same call, its job `op` the same arguments; one argument short, no call
    let mut n = 0;
    for w in wire
        .iter()
        .filter(|w| w["name"] == w["request"]["op"]["entry"])
    {
        let (name, q) = (w["name"].as_str().unwrap(), &w["request"]);
        let rows = unsigned_rows();
        let Some(r) = rows.iter().find(|r| (r.kind, r.entry) == ("pqz", name)) else {
            continue;
        };
        let mut args = q["op"]["args"].clone();
        args["proof"] = q["proof"].clone();
        args["pqzVerdict"] = verdict.clone();
        if let Some(a) = q.get("poolAuth") {
            args["poolAuth"] = a.clone();
        }
        let b = unsigned_entry(r.name, &TOKEN, &args).unwrap();
        assert_eq!(
            b.calldata,
            pqz_direct_calldata(q, verdict).unwrap(),
            "{name}"
        );
        let op = json!({"entry": name, "contract": "pqz", "token": hx(&TOKEN), "args": b.message});
        assert_eq!(b.op, Some(op), "{name}");
        for k in args.as_object().unwrap().keys() {
            let mut x = args.clone();
            x.as_object_mut().unwrap().remove(k);
            let got = unsigned_entry(r.name, &TOKEN, &x).err();
            assert_eq!(got, Some(Error::Argument), "{name}: no {k}");
        }
        // a pool proof's own length, past what any other `bytes` may have
        for (len, taken) in [(297_434, true), (512 * 1024 + 1, false)] {
            let mut x = args.clone();
            x["proof"] = json!(format!("0x{}", "ab".repeat(len)));
            assert_eq!(unsigned_entry(r.name, &TOKEN, &x).is_ok(), taken, "{name}");
        }
        // PQP-0129: the id of its job, whatever its verdict; a signed entry has none
        let call = l.iter().find(|c| c["name"] == name).unwrap();
        let Some(id) = call["intentId"].as_str() else {
            assert_eq!(name, "mtxPoolRagequit");
            let got = unsigned_id(r.name, &TOKEN, &[7; 32], &args);
            assert_eq!(got, Err(Error::Argument), "{name}");
            n += 1;
            continue;
        };
        let uid: [u8; 32] = arr(&call["chainUid"]);
        assert_eq!(hx(&unsigned_id(r.name, &TOKEN, &uid, &args).unwrap()), id);
        let mut other = args.clone();
        other["pqzVerdict"]["pqzVerdict"]["validUntil"] = json!("9");
        assert_eq!(hx(&unsigned_id(r.name, &TOKEN, &uid, &other).unwrap()), id);
        other["proof"] = json!("0x01");
        for (c, t, a) in [
            (&[8; 32], &TOKEN, &args),
            (&uid, &[2; 20], &args),
            (&uid, &TOKEN, &other),
        ] {
            assert_ne!(hx(&unsigned_id(r.name, t, c, a).unwrap()), id, "{name}");
        }
        n += 1;
    }
    assert_eq!(n, 8, "every pool entry with a proof but step 1");
    let q = of(&json!("verifyTransferAmount"));
    assert_eq!(pqz_direct_calldata(&q, verdict), Err(Error::Argument));
}

/// VS-0001: exactly the fields of `op` the entry names; and no `PqzVerifyRequest` for an entry with a signature of its own (PQP-0113);
/// one for any other, of its entry's class alone, under the id its content gives.
#[test]
fn own_signature_requests_name_their_own_fields_and_are_never_signed() {
    let f = rows();
    let all = json!({"binding": hx(&[7; 32]), "amount": "1", "recipient": hx(&[7; 32]), "unwrap": {
        "underlying": hx(&[7; 20]), "recipient": hx(&[7; 32]), "amount": "1", "minOut": "1"}});
    let mut signed = 0;
    for r in list(&f, "verifyWire") {
        let (name, q) = (r["name"].as_str().unwrap(), &r["request"]);
        assert!(pqz_request_id(q).is_ok(), "{name}: control");
        for k in q["op"].as_object().unwrap().keys() {
            let x = without(q, true, k);
            assert_eq!(pqz_request_id(&x), Err(Error::Argument), "{name}: no {k}");
        }
        for (k, v) in all.as_object().unwrap() {
            if q["op"].get(k).is_none() {
                let mut x = q.clone();
                x["op"][k] = v.clone();
                assert_eq!(pqz_request_id(&x), Err(Error::Argument), "{name}: {k}");
            }
        }
        let own = (r["auth"] == "requestSig").then(|| match q["op"]["entry"].as_str().unwrap() {
            "mtxPoolDepositComplete" => "poolNoteIn",
            "verifyTransferAmount" => "disclose",
            _ => "poolNoteOut",
        });
        signed += usize::from(own.is_some());
        let d = domain_of(&f["verifyRequests"][0]["domain"]);
        let id: Word = arr(&r["requestId"]);
        for c in ["poolNoteIn", "poolNoteOut", "disclose"] {
            let made =
                |id: &Word, q: &Value| verify_request_typed_data(&d, class(&c.into()), id, q).err();
            let want = (own != Some(c)).then_some(Error::Argument);
            assert_eq!(made(&id, q), want, "{name} as {c}");
            // one byte of the id, of the statement or of the proof
            let mut other = id;
            other[31] ^= 1;
            assert_eq!(
                made(&other, q),
                Some(Error::Argument),
                "{name} as {c}: another id"
            );
            for k in ["statement", "proof"] {
                let mut b = h(&q[k]);
                b[0] ^= 1;
                let x = merge(q.clone(), json!({k: hx(&b)}));
                assert_eq!(
                    made(&id, &x),
                    Some(Error::Argument),
                    "{name} as {c}: another {k}"
                );
            }
        }
    }
    assert_eq!(signed, 9);
}

// ------------------------------------------------------------------------------------------------------------ live spends

/// One token's spends, each proved once: a withdraw with the link on, its link, a step A and its step B on an opening token, a
/// merged hidden withdraw; the recipient a UA key's, the relayer an EOA's.
struct Spends {
    t: PqzPoolToken,
    linked: PqzPoolRules,
    withdraw: PqzPoolWithdrawBuilt,
    link: (Value, Vec<u8>, Vec<u8>, Value),
    link_words: PqzPoolRecordWords<4>,
    spend_words: PqzPoolRecordWords<5>,
    step_a: PqzPoolWithdrawBuilt,
    step_a_words: PqzPoolRecordWords<4>,
    step_b: PqzPoolWithdrawBuilt,
    hidden: PqzPoolWithdrawBuilt,
    pk: [Vec<u8>; 2],
    open: [Vec<u8>; 2],
    plain: [PqzPoolKeyRecord; 2],
    opened: [PqzPoolKeyRecord; 2],
}
const OPENING: PqzPoolRules = PqzPoolRules {
    creator: false,
    association: false,
    auditor_link: false,
    withdraw_form: 2,
    auditor: true,
    opening: true,
    key_scope: 3,
    reads_agreed: true,
};
const MERGED: PqzPoolRules = PqzPoolRules {
    withdraw_form: 1,
    auditor: false,
    opening: false,
    key_scope: 1,
    ..OPENING
};
fn be8(e: &Elem) -> [Word; 2] {
    let b: Vec<u8> = e.iter().flat_map(|w| w.to_be_bytes()).collect();
    [b[..32].try_into().unwrap(), b[32..].try_into().unwrap()]
}
fn reader<'a>(
    ua: Word,
    key: &'a [u8],
    open: Option<&'a [u8]>,
    record: &'a PqzPoolKeyRecord,
) -> PqzPoolReaderKey<'a> {
    PqzPoolReaderKey {
        ua,
        key,
        open_kem: open,
        record,
    }
}
fn spends() -> &'static Spends {
    static S: OnceLock<Spends> = OnceLock::new();
    S.get_or_init(|| {
        let s = Spender::new();
        let p = Party::new();
        let to = ua_of(&p.to);
        let sender = PqzPoolSender {
            relayer: p.relayer,
            fee_recipient: [0xFE; 32],
            valid_until_block: 900,
        };
        let pk = [2, 3].map(|s| keygen(&[s; 32]).unwrap().pk.to_vec());
        let open = [(0x42, to), (0x43, AUD)].map(|(s, ua)| {
            let seed = pqz_ffi::opening::open_kem_seed(&[s; 64], &ua, &UID, None, 3);
            pqz_ffi::opening::open_kem_pk(&seed)
        });
        let plain = [0, 1].map(|i| key_record(&pk[i], 3));
        let opened = [0, 1].map(|i| PqzPoolKeyRecord {
            scope: 3,
            open_kem_hash: keccak256(&open[i]),
            ..plain[i]
        });
        let payee = p.w.pqz_pool_spend(to).unwrap();
        let request = |r: &PqzPoolKeyRecord, open: Option<&[u8]>| {
            let read = PqzPoolIssueRead {
                kem_pk_hash: payee.payment_kem_key(1).unwrap().kem_pk_hash(),
                record: Some(*r),
                reads_agreed: true,
            };
            let mut b = json!({"scope": hx(&[r.scope]), "version": hx(&3u64.to_be_bytes()),
                "pqzKey": hx(&pk[0]), "pqzKeyHash": hx(&r.pqz_key_hash)});
            if let Some(o) = open {
                b["openKemHash"] = hx(&r.open_kem_hash).into();
                b["openKem"] = hx(o).into();
            }
            let f = payee.issue_request(&s.t, 1, 2, &read, Some(&b)).unwrap();
            PqzPoolRequest::read(&f, PqzPoolRequestOrigin::OffChain).unwrap()
        };

        let linked = s.rules();
        let withdraw =
            s.h.prove_withdraw(&s.args(linked, sender), to, 400)
                .unwrap();
        let rec = link_record(&withdraw.op);
        let l = s.link_by(&rec, &pk[1], sender);
        let page = Page::of(&rec, &l, true);
        let nf = nf_key(&rec.nullifier);
        let mut spend = [[0; 32]; 5];
        spend[3] = to;

        let r = request(&opened[0], Some(&open[0]));
        let pay = PqzPoolPayTo {
            request: &r,
            held: None,
        };
        let step_a =
            s.h.prove_withdraw_step_a(&s.args(OPENING, sender), &pay, 400, 3);
        let step_a = step_a.unwrap();
        let a = PqzPoolStepARecord {
            nullifier: digest(&step_a.op["nullifier"]),
            salt: arr(&step_a.op["salt"]),
            cw: digest(&step_a.op["cw"]),
            w_memo: arr(&step_a.op["wMemo"]),
            recipient: to,
        };
        let step_b = s.h.prove_withdraw_step_b(&PqzPoolStepBArgs {
            token: &s.t,
            domain: &DOMAIN,
            rules: OPENING,
            record: &a,
            amount: None,
            to: PqzPoolStepBTo::Registered(reader(to, &pk[0], Some(&open[0]), &opened[0])),
            auditor: Some(reader(AUD, &pk[1], Some(&open[1]), &opened[1])),
            sender,
        });
        let [c0, c1] = be8(&a.cw);

        let r = request(&plain[0], None);
        let pay = PqzPoolPayTo {
            request: &r,
            held: None,
        };
        let hidden =
            s.h.prove_withdraw_hidden(&s.args(MERGED, sender), &pay, None, 400);
        Spends {
            t: s.t,
            linked,
            withdraw,
            link: (l.op, l.stmt, l.proof, json!({"u": hx(&l.u), "v": hx(&l.v)})),
            link_words: PqzPoolRecordWords {
                slot: page.slot,
                words: page.words[..4].try_into().unwrap(),
            },
            spend_words: PqzPoolRecordWords {
                slot: pool_record_slot(&nf, 129),
                words: spend,
            },
            step_a,
            step_a_words: PqzPoolRecordWords {
                slot: pool_record_slot(&nf_key(&a.nullifier), 130),
                words: [c0, c1, to, [0; 32]],
            },
            step_b: step_b.unwrap(),
            hidden: hidden.unwrap(),
            pk,
            open,
            plain,
            opened,
        }
    })
}
fn out(o: &Option<PqzPoolOutput>) -> Value {
    let o = o.as_ref().unwrap();
    json!({"u": hx(&o.u), "vRecipient": hx(&o.v_recipient), "vAuditor": hx(&o.v_auditor),
        "openingTo": o.opening_to, "openingAuditor": o.opening_auditor})
}

/// The recipient's UA key, the relayer's EOA, someone else's key.
struct Party {
    w: Wallet,
    to: UaKey,
    other: UaKey,
    eoa: scaas_ua::wallet::NativeKey,
    relayer: [u8; 20],
}
impl Party {
    fn new() -> Party {
        let w = wallet(PAYEE);
        let eoa = w.native_key(Network::Evm, 0, None).unwrap();
        Party {
            to: w.ua_key(KIND, 0, 0).unwrap(),
            other: w.ua_key(KIND, 1, 0).unwrap(),
            relayer: hex::decode(&eoa.address().unwrap()[2..])
                .unwrap()
                .try_into()
                .unwrap(),
            eoa,
            w,
        }
    }
    fn relayer_id(&self) -> Word {
        let mut id = [0; 32];
        id[12..].copy_from_slice(&self.relayer);
        id
    }
}

/// VS-0001's request of `entry` over `stmt` and `proof`.
fn request(entry: &str, args: Value, stmt: &[u8], proof: &[u8], subject: Word) -> Value {
    json!({"v": 1, "chainId": CHAIN_ID, "token": hx(&TOKEN), "verifier": hx(&VERIFIER.ua), "pqzVerifierEpoch": 2,
        "op": {"entry": entry, "args": args}, "statement": hx(stmt), "proof": hx(proof),
        "verdictValidUntil": (NOW + 420).to_string(), "expiresAt": (NOW + 240).to_string(), "subject": hx(&subject)})
}
impl Spends {
    /// `entry`'s request by `subject`, and what the chain says of it.
    fn of(&self, entry: &str, subject: Word) -> (Value, PqzPoolVerifyOf<'_>) {
        let (args, b) = match entry {
            "mtxPoolWithdraw" => (json!({"w": self.withdraw.op}), &self.withdraw),
            "mtxPoolWithdrawStepA" => (json!({"w": self.step_a.op}), &self.step_a),
            "mtxPoolWithdrawStepB" => {
                let args = json!({"b": self.step_b.op, "out": out(&self.step_b.out)});
                (args, &self.step_b)
            }
            "mtxPoolWithdrawHidden" => {
                let args = json!({"w": self.hidden.op, "out": out(&self.hidden.out)});
                (args, &self.hidden)
            }
            "mtxPoolLink" => {
                let (l, stmt, proof, link) = &self.link;
                let q = request(entry, json!({"l": l, "link": link}), stmt, proof, subject);
                let of = PqzPoolVerifyOf::Link {
                    rules: self.linked,
                    auditor: reader(AUD, &self.pk[1], None, &self.plain[1]),
                    spend: self.spend_words,
                    link: self.link_words,
                    step_a: None,
                };
                return (q, of);
            }
            e => panic!("{e}"),
        };
        let to = ua_of(&Party::new().to);
        let of = match entry {
            "mtxPoolWithdraw" => PqzPoolVerifyOf::Withdraw { rules: self.linked },
            "mtxPoolWithdrawStepA" => PqzPoolVerifyOf::Withdraw { rules: OPENING },
            "mtxPoolWithdrawHidden" => PqzPoolVerifyOf::Hidden {
                rules: MERGED,
                to: reader(to, &self.pk[0], None, &self.plain[0]),
                auditor: None,
                second: None,
            },
            _ => PqzPoolVerifyOf::StepB {
                rules: OPENING,
                to: reader(to, &self.pk[0], Some(&self.open[0]), &self.opened[0]),
                auditor: Some(reader(
                    AUD,
                    &self.pk[1],
                    Some(&self.open[1]),
                    &self.opened[1],
                )),
                step_a: self.step_a_words,
            },
        };
        (request(entry, args, &b.stmt, &b.proof, subject), of)
    }
}

/// The terms shown for `q` as it stands, so that a changed request is refused by its check and not by the comparison.
fn shown(q: &Value) -> PqzPoolVerifyShown<'_> {
    let n = |k: &str| q[k].as_str().unwrap().parse().unwrap();
    let entry = q["op"]["entry"].as_str().unwrap();
    let args = &q["op"]["args"];
    let class = match entry {
        "mtxPoolDepositComplete" => PqzPoolVerifyClass::NoteIn,
        "verifyTransferAmount" => PqzPoolVerifyClass::Disclose,
        _ => PqzPoolVerifyClass::NoteOut,
    };
    let native = q["subject"].as_str().unwrap().starts_with(&hx(&[0; 12]));
    PqzPoolVerifyShown {
        class,
        entry,
        token: arr(&q["token"]),
        verifier: VERIFIER.ua,
        epoch: VERIFIER.epoch,
        expires_at: n("expiresAt"),
        verdict_valid_until: n("verdictValidUntil"),
        statement_hash: keccak256(&h(&q["statement"])),
        proof_hash: keccak256(&h(&q["proof"])),
        deposit: (class == PqzPoolVerifyClass::NoteIn).then(|| {
            (
                args["n"]["depositNo"].as_u64().unwrap(),
                digest(&args["n"]["leaf"]),
            )
        }),
        links_recipient: class == PqzPoolVerifyClass::NoteOut && !native,
        amount_in_clear: class == PqzPoolVerifyClass::Disclose,
    }
}
fn ask(
    t: &PqzPoolToken,
    q: &Value,
    of: &PqzPoolVerifyOf<'_>,
    v: &PqzPoolVerifier,
    s: &PqzPoolVerifyShown<'_>,
    by: &dyn Signer,
) -> Result<PqzPoolSignature> {
    let by = PqzPoolSigner::Ua(by);
    sign_verify_request(&DOMAIN, t, q, of, v, s, &by, Some(&REGISTRY), None)
}
/// `ask` refused with `e`, the key not used.
fn refused(
    what: &str,
    (q, of): (&Value, &PqzPoolVerifyOf<'_>),
    v: &PqzPoolVerifier,
    s: &PqzPoolVerifyShown<'_>,
    by: &dyn Signer,
    e: Error,
) {
    let by = Counted::new(by);
    assert_eq!(ask(&spends().t, q, of, v, s, &by), Err(e), "{what}");
    assert_eq!(by.count(), 0, "{what}: the key not used");
}
fn no(what: &str, q: &Value, of: &PqzPoolVerifyOf<'_>, by: &dyn Signer) {
    refused(what, (q, of), &VERIFIER, &shown(q), by, Error::Argument);
}
/// PQP-0104's two names: another statement, another proof.
fn differs(what: &str, q: &Value, of: &PqzPoolVerifyOf<'_>, by: &dyn Signer) {
    let e = Error::HandoffMismatch;
    refused(what, (q, of), &VERIFIER, &shown(q), by, e);
}
fn unproved(what: &str, q: &Value, of: &PqzPoolVerifyOf<'_>, by: &dyn Signer) {
    let e = Error::ProofNotValid;
    refused(what, (q, of), &VERIFIER, &shown(q), by, e);
}
/// The digest `q`'s subject signs.
fn signed_digest(q: &Value) -> Word {
    let id = pqz_request_id(q).unwrap();
    let td = verify_request_typed_data(&DOMAIN, shown(q).class, &id, q);
    td.unwrap().digest().unwrap()
}
fn by_key(k: &UaKey, s: &PqzPoolSignature, digest: &Word) -> bool {
    let PqzPoolSignature::Ua(s) = s else {
        panic!("a UASig")
    };
    let m = ua_message(KIND, &tag(), digest).unwrap();
    verify(KIND, &k.key_data(), &m, &s.signature, false, false)
}
const OUTS: [&str; 5] = [
    "mtxPoolWithdraw",
    "mtxPoolWithdrawStepA",
    "mtxPoolWithdrawHidden",
    "mtxPoolWithdrawStepB",
    "mtxPoolLink",
];

/// The control of every refusal below: each entry's request signed by its relayer and by its recipient; step 2's below.
#[test]
fn request_signed() {
    let (s, p) = (spends(), Party::new());
    for entry in OUTS {
        let (q, of) = s.of(entry, ua_of(&p.to));
        let sig = ask(&s.t, &q, &of, &VERIFIER, &shown(&q), &p.to).unwrap();
        assert!(
            by_key(&p.to, &sig, &signed_digest(&q)),
            "{entry}: recipient"
        );
        let (q, of) = s.of(entry, p.relayer_id());
        let sig = ask(&s.t, &q, &of, &VERIFIER, &shown(&q), &p.eoa).unwrap();
        let PqzPoolSignature::Ua(sig) = sig else {
            panic!("a UASig")
        };
        let d = ua_auth_digest(&REGISTRY, &p.relayer_id(), &tag(), &signed_digest(&q));
        assert!(
            native_ecdsa(&p.relayer, &d, &sig.signature),
            "{entry}: relayer"
        );
    }
}

/// P-13: a native id signs `UAAuth`, never `uaMessage`; a derived UA the other way.
#[test]
fn native_relayer_row_verifies_in_its_form_only() {
    let (s, p) = (spends(), Party::new());
    let (q, of) = s.of("mtxPoolWithdraw", p.relayer_id());
    let Ok(PqzPoolSignature::Ua(sig)) = ask(&s.t, &q, &of, &VERIFIER, &shown(&q), &p.eoa) else {
        panic!("signed")
    };
    let d = signed_digest(&q);
    let auth = |id| ua_auth_digest(&REGISTRY, id, &tag(), &d);
    assert!(native_ecdsa(
        &p.relayer,
        &auth(&p.relayer_id()),
        &sig.signature
    ));
    let bare = ua_message(1, &tag(), &d).unwrap_or(d);
    for (what, m) in [("uaMessage", bare), ("the digest itself", d)] {
        assert!(!native_ecdsa(&p.relayer, &m, &sig.signature), "{what}");
    }
    let (q, of) = s.of("mtxPoolWithdraw", ua_of(&p.to));
    let sig = ask(&s.t, &q, &of, &VERIFIER, &shown(&q), &p.to).unwrap();
    let d = signed_digest(&q);
    assert!(by_key(&p.to, &sig, &d), "control");
    let PqzPoolSignature::Ua(sig) = sig else {
        panic!("a UASig")
    };
    let auth = ua_auth_digest(&REGISTRY, &ua_of(&p.to), &tag(), &d);
    assert!(!verify(
        KIND,
        &p.to.key_data(),
        &auth,
        &sig.signature,
        false,
        false
    ));
    // no registry, or another chain's: a native key signs nothing
    let (q, of) = s.of("mtxPoolWithdraw", p.relayer_id());
    let elsewhere = Domain {
        chain_uid: [1; 32],
        ..REGISTRY
    };
    for r in [None, Some(&elsewhere)] {
        let by = Counted::new(&p.eoa);
        let who = PqzPoolSigner::Ua(&by);
        let got = sign_verify_request(&DOMAIN, &s.t, &q, &of, &VERIFIER, &shown(&q), &who, r, None);
        assert_eq!((got, by.count()), (Err(Error::Argument), 0));
    }
}

#[test]
fn request_not_signed_when_the_statement_check_fails() {
    let (s, p) = (spends(), Party::new());
    for (entry, op, field) in [
        ("mtxPoolWithdraw", "w", "fee"),
        ("mtxPoolWithdrawStepA", "w", "feeB"),
        ("mtxPoolWithdrawHidden", "w", "validUntilBlock"),
        ("mtxPoolWithdrawStepB", "b", "validUntilBlock"),
        ("mtxPoolLink", "l", "validUntilBlock"),
    ] {
        // the struct names another value than the statement the (valid) proof is of
        let (mut q, of) = s.of(entry, ua_of(&p.to));
        q["op"]["args"][op][field] = 901.into();
        differs(entry, &q, &of, &p.to);
    }
    // a ciphertext that is not the statement's, its hash not touched
    for (entry, part, field) in [
        ("mtxPoolWithdrawHidden", "out", "u"),
        ("mtxPoolWithdrawStepB", "out", "vAuditor"),
        ("mtxPoolLink", "link", "v"),
    ] {
        let (mut q, of) = s.of(entry, ua_of(&p.to));
        let mut b = h(&q["op"]["args"][part][field]);
        *b.last_mut().unwrap() ^= 1;
        q["op"]["args"][part][field] = hx(&b).into();
        // a link's struct names the hash of its ciphertext: no statement is rebuilt from another
        let e = [Error::HandoffMismatch, Error::Argument][usize::from(part == "link")];
        refused(field, (&q, &of), &VERIFIER, &shown(&q), &p.to, e);
    }
    // another token's rules, another entry's records
    let (q, _) = s.of("mtxPoolWithdraw", ua_of(&p.to));
    let creator = PqzPoolRules {
        creator: true,
        ..s.linked
    };
    differs(
        "CREATOR",
        &q,
        &PqzPoolVerifyOf::Withdraw { rules: creator },
        &p.to,
    );
    let (_, of) = s.of("mtxPoolLink", ua_of(&p.to));
    no("a link's records", &q, &of, &p.to);
}

#[test]
fn request_not_signed_when_the_verifier_check_fails() {
    let (s, p) = (spends(), Party::new());
    let (q, of) = s.of("mtxPoolWithdraw", ua_of(&p.to));
    for (what, v) in [
        (
            "another verifier",
            PqzPoolVerifier {
                ua: [0x5F; 32],
                ..VERIFIER
            },
        ),
        (
            "another epoch",
            PqzPoolVerifier {
                epoch: 3,
                ..VERIFIER
            },
        ),
        (
            "reads not agreed",
            PqzPoolVerifier {
                reads_agreed: false,
                ..VERIFIER
            },
        ),
    ] {
        let t = PqzPoolVerifyShown {
            verifier: v.ua,
            epoch: v.epoch,
            ..shown(&q)
        };
        refused(what, (&q, &of), &v, &t, &p.to, Error::Argument);
    }
    for (what, x) in [
        ("another chain", json!({"chainId": CHAIN_ID + 1})),
        ("another token", json!({"token": hx(&[0x12; 20])})),
    ] {
        no(what, &merge(q.clone(), x), &of, &p.to);
    }
}

/// VS-0004 and PQP-0105: each time in `(now, now + cap]` and a multiple of 60.
#[test]
fn request_not_signed_when_the_time_check_fails() {
    let (s, p) = (spends(), Party::new());
    let (q, of) = s.of("mtxPoolWithdraw", ua_of(&p.to));
    let both = |e: u64, v: u64| {
        let t = json!({"expiresAt": e.to_string(), "verdictValidUntil": v.to_string()});
        merge(q.clone(), t)
    };
    // the other time held at a value that is no bar, so the one alone is at fault
    let at = |k: &str, t: u64| match k {
        "expiresAt" => both(t, NOW + 3600),
        _ => both(NOW + 60, t),
    };
    no(
        "a verdict that ends before its request",
        &both(NOW + 240, NOW + 180),
        &of,
        &p.to,
    );
    for (k, cap) in [("expiresAt", 600), ("verdictValidUntil", 3600)] {
        for t in [NOW, NOW + cap + 60, NOW + 61] {
            no(k, &at(k, t), &of, &p.to);
        }
        for t in [NOW + 60, NOW + cap] {
            let q = at(k, t);
            assert!(
                ask(&s.t, &q, &of, &VERIFIER, &shown(&q), &p.to).is_ok(),
                "control: {k}"
            );
        }
    }
}

#[test]
fn request_not_signed_when_the_proof_check_fails() {
    let (s, p) = (spends(), Party::new());
    let (q, of) = s.of("mtxPoolWithdraw", ua_of(&p.to));
    let other = merge(q.clone(), json!({"proof": hx(&s.step_a.proof)}));
    unproved("another statement's proof", &other, &of, &p.to);
    let none = merge(q.clone(), json!({"proof": "0x"}));
    unproved("no proof", &none, &of, &p.to);
    // both wrong: the statement is told first, the proof not looked at
    let mut both = other;
    both["op"]["args"]["w"]["fee"] = 901.into();
    differs("another statement and proof", &both, &of, &p.to);
    // a statement of no relation has no bound for its proof
    for stmt in ["0x".to_string(), hx(&[0x5a; 101])] {
        let q = merge(q.clone(), json!({"statement": stmt}));
        differs("no statement of the pool's", &q, &of, &p.to);
    }
}

/// PQP-0104: what a call verified stands for that very proof alone: another call over it verifies nothing again and refuses what else is
/// wrong; one over another proof verifies it, whatever cell it is given.
#[test]
fn a_verified_proof_stands_for_itself_alone() {
    let (s, p) = (spends(), Party::new());
    let (q, of) = s.of("mtxPoolWithdraw", ua_of(&p.to));
    let ask = |q: &Value, v: &PqzPoolVerifier, cell: &OnceLock<PqzPoolVerifiedProof>| {
        let by = PqzPoolSigner::Ua(&p.to);
        let held = Some(cell);
        sign_verify_request(
            &DOMAIN,
            &s.t,
            q,
            &of,
            v,
            &shown(q),
            &by,
            Some(&REGISTRY),
            held,
        )
    };
    let mut b = h(&q["proof"]);
    let mid = b.len() / 2;
    b[mid] ^= 1;
    let altered = merge(q.clone(), json!({"proof": hx(&b)}));
    let cell = OnceLock::new();
    assert_eq!(
        ask(&altered, &VERIFIER, &cell).err(),
        Some(Error::ProofNotValid)
    );
    assert!(cell.get().is_none(), "one that fails is not said to hold");
    assert!(ask(&q, &VERIFIER, &cell).is_ok());
    let held = cell.get().cloned();
    assert!(held.is_some());
    assert!(ask(&q, &VERIFIER, &cell).is_ok(), "again");
    assert_eq!(
        ask(&altered, &VERIFIER, &cell).err(),
        Some(Error::ProofNotValid)
    );
    let mut fee = q.clone();
    fee["op"]["args"]["w"]["fee"] = 901.into();
    assert!(ask(&fee, &VERIFIER, &cell).is_err(), "every other check");
    assert_eq!(cell.get().cloned(), held);
}

/// The request agrees with itself (`proofHash` is computed from what was handed): the proof alone is wrong.
#[test]
fn handed_proof_with_one_change_and_recomputed_hash_not_signed() {
    let (s, p) = (spends(), Party::new());
    for entry in OUTS {
        let (mut q, of) = s.of(entry, ua_of(&p.to));
        let mut b = h(&q["proof"]);
        let mid = b.len() / 2;
        b[mid] ^= 1;
        q["proof"] = hx(&b).into();
        unproved(entry, &q, &of, &p.to);
    }
    let d = disclosures();
    for kind in [1, 2] {
        let (mut q, of) = d.ask(kind, kind + 1);
        let mut b = h(&q["proof"]);
        let mid = b.len() / 2;
        b[mid] ^= 1;
        q["proof"] = hx(&b).into();
        unproved("a disclosure", &q, &of, d.signer(kind + 1));
    }
}

/// The caller's own token of another pool set is its fault, never the request's statement.
#[test]
fn request_not_signed_on_a_token_of_another_set() {
    let (s, p) = (spends(), Party::new());
    let (q, of) = s.of("mtxPoolWithdraw", ua_of(&p.to));
    let mut t = s.t;
    t.pool_psid = [1; 32];
    let by = Counted::new(&p.to);
    let got = ask(&t, &q, &of, &VERIFIER, &shown(&q), &by);
    assert_eq!((got, by.count()), (Err(Error::PqzSetMismatch), 0));
}

/// Every term shown is the request's, one at a time.
#[test]
fn request_not_signed_when_a_shown_term_differs() {
    let (s, p) = (spends(), Party::new());
    let (q, of) = s.of("mtxPoolWithdraw", ua_of(&p.to));
    let t = shown(&q);
    for (what, t) in [
        (
            "class",
            PqzPoolVerifyShown {
                class: PqzPoolVerifyClass::Disclose,
                ..t
            },
        ),
        (
            "entry",
            PqzPoolVerifyShown {
                entry: "mtxPoolLink",
                ..t
            },
        ),
        (
            "token",
            PqzPoolVerifyShown {
                token: [0x12; 20],
                ..t
            },
        ),
        (
            "verifier",
            PqzPoolVerifyShown {
                verifier: [0; 32],
                ..t
            },
        ),
        ("epoch", PqzPoolVerifyShown { epoch: 1, ..t }),
        (
            "expiresAt",
            PqzPoolVerifyShown {
                expires_at: NOW + 300,
                ..t
            },
        ),
        (
            "verdictValidUntil",
            PqzPoolVerifyShown {
                verdict_valid_until: NOW + 480,
                ..t
            },
        ),
        (
            "statement hash",
            PqzPoolVerifyShown {
                statement_hash: [0; 32],
                ..t
            },
        ),
        (
            "proof hash",
            PqzPoolVerifyShown {
                proof_hash: [0; 32],
                ..t
            },
        ),
        (
            "a deposit",
            PqzPoolVerifyShown {
                deposit: Some((7, [0; 8])),
                ..t
            },
        ),
        (
            "the clear amount",
            PqzPoolVerifyShown {
                amount_in_clear: true,
                ..t
            },
        ),
    ] {
        refused(what, (&q, &of), &VERIFIER, &t, &p.to, Error::PolicyRefused);
    }
}

/// PQP-0114's last row: a recipient is shown that its signature links it to the withdraw, a relayer is not.
#[test]
fn recipient_signature_shows_the_link_term() {
    let (s, p) = (spends(), Party::new());
    for entry in OUTS {
        for (id, by, links) in [
            (ua_of(&p.to), &p.to as &dyn Signer, true),
            (p.relayer_id(), &p.eoa, false),
        ] {
            let (q, of) = s.of(entry, id);
            assert_eq!(shown(&q).links_recipient, links);
            let t = PqzPoolVerifyShown {
                links_recipient: !links,
                ..shown(&q)
            };
            refused(entry, (&q, &of), &VERIFIER, &t, by, Error::PolicyRefused);
        }
    }
}

#[test]
fn note_owner_is_never_the_subject() {
    let (s, p) = (spends(), Party::new());
    let w = wallet(WORDS);
    let owner = w.ua_key(KIND, 0, 0).unwrap();
    for entry in OUTS {
        let (q, of) = s.of(entry, ua_of(&owner));
        no(entry, &q, &of, &owner);
        // nor does it sign for the recipient or the relayer
        for id in [ua_of(&p.to), p.relayer_id()] {
            let (q, of) = s.of(entry, id);
            no(entry, &q, &of, &owner);
        }
    }
}

/// The recipient of a step B or a link is the record's: one only named signs nothing, neither does the other of the two.
#[test]
fn step_b_and_link_recipient_read_from_the_record() {
    let (s, p) = (spends(), Party::new());
    let (to, other) = (ua_of(&p.to), ua_of(&p.other));
    for entry in ["mtxPoolWithdrawStepB", "mtxPoolLink"] {
        let (q, of) = s.of(entry, other);
        no("named by the request alone", &q, &of, &p.other);
        for (what, at, mut_slot, id, by) in [
            ("another recipient landed", other, false, to, &p.to),
            ("no record", [0; 32], false, to, &p.to),
            ("another nullifier's record", to, true, to, &p.to),
        ] {
            let (q, mut of) = s.of(entry, id);
            match &mut of {
                PqzPoolVerifyOf::StepB { step_a: r, .. } => {
                    r.words[2] = at;
                    r.slot[0] ^= u8::from(mut_slot);
                }
                PqzPoolVerifyOf::Link { spend: r, .. } => {
                    r.words[3] = at;
                    r.slot[0] ^= u8::from(mut_slot);
                }
                _ => panic!("a record"),
            }
            no(what, &q, &of, by);
        }
        let (q, of) = s.of(entry, to);
        assert!(
            ask(&s.t, &q, &of, &VERIFIER, &shown(&q), &p.to).is_ok(),
            "control: {entry}"
        );
    }
}

/// A step A leaves the recipient of its nullifier's record zero: its link's is the step-A record's (VS-0003), of the same nullifier, and
/// no other link has one.
#[test]
fn a_step_as_link_takes_its_recipient_from_the_step_a_record() {
    let (s, p) = (spends(), Party::new());
    let (to, other) = (ua_of(&p.to), ua_of(&p.other));
    let slot = pool_record_slot(&nf_key(&digest(&s.link.0["nullifier"])), 130);
    let at = |slot, recipient| PqzPoolRecordWords {
        slot,
        words: [[0; 32], [0; 32], recipient, [0; 32]],
    };
    let link = |by: Word, spent: Word, a: Option<PqzPoolRecordWords<4>>| {
        let (q, mut of) = s.of("mtxPoolLink", by);
        if let PqzPoolVerifyOf::Link { spend, step_a, .. } = &mut of {
            spend.words[3] = spent;
            *step_a = a;
        }
        (q, of)
    };
    let (q, of) = link(to, [0; 32], Some(at(slot, to)));
    assert!(ask(&s.t, &q, &of, &VERIFIER, &shown(&q), &p.to).is_ok());
    let (q, of) = link(p.relayer_id(), [0; 32], Some(at(slot, to)));
    assert!(ask(&s.t, &q, &of, &VERIFIER, &shown(&q), &p.eoa).is_ok());

    let mut foreign = slot;
    foreign[0] ^= 1;
    for (what, spent, a) in [
        ("the step-A record is not named", [0; 32], None),
        ("another recipient", [0; 32], Some(at(slot, other))),
        ("no step A there", [0; 32], Some(at(slot, [0; 32]))),
        ("another nullifier's", [0; 32], Some(at(foreign, to))),
        ("beside a record that names one", to, Some(at(slot, to))),
    ] {
        let (q, of) = link(to, spent, a);
        no(what, &q, &of, &p.to);
    }
}

#[cfg(feature = "vectors")]
mod faults {
    use super::*;
    use scaas_ua::facade::pqz_pool::{
        vectors_pqz_pool_verifier as fail, PqzPoolVerifierFault as F,
    };

    /// P-12: a verifier that could not run is the process's fault, not the request's refusal; nothing signed.
    #[test]
    fn request_not_signed_on_a_verifier_fault() {
        let (s, p) = (spends(), Party::new());
        let (q, of) = s.of("mtxPoolWithdraw", ua_of(&p.to));
        let d = disclosures();
        let (dq, dof) = d.ask(1, 2);
        for f in [F::NotReady, F::SelfTest, F::Verify] {
            fail(Some(f));
            refused(
                "fault",
                (&q, &of),
                &VERIFIER,
                &shown(&q),
                &p.to,
                Error::InternalFault,
            );
            if f == F::Verify {
                refused(
                    "fault",
                    (&dq, &dof),
                    &VERIFIER,
                    &shown(&dq),
                    &d.p.to,
                    Error::InternalFault,
                );
            }
            fail(None);
        }
        assert!(
            ask(&s.t, &q, &of, &VERIFIER, &shown(&q), &p.to).is_ok(),
            "control"
        );
    }

    /// The relation's own bound, before the verifier runs: it would fault here.
    #[test]
    fn handed_proof_over_max_len_refused_before_verify() {
        let (s, p) = (spends(), Party::new());
        fail(Some(F::Verify));
        for (entry, op) in OUTS.into_iter().zip([9, 9, 10, 11, 14]) {
            let (mut q, of) = s.of(entry, ua_of(&p.to));
            let tag = arr(&hx(&h(&q["statement"])[..32]).into());
            let max = pqz_ffi::pool::max_proof_len(op, &tag, &s.t.pool_psid).unwrap();
            q["proof"] = hx(&vec![1; max]).into();
            refused(
                "at the bound",
                (&q, &of),
                &VERIFIER,
                &shown(&q),
                &p.to,
                Error::InternalFault,
            );
            q["proof"] = hx(&vec![1; max + 1]).into();
            unproved(entry, &q, &of, &p.to);
        }
        // step 2, the submitter's handoff (op 8)
        fail(None);
        let w = wallet(WORDS);
        let k = w.ua_key(KIND, 0, 0).unwrap();
        let a = step2(&w, ua_of(&k), 0);
        fail(Some(F::Verify));
        let (mut q, of) = (a.request(), a.of(true));
        let tag = arr(&hx(&h(&q["statement"])[..32]).into());
        let max = pqz_ffi::pool::max_proof_len(8, &tag, &s.t.pool_psid).unwrap();
        q["proof"] = hx(&vec![1; max]).into();
        let e = Error::InternalFault;
        refused("at the bound", (&q, &of), &VERIFIER, &shown(&q), &k, e);
        q["proof"] = hx(&vec![1; max + 1]).into();
        unproved("mtxPoolDepositComplete", &q, &of, &k);
        let d = disclosures();
        let (mut q, of) = d.ask(1, 2);
        q["proof"] = hx(&vec![1; st::MAX_PROOF_PQZL]).into();
        refused(
            "at the bound",
            (&q, &of),
            &VERIFIER,
            &shown(&q),
            &d.p.to,
            Error::InternalFault,
        );
        q["proof"] = hx(&vec![1; st::MAX_PROOF_PQZL + 1]).into();
        unproved("disclose", &q, &of, &d.p.to);
        fail(None);
    }
}

// ----------------------------------------------------------------------------------------------------------- step 2 (op 8)

/// A landed hidden self-deposit of `ua` and its step 2.
struct Step2 {
    ua: Word,
    h: PqzPoolSpend,
    key: PqzKey,
    commitment: Elem,
    credit: Value,
    done: PqzPoolDepositComplete,
}
const DEPOSIT: u32 = 41;
fn step2(w: &Wallet, ua: Word, account: u32) -> Step2 {
    let t = spends().t;
    let key = w.pqz_key(account, 0).unwrap();
    let mut c = Chain::new();
    c.register(ua, &key.pk());
    c.register(sink(), &pk_pool(t.set, &UID));
    c.shield(&ua, 5_000_000);
    let h = w.pqz_pool_spend(ua).unwrap();
    let modes = PqzPoolModes {
        creator: false,
        named_asp: false,
        reads_agreed: true,
    };
    let terms = PqzPoolStep1Terms {
        pool: DOMAIN,
        registry: REG,
        depositor: ua,
        amount: 1_234_567,
        fee: 7,
        beneficiary: [0xBE; 32],
        shield_in: 0,
        auditor: false,
        mode: Mode::Bundle,
        verification: Verification::Precompile,
        envelope: [0; 32],
        valid_until_block: 900,
    };
    let vault = Some((0, pqz_key_hash(&key.pk()).unwrap()));
    let shown = PqzPoolStep1Shown {
        terms,
        payee: None,
        lines: deposit_lines(modes, false, true, false, vault, None, None),
    };
    let own = c.own(&ua, 16);
    let a = PqzPoolStep1Args {
        token: &t,
        modes,
        key: (&key).into(),
        accept: None,
        account: &own,
        terms,
        auditor_key: None,
        auditor: None,
        payee: None,
    };
    let d = h.prove_and_sign_hidden_deposit(&a, &shown, None).unwrap();
    c.own_tag = d.own_tag;
    let er = c.settle1(&d.stmt, (!d.memo.is_empty()).then_some(&d.memo[..]));
    let credit = c.entry(&er, &ua);
    let done = h
        .prove_deposit_complete(&PqzPoolCompleteArgs {
            token: &t,
            domain: &DOMAIN,
            creator: false,
            key: (&key).into(),
            deposit_no: DEPOSIT,
            commitment: &d.commitment,
            creator_memo: None,
            credit: &credit,
            valid_until_block: 950,
        })
        .unwrap();
    Step2 {
        ua,
        h,
        key,
        commitment: d.commitment,
        credit,
        done,
    }
}
impl Step2 {
    fn request(&self) -> Value {
        let args = json!({"n": self.done.note_in});
        request(
            "mtxPoolDepositComplete",
            args,
            &self.done.stmt,
            &self.done.proof,
            self.ua,
        )
    }
    fn of(&self, own: bool) -> PqzPoolVerifyOf<'_> {
        PqzPoolVerifyOf::NoteIn {
            creator: false,
            depositor: self.ua,
            commitment: self.commitment,
            credit: &self.credit,
            own: own.then_some(PqzPoolOwnNote {
                handle: &self.h,
                key: (&self.key).into(),
                creator_memo: None,
            }),
        }
    }
}

/// Step 2 is signed by the deposit's depositor alone, for the deposit and leaf it was shown, rebuilt from its seed.
#[test]
fn handoff_naming_other_deposit_or_leaf_refused() {
    let w = wallet(WORDS);
    let (k, k2) = (w.ua_key(KIND, 0, 0).unwrap(), w.ua_key(KIND, 1, 0).unwrap());
    let (a, b) = (step2(&w, ua_of(&k), 0), step2(&w, ua_of(&k2), 1));
    let q = a.request();
    let sig = ask(&spends().t, &q, &a.of(true), &VERIFIER, &shown(&q), &k).unwrap();
    assert!(by_key(&k, &sig, &signed_digest(&q)), "control");

    let mut other = q.clone();
    other["op"]["args"]["n"]["depositNo"] = 42.into();
    differs("the struct names another deposit", &other, &a.of(true), &k);
    // a step 2 proved for another number: its own words agree, the terms shown do not
    let t = PqzPoolVerifyShown {
        deposit: Some((42, a.done.leaf)),
        ..shown(&q)
    };
    refused(
        "another deposit shown",
        (&q, &a.of(true)),
        &VERIFIER,
        &t,
        &k,
        Error::PolicyRefused,
    );
    let t = PqzPoolVerifyShown {
        deposit: Some((DEPOSIT.into(), b.done.leaf)),
        ..shown(&q)
    };
    refused(
        "another leaf shown",
        (&q, &a.of(true)),
        &VERIFIER,
        &t,
        &k,
        Error::PolicyRefused,
    );
    let mut other = q.clone();
    other["op"]["args"]["n"]["leaf"] = b.done.note_in["leaf"].clone();
    differs("the struct names another leaf", &other, &a.of(true), &k);

    // another deposit's handoff: its depositor is not this signer
    let theirs = b.request();
    no("another depositor's", &theirs, &b.of(true), &k);
    no(
        "named as this one's",
        &merge(theirs, json!({"subject": hx(&a.ua)})),
        &b.of(true),
        &k,
    );
    // the record's words of the other deposit
    let PqzPoolVerifyOf::NoteIn { commitment, .. } = b.of(false) else {
        panic!("a note in")
    };
    let mut of = a.of(true);
    if let PqzPoolVerifyOf::NoteIn { commitment: c, .. } = &mut of {
        *c = commitment;
    }
    differs("another deposit's commitment", &q, &of, &k);
    // a single key holds the seed: without it, or with another UA's, nothing is signed
    no("no seed", &q, &a.of(false), &k);
    let mut of = a.of(true);
    if let PqzPoolVerifyOf::NoteIn { own: Some(o), .. } = &mut of {
        o.handle = &b.h;
    }
    differs("another UA's seed", &q, &of, &k);
}

/// The member of an `msig` that did not build the deposit signs its slot over the public words and the proof alone.
#[test]
fn a_second_member_signs_step_2() {
    let (wa, wb) = (wallet(WORDS), wallet(PAYEE));
    let (a, b) = (
        wa.ua_key(KIND, 0, 0).unwrap(),
        wb.ua_key(KIND, 1, 0).unwrap(),
    );
    let mut m = [&a, &b].map(|k| MsigMember {
        kind: KIND,
        id: ua_of(k),
        weight: 1,
    });
    m.sort_by_key(|m| m.id);
    let index = m.iter().position(|m| m.id == ua_of(&b)).unwrap() as u16;
    let first = MsigStructure {
        threshold: 2,
        members: m.to_vec(),
    }
    .key_data();
    let ua = derive_ua(0x0120, &first, false).unwrap();
    let s = step2(&wa, ua, 0);
    let sign = |q: &Value, of: &PqzPoolVerifyOf<'_>| {
        let key = Counted::new(&b);
        let slot = Slot::Member { index, key: &key };
        let by = PqzPoolSigner::Msig {
            first: &first,
            current: &|_, _| None,
            inner: &|_| None,
            slot: &slot,
            registry: None,
        };
        let t = spends().t;
        let r = sign_verify_request(&DOMAIN, &t, q, of, &VERIFIER, &shown(q), &by, None, None);
        (r, key.count())
    };
    let q = s.request();
    let (Ok(PqzPoolSignature::Member(sig)), 1) = sign(&q, &s.of(false)) else {
        panic!("a MemberSig")
    };
    assert_eq!(sig.index, index);
    let md = scaas_ua::member_digest(
        &ua,
        &ua_message(0x0120, &tag(), &signed_digest(&q)).unwrap(),
    );
    let member = scaas_ua::purpose_tag("member").unwrap();
    let msg = ua_message(KIND, &member, &md).unwrap();
    assert!(verify(KIND, &b.key_data(), &msg, &sig.sig, false, false));
    // the leaf it did not derive is held by the record's commitment and the proof
    let mut proof = h(&q["proof"]);
    proof[100] ^= 1;
    let bad = merge(q.clone(), json!({"proof": hx(&proof)}));
    assert_eq!(
        sign(&bad, &s.of(false)),
        (Err(Error::ProofNotValid), 0),
        "the proof"
    );
    let mut of = s.of(false);
    if let PqzPoolVerifyOf::NoteIn { commitment, .. } = &mut of {
        commitment[0] ^= 1;
    }
    assert_eq!(
        sign(&q, &of),
        (Err(Error::HandoffMismatch), 0),
        "the record's commitment"
    );
    // another wallet's handle builds nothing for it
    assert_eq!(
        sign(&q, &s.of(true)).1,
        0,
        "the builder's handle is of another store"
    );
}

// ------------------------------------------------------------------------------------------- a disclosure of a pool payout

/// A payout to `p.to` with the auditor's copy (or not), on a token with openings or not, its blob and every kind's statement laid
/// out here; the proofs by the core's prover.
struct Paid {
    p: Party,
    opening: bool,
    keys: [Key; 2],
    records: [PqzPoolKeyRecord; 2],
    blob: Vec<u8>,
    word: Word,
    /// per kind `(statement, proof)`
    kinds: Vec<Option<(Vec<u8>, Vec<u8>)>>,
}
const NF: [u64; 8] = [0x4E, 1, 2, 3, 4, 5, 6, 7];
fn entry() -> Word {
    scaas_ua::facade::pqz_path::pool_entry_ref(&UID, &TOKEN, &NF)
}
const PAID: u64 = 4_300_000_000_000;
fn payout(opening: bool, copies: bool) -> Paid {
    let p = Party::new();
    let to = ua_of(&p.to);
    let keys = [2, 3].map(|s| keygen(&[s; 32]).unwrap());
    let digits: [u8; 16] = core::array::from_fn(|i| ((PAID >> (4 * i)) & 15) as u8);
    let n = 1 + usize::from(copies);
    let pks: Vec<_> = keys[..n].iter().map(|k| &*k.pk).collect();
    let e = enc(&pks, &vec![digits; n], &[0x31; 32]).unwrap();
    let id = if opening {
        st::PQZL_SPLIT_ID
    } else {
        st::PQZL_ID
    };
    let mut b = [&[0xA5; 16][..], &pack(&e.u[..])].concat();
    e.vs.iter().for_each(|v| b.extend(pack(v)));
    b.extend(to);
    if opening {
        b.extend(pack(&e.u[..]));
        b.extend(pack(&e.vs[0]));
        b.extend(vec![0x0f; n * 1648]);
    } else {
        b.extend(pack(&e.vs[0]).iter().map(|_| 0));
    }
    b.extend([0; 32]);
    (0..n).for_each(|_| b.extend(3u64.to_be_bytes()));
    b.extend(of_pool(&NF));
    b.push(n as u8);
    let mut word = [0; 32];
    word[12..].copy_from_slice(&[0xB2; 20]);
    word[8..12].copy_from_slice(&1u32.to_be_bytes());

    let kinds = [
        (Form::DiscloseSender, 0, pqz_ffi::fixture::wit_ds(&e)),
        (
            Form::DiscloseReceiver,
            0,
            pqz_ffi::fixture::wit_key(&keys[0]),
        ),
        (
            Form::DiscloseAuditor,
            1,
            pqz_ffi::fixture::wit_key(&keys[1]),
        ),
    ]
    .map(|(form, who, wit)| {
        let v = e.vs.get(who)?;
        let mut words = Disclose::words(form, &id);
        let native = |a: &[u8; 20]| {
            let mut w = [0; 32];
            w[12..].copy_from_slice(a);
            w
        };
        let at = [
            st::u64_word(CHAIN_ID),
            UID,
            native(&TOKEN),
            native(&REG),
            entry(),
            st::u64_word(PAID),
        ];
        words[2..8].copy_from_slice(&at);
        let s = Stmt::Disclose(Disclose {
            form,
            words,
            pk: &keys[who].pk[..],
            u: &e.u[..],
            v,
        });
        // the split id serves the one kind
        let stmt = s.encode().ok()?;
        let proof = pqz_ffi::prove(form.op(), &stmt, &wit, &[7; 32]).ok()?;
        Some((stmt, proof))
    });
    // the same two keys on a record with their opening KEM keys
    let records = if opening {
        spends().opened
    } else {
        spends().plain.map(|r| PqzPoolKeyRecord { scope: 3, ..r })
    };
    Paid {
        p,
        opening,
        keys,
        records,
        blob: [&[0][..], &b].concat(),
        word,
        kinds: kinds.to_vec(),
    }
}
fn disclosures() -> Paid {
    payout(false, true)
}
impl Paid {
    fn auditor(&self) -> Word {
        ua_of(&self.p.other)
    }
    /// The request of `kind` in `role`, its subject that role's party (the sender's: the receiver, who may claim it).
    fn ask(&self, kind: u8, role: u8) -> (Value, PqzPoolVerifyOf<'_>) {
        let who = usize::from(kind == 2);
        let made = self.kinds.get(usize::from(kind)).and_then(Option::as_ref);
        let (stmt, proof) = made.or(self.kinds[0].as_ref()).unwrap();
        let subject = [ua_of(&self.p.to), self.auditor()][usize::from(role == 3)];
        let args = json!({"entryRef": hx(&entry()), "leg": "0", "amount": PAID.to_string(), "kind": kind,
            "keyVersion": "3", "subjectRole": role, "senderCounter": "0"});
        let mut mode = mode_word(1, true);
        mode[7] = 1; // pqzOwnKey
        mode[6] = self.opening.into(); // pqzOpening
        let of = PqzPoolVerifyOf::Disclose(PqzPoolPayoutWords {
            psid: if self.opening {
                st::PQZL_SPLIT_ID
            } else {
                st::PQZL_ID
            },
            registry: REG,
            nullifier_key: nf_key(&NF),
            spend_slot: pool_record_slot(&nf_key(&NF), 129),
            spend_word: self.word,
            code: &self.blob,
            auditor: PqzPoolLinkAuditor {
                mode,
                ua_slot: slot(7),
                ua: self.auditor(),
            },
            key: reader(
                [ua_of(&self.p.to), self.auditor()][who],
                &self.keys[who].pk[..],
                self.opening.then(|| &spends().open[who][..]),
                &self.records[who],
            ),
        });
        (
            request("verifyTransferAmount", args, stmt, proof, subject),
            of,
        )
    }
    fn signer(&self, role: u8) -> &UaKey {
        if role == 3 {
            &self.p.other
        } else {
            &self.p.to
        }
    }
    fn signed(&self, kind: u8, role: u8) -> bool {
        let (q, of) = self.ask(kind, role);
        let by = self.signer(role);
        match ask(&spends().t, &q, &of, &VERIFIER, &shown(&q), by) {
            Ok(s) => {
                assert!(by_key(by, &s, &signed_digest(&q)));
                true
            }
            Err(e) => {
                assert_eq!(e, Error::Argument, "kind {kind} role {role}");
                no("again", &q, &of, by);
                false
            }
        }
    }
}

#[test]
fn disclose_signed_by_the_receiver_and_by_an_auditor_with_copies() {
    let d = disclosures();
    assert!(d.signed(1, 2), "the receiver");
    assert!(d.signed(2, 3), "the auditor");
    // the amount is shown to go in clear
    let (q, of) = d.ask(1, 2);
    let t = PqzPoolVerifyShown {
        amount_in_clear: false,
        ..shown(&q)
    };
    refused(
        "not shown",
        (&q, &of),
        &VERIFIER,
        &t,
        &d.p.to,
        Error::PolicyRefused,
    );
    // without the copies the receiver alone
    assert!(payout(false, false).signed(1, 2), "no auditor's copy");
}

/// R2-3 (VS-0003): per opening mode every pair of role and kind; a pool payout has no role 1.
#[test]
fn disclose_role_kind_matrix() {
    for (opening, yes) in [(false, [(1, 2), (2, 3)]), (true, [(0, 2), (0, 3)])] {
        let d = payout(opening, true);
        let made: Vec<bool> = d.kinds.iter().map(Option::is_some).collect();
        assert_eq!(
            made,
            [true, !opening, !opening],
            "each kind the token serves is proved"
        );
        for kind in 0..=3 {
            for role in 0..=4 {
                assert_eq!(
                    d.signed(kind, role),
                    yes.contains(&(kind, role)),
                    "opening {opening}: kind {kind}, role {role}"
                );
            }
        }
    }
}

#[test]
fn disclose_refused_for_sender_role_relayer_and_auditor_without_copy() {
    let d = disclosures();
    let (q, of) = d.ask(1, 1);
    no("the sender's role", &q, &of, &d.p.to);
    let (mut q, of) = d.ask(1, 2);
    q["op"]["args"]["senderCounter"] = "1".into();
    no("a sender's counter", &q, &of, &d.p.to);
    let (q, of) = d.ask(1, 2);
    let relayer = merge(q.clone(), json!({"subject": hx(&d.p.relayer_id())}));
    no("a relayer", &relayer, &of, &d.p.eoa);
    let auditor = merge(q.clone(), json!({"subject": hx(&d.auditor())}));
    no(
        "the auditor under the receiver's role",
        &auditor,
        &of,
        &d.p.other,
    );
    for opening in [false, true] {
        let d = payout(opening, false);
        let (q, of) = d.ask(if opening { 0 } else { 2 }, 3);
        no("an auditor without the copy", &q, &of, &d.p.other);
    }
}

/// The receiver is the blob's and the auditor its epoch's record's: a word replaced, the party the caller means signs nothing.
#[test]
fn disclose_subject_read_from_the_blob_and_the_auditor_record() {
    let d = disclosures();
    let at = d.blob.len() - (33 + 16 + 65) - pack(&[0; st::V_BYTES]).len() - 32;
    assert_eq!(d.blob[at..at + 32], ua_of(&d.p.to), "the receiver's slot");
    let with = |kind, role, f: &dyn Fn(&mut PqzPoolPayoutWords)| {
        let (q, mut of) = d.ask(kind, role);
        if let PqzPoolVerifyOf::Disclose(w) = &mut of {
            f(w);
        }
        no("a word replaced", &q, &of, d.signer(role));
    };
    let mut blob = d.blob.clone();
    blob[at] ^= 1;
    let blob: &'static [u8] = Vec::leak(blob);
    with(1, 2, &|w| w.code = blob);
    // PFS-0003: a blob without its origin, with another spend's, or read beside another spend's key
    let n = d.blob.len();
    let bare: &'static [u8] = Vec::leak([&d.blob[..n - 66], &d.blob[n - 1..]].concat());
    with(1, 2, &|w| w.code = bare);
    let mut other = d.blob.clone();
    other[n - 3] ^= 1; // the last word of the nullifier
    let other: &'static [u8] = Vec::leak(other);
    with(1, 2, &|w| w.code = other);
    with(1, 2, &|w| {
        w.nullifier_key = [0x4E; 32];
        w.spend_slot = pool_record_slot(&[0x4E; 32], 129);
    });
    with(2, 3, &|w| w.auditor.ua[0] ^= 1);
    with(2, 3, &|w| w.auditor.ua_slot[0] ^= 1);
    // the epoch of the payout is a past one's: the current auditor is not its
    with(2, 3, &|w| {
        w.auditor.mode = {
            let mut m = mode_word(2, true);
            m[7] = 1;
            m
        }
    });
    with(1, 2, &|w| w.spend_slot[0] ^= 1);
    with(1, 2, &|w| w.nullifier_key[0] ^= 1);
    // CTR-PQZ-0082: `pqzProofCarry` past `HASH`, and `HASH` on a `PRECOMPILE` token; a `HASH` token's payout is disclosed
    with(1, 2, &|w| w.auditor.mode[0] = 2);
    with(1, 2, &|w| (w.auditor.mode[0], w.auditor.mode[9]) = (1, 0));
    let (q, mut of) = d.ask(1, 2);
    if let PqzPoolVerifyOf::Disclose(w) = &mut of {
        w.auditor.mode[0] = 1;
    }
    assert!(
        ask(&spends().t, &q, &of, &VERIFIER, &shown(&q), &d.p.to).is_ok(),
        "a HASH token"
    );
    // the registry is no subject: a word of the statement
    let (q, mut of) = d.ask(1, 2);
    if let PqzPoolVerifyOf::Disclose(w) = &mut of {
        w.registry[0] ^= 1;
    }
    differs("another registry", &q, &of, &d.p.to);
    // the token's proof system is not the one its openings need
    let o = payout(true, true);
    let (q, mut of) = o.ask(0, 2);
    if let PqzPoolVerifyOf::Disclose(w) = &mut of {
        w.psid = st::PQZL_ID;
    }
    let t = shown(&q);
    let e = Error::PqzSetMismatch;
    refused("another psid", (&q, &of), &VERIFIER, &t, &o.p.to, e);
    assert!(
        d.signed(1, 2) && d.signed(2, 3),
        "control: the landed words"
    );
}

/// SAU-0073: the seven entries with a second auditor as the verifier service reads and writes them (`verdict_wire.json`): one id and one ABI
/// form on both sides; each view and direct call by the selector of the token's ABI, and a pool entry's job the same call.
#[test]
fn requests_with_a_second_auditor_are_the_services() {
    /// the entry, its own selector, its statement view's
    const CALLS: [(&str, &str, &str); 6] = [
        (
            "mtxConfidentialTransferSecondAuditor",
            "0xeaa3c49a",
            "0x8271bdee",
        ),
        (
            "mtxConfidentialPayWithTaxSecondAuditor",
            "0x33142c8d",
            "0xbb62bb38",
        ),
        (
            "mtxPoolWithdrawStepASecondAuditor",
            "0x97f0220e",
            "0x8c638e86",
        ),
        (
            "mtxPoolWithdrawStepBSecondAuditor",
            "0x1024bb53",
            "0xecfb4b19",
        ),
        (
            "mtxPoolWithdrawHiddenSecondAuditor",
            "0xb7a97217",
            "0x6b61cf7b",
        ),
        ("mtxPoolPayWithTaxSecondAuditor", "0x553f82c0", "0xb29794d0"),
    ];
    let p = "/../../smartcontracts/vectors/pqz/verdict_wire.json";
    let f = std::fs::read_to_string(format!("{}{p}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let f: Value = serde_json::from_str(&f).unwrap();
    let verdict = &rows()["verifyVerdict"];
    let (mut n, mut calls) = (0, 0);
    for r in list(&f["lean"], "requests") {
        let (q, id) = (&r["body"], arr::<32>(&r["requestId"]));
        let entry = q["op"]["entry"].as_str().unwrap();
        if !entry.ends_with("SecondAuditor") {
            continue;
        }
        n += 1;
        assert_eq!(pqz_request_id(q), Ok(id), "{entry}");
        assert_eq!(pqz_request_abi(q), Ok(h(&r["abi"])), "{entry}");
        let debit = entry.starts_with("mtxConfidential");
        // it names nothing beside its own struct, the token's auditor in it
        for (k, v) in auditor() {
            let mut x = q.clone();
            x["op"][k] = v;
            assert_eq!(pqz_request_id(&x), Err(Error::Argument), "{entry}: {k}");
        }
        if debit {
            let mut x = q.clone();
            x["op"]["args"]["a"]["auditorCheck"] = json!(3);
            assert_eq!(pqz_request_id(&x), Err(Error::Argument), "{entry}: above 2");
            x["op"]["args"]["a"] = json!({});
            assert_eq!(pqz_request_id(&x), Err(Error::Argument), "{entry}: no a");
        }
        let Some((_, own, view)) = CALLS.iter().find(|c| c.0 == entry) else {
            assert_eq!(entry, "verifyTransferAmountSecondAuditor");
            assert_eq!(pqz_statement_calldata(&q["op"]), Err(Error::Argument));
            assert_eq!(pqz_direct_calldata(q, verdict), Err(Error::Argument));
            continue;
        };
        calls += 1;
        let call = pqz_statement_calldata(&q["op"]).unwrap();
        assert_eq!(hx(&call[..4]), *view, "{entry}");
        let mut direct = q.clone();
        if debit {
            assert_eq!(pqz_direct_calldata(q, verdict), Err(Error::Argument));
            direct["op"]["binding"] = json!(hx(&[0; 32]));
        }
        let call = pqz_direct_calldata(&direct, verdict).unwrap();
        assert_eq!(hx(&call[..4]), *own, "{entry}");
        if !debit {
            let mut args = q["op"]["args"].clone();
            (args["proof"], args["pqzVerdict"]) = (q["proof"].clone(), verdict.clone());
            let name = entry.replace("mtxPool", "PqzPool");
            let job = unsigned_entry(&name, &TOKEN, &args).unwrap();
            assert_eq!(job.calldata, call, "{entry}");
        }
    }
    assert_eq!((n, calls), (7, 6));
}
