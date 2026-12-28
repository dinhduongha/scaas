// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 35 (PQP-0119's "the SDK" readers; RFP-0004): each list of `smartcontracts/vectors/pqz-pool/<set>/` of the
//! build's set that names the SDK, through the call its product path takes into `scaas-ua`, never a second implementation. Each
//! list's count is asserted, and a refused row answers its own code. Read elsewhere: the verifier rows' wire and store forms
//! (`carrier_tests`, `verifier_tests`), the registration calldata, one list for both families (`pool_rows_tests`). UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::door::{free, Handle, W};
use super::fixture::{arr, vectors, view, wallet, watched, CHAIN, SET, TOKEN};
use super::gas::{Entry, Modes};
use super::handoff::STATEMENT_MAX;
use super::pages::El;
use super::{asp, price, viewkey};
use crate::text::{hex, unhex};
use crate::SdkError;
use scaas_ua::facade::pqz_ffi::stmt::pool::{PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2};
use scaas_ua::facade::pqz_pool::{vectors_pqz_pool_call, PqzPoolHandles, PqzPoolSpend};
use serde_json::{json, Value};

fn rows(f: &str) -> Value {
    vectors(&format!("pqz-pool/{SET}/{f}.json"))
}
fn list<'a>(v: &'a Value, k: &str) -> &'a Vec<Value> {
    v[k].as_array().unwrap()
}
fn ask(cmd: &str, body: Value) -> Result<Value, SdkError> {
    free(cmd, &body, &PqzPoolHandles::default())
}
/// What a call answered, as a row states it: its code, or `accept`.
fn code<T>(r: &Result<T, SdkError>) -> &str {
    r.as_ref().map_or_else(|e| e.code(), |_| "accept")
}
fn want(r: &Value) -> &str {
    r["error"].as_str().unwrap_or("accept")
}
/// A whole number, written as one or as its decimal digits.
fn dec(v: &Value) -> String {
    v.as_str().map_or_else(|| v.to_string(), Into::into)
}
/// A pool element's eight words.
fn el(v: &Value) -> El {
    let w = |x: &Value| dec(x).parse::<u64>().unwrap().to_be_bytes();
    let b: Vec<u8> = v.as_array().unwrap().iter().flat_map(w).collect();
    El::from_slice(&b)
}
fn hx(v: &Value) -> Value {
    hex(el(v).as_slice()).into()
}
/// The token at `chain_uid` and `token` under the row's matrix.
fn token(chain_uid: &Value, token: &Value, matrix: &Value) -> Value {
    let p2 = matrix == "p2";
    assert!(p2 || matrix == "mds");
    let psid = if p2 {
        PQZH_POOL_ID_P2
    } else {
        PQZH_POOL_ID_MDS
    };
    json!({"chainUid": chain_uid, "token": token, "set": SET, "hashMatrix": u8::from(p2), "poolPsid": hex(&psid)})
}
const MATRICES: [&str; 2] = ["mds", "p2"];

/// The hash through the tree calls: the note tree after each leaf, a deposit's label, the association tree in one call and over two,
/// an ASP's list as its caller hands it.
#[test]
fn rows_trees() {
    let v = rows("trees");
    let of = |r: &Value| token(&v["chainUid"], &v["token"], &r["matrix"]);
    for m in MATRICES {
        let t = &rows(&format!("hash-{m}"))["tree"];
        let r = json!({"matrix": m});
        let leaves: Vec<Value> = list(t, "leaves").iter().map(hx).collect();
        for (n, root) in list(t, "roots").iter().enumerate() {
            let a = ask(
                "poolLeafTree",
                json!({"token": of(&r), "pages": [&leaves[..n]]}),
            )
            .unwrap();
            assert_eq!(a["root"], hx(root), "{m} {n}");
        }
        assert_eq!((leaves.len(), list(t, "roots").len()), (5, 6));
    }
    let labels = rows("derive");
    for r in list(&labels, "labels") {
        let t = token(&r["chainUid"], &r["token"], &r["matrix"]);
        let l = asp::label(&t, r["depositNo"].as_u64().unwrap()).unwrap();
        assert_eq!(l, el(&r["label"]));
    }
    for r in list(&v, "association") {
        let after = &r["after"];
        let mut all: Vec<Value> = [r, after]
            .iter()
            .flat_map(|x| list(x, "deposits"))
            .cloned()
            .collect();
        // the completion log's entries, each with its record's flag as read
        let run = |of_row: &Value, all: &[Value], from: Option<&Value>| {
            let one = |n: &Value| {
                let excluded = &all[n.as_u64().unwrap() as usize]["excluded"];
                json!({"depositNo": n, "excluded": excluded})
            };
            let done: Vec<Value> = list(of_row, "completions").iter().map(one).collect();
            let mut b = json!({"token": of(r), "step": r["step"], "pages": [of_row["deposits"]], "completions": done});
            if let Some(from) = from {
                b["from"] = from.clone();
            }
            let a = ask("poolAssociationTree", b).unwrap();
            assert_eq!(
                a["root"],
                hx(&of_row["root"]),
                "{} {}",
                r["matrix"],
                r["step"]
            );
            a
        };
        run(r, &all, None);
        // the inserts after it follow the row's exclusion
        let x = r["exclusion"]["depositNo"].as_u64().unwrap() as usize;
        all[x]["excluded"] = true.into();
        let mut out = r.clone();
        out["root"] = r["exclusion"]["root"].clone();
        out["deposits"] = all[..list(r, "deposits").len()].into();
        let first = run(&out, &all, None);
        run(after, &all, Some(&first["state"]));
    }
    for r in list(&v, "asp") {
        let l = list(r, "list");
        let record = |x: &Value| {
            let at = x["position"].as_u64().unwrap() as u32;
            [&at.to_be_bytes()[..], el(&x["label"]).as_slice()].concat()
        };
        let bytes: Vec<u8> = l.iter().flat_map(record).collect();
        let name = &r["name"];
        let got = asp::parse(&of(r), &bytes, bytes.len() as u64);
        if l.is_empty() {
            // a list of no label tells the wallet nothing: the call's root alone is the row's
            assert!(got.is_none());
            let a = ask("poolAspTree", json!({"token": of(r), "list": []})).unwrap();
            assert_eq!(a["root"], hx(&r["root"]), "{name}");
            continue;
        }
        let root = got.map(|l| l.root);
        assert_eq!(root, r.get("root").map(el), "{name}");
        assert_eq!(root.is_some(), want(r) == "accept", "{name}");
    }
    let n = |k| list(&v, k).len();
    assert_eq!(
        (n("association"), n("asp"), list(&labels, "labels").len()),
        (4, 12, 6)
    );
}

/// The addresses of `seeds.json`: the spend handle's and both view handles', at every version, index and matrix.
#[test]
fn rows_seeds() {
    let v = rows("seeds");
    let mut n = 0;
    for u in list(&v, "ua") {
        let w = wallet("pq_kat");
        let mut handles = vec![Handle::Spend(w.pqz_pool_spend(arr(&u["ua"])).unwrap())];
        if arr::<32>(&u["ua"]) == watched().0 {
            let l = ["full/default", "shared/default"];
            handles.extend(l.map(|name| view(name, &watched().1).0));
        }
        for i in list(&u["addresses"], "instances") {
            let t = token(&hex(&CHAIN).into(), &hex(&TOKEN).into(), &i["matrix"]);
            for a in list(i, "a") {
                for (k, want) in (1..).zip(list(a, "a")) {
                    for h in &handles {
                        let b = json!({"token": t, "version": a["version"], "k": k});
                        let got = h.call("poolAddress", &b, &PqzPoolHandles::default());
                        assert_eq!(got.unwrap()["address"], hx(want));
                        n += 1;
                    }
                }
            }
        }
    }
    // two UAs x two matrices x two versions x two indices, the watched UA's by three handles
    assert_eq!(n, 8 + 3 * 8);
}

/// Every struct of the pool, a custody record and a verifier request: its digest, and what a UA key signs of it.
#[test]
fn rows_typed() {
    let (t, g, s) = (rows("typed"), rows("auth"), rows("typed-signer"));
    let mut n = 0;
    for r in [
        list(&t, "signed"),
        list(&g, "signed"),
        list(&s, "poolSigned"),
    ]
    .into_iter()
    .flatten()
    {
        let m = r.get("message").unwrap_or(&r["value"]);
        let q = json!({"struct": r["struct"], "domain": r["domain"], "message": m});
        assert_eq!(
            ask("poolTypedData", q).unwrap()["digest"],
            r["digest"],
            "{}",
            r["struct"]
        );
        n += 1;
    }
    assert_eq!(n, 4 + 1 + 3);
    for r in list(&s, "custody") {
        let o = ask("poolTypedCustody", r["value"].clone()).unwrap();
        assert_eq!(
            (&o["digest"], &o["structHash"]),
            (&r["digest"], &r["hashStruct"]),
            "{}",
            r["name"]
        );
    }
    let ids = list(&s, "verifyRequests");
    let typed = |r: &Value, class: &Value, id: &Value| {
        ask(
            "poolTypedVerifyRequest",
            json!({"domain": r["domain"], "class": class, "requestId": id, "request": r["request"]}),
        )
    };
    for r in ids {
        let o = ask("poolRequestId", json!({"request": r["request"]})).unwrap();
        assert_eq!(o["requestId"], r["requestId"], "{}", r["name"]);
        assert_eq!(
            typed(r, &r["class"], &r["requestId"]).unwrap()["digest"],
            r["digest"],
            "{}",
            r["name"]
        );
    }
    for r in list(&s, "verifyRefusals") {
        let of = ids.iter().find(|x| x["name"] == r["of"]).unwrap();
        assert_eq!(
            code(&typed(of, &r["class"], &r["requestId"])),
            want(r),
            "{}",
            r["name"]
        );
    }
    let n = |k| list(&s, k).len();
    assert_eq!((n("custody"), ids.len(), n("verifyRefusals")), (14, 9, 3));
}

/// The bytes an ASP publishes of a root's list (PQP-0038), through the reader a handed list and a kept one take: the root of every
/// list, whatever its records' order, and each refused form as `AspListRefused`.
#[test]
fn rows_asp_file() {
    let v = rows("trees");
    let all = list(&v, "aspFile");
    for r in all {
        let t = token(&v["chainUid"], &v["token"], &r["matrix"]);
        let b = unhex(r["bytes"].as_str().unwrap()).unwrap();
        let got = asp::parse(&t, &b, b.len() as u64);
        let root = got.as_ref().map(|l| l.root);
        let code = got.map_or("AspListRefused", |_| "accept");
        assert_eq!(code, want(r), "{} {}", r["matrix"], r["name"]);
        assert_eq!(root, r.get("root").map(el), "{}", r["name"]);
    }
    let root = |n: &str| {
        let r = all.iter().find(|r| r["name"] == n);
        &r.unwrap()["root"]
    };
    assert_eq!(root("ascending"), root("another-order"));
    assert_eq!(all.len(), 2 * 6);
}

/// A payment request, the payer's resend and a view key in their wire forms, each malformed one with its code.
#[test]
fn rows_wire() {
    let v = rows("requests");
    for r in list(&v, "requests") {
        let got = ask(
            "poolRequestRead",
            json!({"request": r["fields"], "origin": r["origin"]}),
        );
        assert_eq!(code(&got), want(r), "{}", r["name"]);
        if let Ok(o) = got {
            assert_eq!(
                (dec(&o["kemVersion"]), &o["k"]),
                (dec(&r["kemVersion"]), &r["k"]),
                "{}",
                r["name"]
            );
        }
    }
    for r in list(&v, "resends") {
        let got = ask("poolResendRead", json!({"resend": r["fields"]}));
        assert_eq!(code(&got), want(r), "{}", r["name"]);
        if let Ok(o) = got {
            assert_eq!(
                (dec(&o["depositNo"]), &o["leafIndex"]),
                (dec(&r["depositNo"]), &r["leafIndex"]),
                "{}",
                r["name"]
            );
        }
    }
    let k = vectors("pqz-pool/viewkeys.json");
    let import = |r: &Value, ua: &W| {
        let b = unhex(r["bytes"].as_str().unwrap()).unwrap();
        viewkey::import(wallet("pq_kat"), &b, ua, &CHAIN, &watched().1, true)
    };
    for r in list(&k, "viewKeyMalformed") {
        assert_eq!(code(&import(r, &arr(&r["ua"]))), want(r), "{}", r["name"]);
    }
    for r in list(&k, "viewKeys") {
        let (_, _, shown) = import(r, &watched().0).unwrap();
        assert_eq!(shown.check, r["check"].as_str().unwrap(), "{}", r["name"]);
    }
    let n = |v: &Value, k| list(v, k).len();
    assert_eq!((n(&v, "requests"), n(&v, "resends")), (57, 19));
    assert_eq!((n(&k, "viewKeyMalformed"), n(&k, "viewKeys")), (32, 6));
}

/// A delivery and a creator's memo, sealed and opened through `scaas-ua`'s test door: the randomness of a row is no input of a
/// product call.
#[test]
fn rows_delivery() {
    let v = rows("delivery");
    let w = wallet("pq_kat");
    let h = |k: &str| w.pqz_pool_spend(arr(&v[k])).unwrap();
    let (payee, payer) = (h("payee"), h("payer"));
    let call = |h: &PqzPoolSpend, cmd: &str, r: &Value| -> Result<Value, SdkError> {
        let b = json!({"row": r}).to_string();
        let a = vectors_pqz_pool_call(Some(w), Some(h), cmd, b.as_bytes())?;
        super::door::answer(&a)
    };
    for r in list(&v, "deliveries") {
        let got = call(&payee, "open", r);
        assert_eq!(code(&got), want(r), "{}", r["name"]);
        if let Ok(o) = got {
            assert_eq!(
                (&o["v"], &o["k"]),
                (&r["opened"]["v"], &r["opened"]["k"]),
                "{}",
                r["name"]
            );
            let s = call(&payer, "seal", r).unwrap();
            for k in ["kemCt", "sealedNote", "creatorMemo"] {
                assert_eq!(s[k], r[k], "{} {k}", r["name"]);
            }
        }
    }
    for r in list(&v, "memos") {
        let got = call(&payer, "memoOpen", r);
        assert_eq!(code(&got), want(r), "{}", r["name"]);
        if let Ok(o) = got {
            assert_eq!(o["a"], r["opened"]["a"], "{}", r["name"]);
        }
    }
    assert_eq!(
        (list(&v, "deliveries").len(), list(&v, "memos").len()),
        (20, 13)
    );
}

/// The longest proof of every relation, flag and matrix a price or a handed proof is held to, and the statements and proofs as made:
/// none is over the bound its hand-over is held to. A taxed payout's are route E's; that a proof verifies is `scaas-ua`'s to say.
#[test]
fn rows_max_proof_len_and_stmts() {
    for f in ["max-proof-len", "stmts"] {
        let v = rows(f);
        let (mut read, mut taxed) = (0, 0);
        for r in list(&v, "rows") {
            let (relation, flags) = (
                r["relation"].as_str().unwrap(),
                r["flags"].as_str().unwrap(),
            );
            let on = |f: &str| flags.contains(&format!("{f}1"));
            let m = Modes {
                association: on("A"),
                creator: on("C"),
                link: on("L"),
                audited: on("U"),
                poseidon2: r["matrix"] == "p2",
                ..Modes::default()
            };
            let delivery = Some(false);
            let e = match relation {
                "NOTE-IN" => Entry::DepositComplete,
                "WITHDRAW" => Entry::Withdraw { delivery },
                "WITHDRAW-COMMIT" => Entry::StepA { delivery },
                "WITHDRAW-HIDDEN" => Entry::WithdrawHidden { delivery },
                "NOTE-OUT" => Entry::StepB,
                "LINK" => Entry::Link,
                "RAGEQUIT-PUB" => Entry::Ragequit { hidden: false },
                "RAGEQUIT-HID" => Entry::Ragequit { hidden: true },
                t if t.starts_with("NOTE-OUT-TAX") => {
                    taxed += 1;
                    continue;
                }
                t => panic!("a relation of an unknown name: {t}"),
            };
            let max = price::max_proof(e, &m).map(|n| n as u64);
            assert_eq!(max, r["maxProofLen"].as_u64(), "{f} {relation} {flags}");
            if f == "stmts" {
                let n = |k: &str| r[k].as_u64().unwrap();
                assert!(
                    max.is_some_and(|m| n("proofLen") <= m),
                    "{relation} {flags}"
                );
                assert!(n("stmtLen") <= STATEMENT_MAX as u64, "{relation} {flags}");
            }
            read += 1;
        }
        let tax = if SET == "n2048-kmax1024" { 10 } else { 12 };
        assert_eq!((read, taxed), (62, tax), "{f}");
    }
}

/// The registry's two payment records, of both families.
#[test]
fn rows_payment_records() {
    let v = vectors("ua/payment_request.json");
    for r in list(&v, "rows") {
        let o = ask("poolPaymentRequestRecord", json!({"record": r["record"]})).unwrap();
        assert_eq!((&o["hash"], &o["digest"]), (&r["hashStruct"], &r["digest"]));
    }
    for r in list(&v, "kemRecords") {
        let o = ask("poolPaymentKemRecord", json!({"record": r["record"]})).unwrap();
        assert_eq!(o["digest"], r["digest"]);
    }
    assert_eq!(
        (list(&v, "rows").len(), list(&v, "kemRecords").len()),
        (4, 2)
    );
}
