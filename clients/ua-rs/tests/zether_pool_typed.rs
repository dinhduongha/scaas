// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 4 (ZAP-0074, ZAP-0076; anonymity contract spec §5, ZAP-0085, ZAP-0053's custody attestation): the
//! pool struct builders against `smartcontracts/vectors/zether-pool/typed.json` (clientkeys
//! `scripts/zether-pool-typed-vectors.mjs`) and the exclusion row of `typed/typed_ops.json` (CTR-GOV-0034). The inputs are
//! rebuilt from the generator's word stream (`keccak256(tag)`), as named fields. UNAUDITED.
use scaas_ua::facade::zether_pool::tree::Word;
use scaas_ua::facade::zether_pool::typed::{
    asp_root, ctx_of, custody_deposit, deposit_hidden, deposit_public, exclude, ragequit,
    type_string, withdraw, withdraw_hidden, PayeeTerms, PoolDomain, PoolTyped,
};
use scaas_ua::wallet::Error;
use serde_json::{json, Value};

fn load(f: &str) -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/{f}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn b32(v: &Value) -> [u8; 32] {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x"))
        .unwrap()
        .try_into()
        .unwrap()
}

// --- the generator's stream ---

fn w(tag: &str) -> String {
    hx(&scaas_ua::keccak256(tag.as_bytes()))
}

fn bytes(tag: &str, n: usize) -> String {
    let mut out = vec![];
    for j in 0.. {
        if out.len() >= n {
            break;
        }
        out.extend(scaas_ua::keccak256(format!("{tag}/{j}").as_bytes()));
    }
    hx(&out[..n])
}

fn g1(tag: &str) -> Value {
    json!({"x0": w(&format!("{tag}.x0")), "x1": w(&format!("{tag}.x1")), "y0": w(&format!("{tag}.y0")), "y1": w(&format!("{tag}.y1"))})
}

fn o() -> Value {
    let z = hx(&[0; 32]);
    json!({"x0": z, "x1": z, "y0": z, "y1": z})
}

fn scalar(tag: &str) -> String {
    hx(&ctx_of(&scaas_ua::keccak256(tag.as_bytes())))
}

fn pok(tag: &str) -> Value {
    json!({"a": g1(&format!("{tag}.a")), "zV": scalar(&format!("{tag}.zV")), "zR0": scalar(&format!("{tag}.zR0")), "zR1": scalar(&format!("{tag}.zR1"))})
}

fn delivery(populated: bool) -> Value {
    if populated {
        json!({"kemScheme": 1, "kemCt": bytes("kemCt", 1600), "sealedNote": bytes("sealedNote", 93), "creatorMemo": bytes("memo", 49)})
    } else {
        json!({"kemScheme": 0, "kemCt": "0x", "sealedNote": "0x", "creatorMemo": "0x"})
    }
}

fn link(on: bool) -> Value {
    if on {
        json!({"cA": g1("link.cA"), "dA": g1("link.dA"), "cCp": g1("link.cCp"), "a1": g1("link.a1"), "a2": g1("link.a2"),
            "a3": g1("link.a3"), "zL": scalar("link.zL"), "zT": scalar("link.zT"), "zR0": scalar("link.zR0"),
            "zR1": scalar("link.zR1"), "pok": pok("link.pok")})
    } else {
        json!({"cA": o(), "dA": o(), "cCp": o(), "a1": o(), "a2": o(), "a3": o(), "zL": "0", "zT": "0", "zR0": "0",
            "zR1": "0", "pok": {"a": o(), "zV": "0", "zR0": "0", "zR1": "0"}})
    }
}

fn deposit_hidden_in(populated: bool) -> Value {
    let t = json!({"accSeq": 7, "sendCounter": 3, "validUntilBlock": "1000000", "salt": bytes("t.salt", 16),
        "beneficiaryUA": w("t.beneficiaryUA"), "decoyFee": "0", "yFrom": g1("t.yFrom"), "dOut": g1("t.dOut"),
        "cDeb": g1("t.cDeb"), "legs": [{"yTo": g1("hPool"), "cOut": g1("t.cOut"), "cAud": g1("t.cAud"), "dAud": g1("t.dAud")}],
        "sealedMemo": bytes("t.sealedMemo", 77)});
    let sigma = json!({"cCp": g1("sigma.cCp"), "a1": g1("sigma.a1"), "a2": g1("sigma.a2"), "zV": scalar("sigma.zV"),
        "zS": scalar("sigma.zS"), "zR0": scalar("sigma.zR0"), "zR1": scalar("sigma.zR1"), "pok": pok("sigma.pok")});
    json!({"depositor": w("depositor"), "transfer": t, "leaf": w("leaf"), "label": w("label"), "delivery": delivery(populated),
        "validUntilBlock": 999000, "transferProof": bytes("transferProof", 1312), "sigma": sigma,
        "depositProof": bytes("depositProof", 384)})
}

fn deposit_public_in() -> Value {
    json!({"depositor": w("pub.depositor"), "denomination": 1000000, "rightPair": w("pub.rightPair"),
        "salt": bytes("pub.salt", 16), "nonce": 4, "delivery": delivery(true), "validUntilBlock": 998000})
}

fn withdraw_in(leg: u8, on: bool, populated: bool) -> Value {
    let x = json!({"root": w("w.root"), "aspRoot": w("w.aspRoot"), "nullifier": w("w.nullifier"),
        "changeLeaf": w("w.changeLeaf"), "leg": leg, "recipient": w("w.recipient"), "amount": 250000,
        "relayer": w("w.relayer"), "fee": 1500, "validUntilBlock": 997000});
    json!({"w": x, "delivery": delivery(populated), "link": link(on), "linkOn": on})
}

fn withdraw_hidden_in(on: bool, populated: bool) -> Value {
    let x = json!({"root": w("wh.root"), "aspRoot": w("wh.aspRoot"), "nullifier": w("wh.nullifier"),
        "changeLeaf": w("wh.changeLeaf"), "recipient": w("wh.recipient"), "wMemo": w("wh.wMemo"),
        "relayer": w("wh.relayer"), "fee": 900, "validUntilBlock": 996000});
    let credit = json!({"cW": g1("c.cW"), "dW": g1("c.dW"), "cWa": if on { g1("c.cWa") } else { o() },
        "dWa": if on { g1("c.dWa") } else { o() }, "cCpW": g1("c.cCpW")});
    json!({"w": x, "credit": credit, "delivery": delivery(populated), "link": link(on), "linkOn": on})
}

fn ragequit_in() -> Value {
    json!({"label": w("rq.label"), "leafIndex": 41, "amount": 500000, "nullifier": w("rq.nullifier"),
        "validUntilBlock": 995000, "proof": bytes("rq.proof", 512)})
}

fn asp_root_in() -> Value {
    json!({"root": w("asp.root"), "seq": 12, "validUntilBlock": 994000})
}

fn domain(t: &Value) -> PoolDomain {
    let d = &t["domain"];
    PoolDomain {
        contract: hex::decode(
            d["verifyingContract"]
                .as_str()
                .unwrap()
                .trim_start_matches("0x"),
        )
        .unwrap()
        .try_into()
        .unwrap(),
        chain_id: d["chainId"].as_u64().unwrap(),
        chain_uid: b32(&d["salt"]),
    }
}

/// The row's input and its builder's output, by the row's name.
fn build(name: &str, d: &PoolDomain) -> (Value, PoolTyped) {
    let f = match name {
        "depositHidden/delivery" => deposit_hidden_in(true),
        "depositHidden/self" => deposit_hidden_in(false),
        "depositPublic" => deposit_public_in(),
        "withdraw/public/link" => withdraw_in(1, true, true),
        "withdraw/zether/nolink" => withdraw_in(2, false, false),
        "withdrawHidden/link" => withdraw_hidden_in(true, true),
        "withdrawHidden/nolink" => withdraw_hidden_in(false, false),
        "ragequit" => ragequit_in(),
        "aspRoot" => asp_root_in(),
        _ => panic!("a row this test does not know: {name}"),
    };
    let out = match name.split('/').next().unwrap() {
        "depositHidden" => deposit_hidden(d, &f),
        "depositPublic" => deposit_public(d, &f),
        "withdraw" => withdraw(d, &f),
        "withdrawHidden" => withdraw_hidden(d, &f),
        "ragequit" => ragequit(d, &f),
        _ => asp_root(d, &f),
    };
    (f.clone(), out.unwrap_or_else(|e| panic!("{name}: {e:?}")))
}

/// A word as a decimal string.
fn dec(x: &Word) -> String {
    let (mut x, mut digits) = (*x, vec![]);
    loop {
        let mut rem = 0u32;
        for b in x.iter_mut() {
            let cur = (rem << 8) | u32::from(*b);
            *b = (cur / 10) as u8;
            rem = cur % 10;
        }
        digits.push(char::from(b'0' + rem as u8));
        if x == [0; 32] {
            break;
        }
    }
    digits.iter().rev().collect()
}

/// Every `typed.json` struct's type string and typehash.
#[test]
fn pool_typehashes() {
    let t = load("zether-pool/typed.json");
    let structs = t["structs"].as_array().unwrap();
    assert_eq!(structs.len(), 10);
    for s in structs {
        let n = s["name"].as_str().unwrap();
        let ts = type_string(n).unwrap_or_else(|e| panic!("{n}: {e:?}"));
        assert_eq!(ts, s["typeString"].as_str().unwrap(), "{n}");
        assert_eq!(
            hx(&scaas_ua::keccak256(ts.as_bytes())),
            s["typehash"].as_str().unwrap(),
            "{n}"
        );
    }
    assert_eq!(
        type_string("UAZetherPoolExclude"),
        Err(Error::Argument),
        "not a pool struct of §5"
    );
}

/// Every row: the statement digest and `ctx` (a statement struct), the signed digest (a signed struct), and the
/// purpose `zether-pool` of a signed struct.
#[test]
fn pool_digest_rows() {
    let t = load("zether-pool/typed.json");
    let d = domain(&t);
    let zp = scaas_ua::purpose_tag("zether-pool").unwrap();
    let mut n = 0;
    for r in t["rows"].as_array().unwrap() {
        let name = r["name"].as_str().unwrap();
        let (_, out) = build(name, &d);
        match r.get("statementDigest") {
            Some(sd) => {
                let st = out.statement.as_ref().unwrap();
                assert_eq!(
                    hx(&st.digest().unwrap()),
                    sd.as_str().unwrap(),
                    "{name}: statement digest"
                );
                let ctx = out.ctx.unwrap();
                assert_eq!(dec(&ctx), r["ctx"].as_str().unwrap(), "{name}: ctx");
                assert_eq!(ctx, ctx_of(&st.digest().unwrap()));
            }
            None => assert!(
                out.statement.is_none() && out.ctx.is_none(),
                "{name}: no statement"
            ),
        }
        match r.get("signedDigest") {
            Some(sd) => {
                assert_eq!(
                    hx(&out.signed.as_ref().unwrap().digest().unwrap()),
                    sd.as_str().unwrap(),
                    "{name}: signed"
                );
                assert_eq!(out.purpose, Some(zp), "{name}: purpose");
            }
            None => assert!(
                out.signed.is_none() && out.purpose.is_none(),
                "{name}: unsigned"
            ),
        }
        n += 1;
    }
    assert_eq!(n, 9);
}

/// `ctx` is the digest reduced mod `r`: a digest at or above `r` (one row at least) is not its own `ctx`.
#[test]
fn pool_ctx_is_reduced() {
    let t = load("zether-pool/typed.json");
    let reduced = t["rows"].as_array().unwrap().iter().filter(|r| {
        r.get("statementDigest")
            .is_some_and(|sd| dec(&b32(sd)) != r["ctx"].as_str().unwrap())
    });
    assert!(reduced.count() > 0, "a row whose digest is >= r");
    let r: Word = hex::decode("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001")
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(ctx_of(&r), [0; 32]);
    assert_eq!(ctx_of(&[0xff; 32])[0], 0x18, "2^256 - 1 - 2r");
}

/// No builder takes a hash or `chainUid` from the caller: each input holds no `…Hash` field, and the same input with any
/// of the nested hashes (or `chainUid`) added is refused.
#[test]
fn no_caller_supplied_hash() {
    let t = load("zether-pool/typed.json");
    let d = domain(&t);
    let extra = [
        "deliveryHash",
        "sigmaHash",
        "creditHash",
        "auditorLinkHash",
        "transferProofHash",
        "depositProofHash",
        "proofHash",
        "chainUid",
    ];
    for r in t["rows"].as_array().unwrap() {
        let name = r["name"].as_str().unwrap();
        let (f, _) = build(name, &d);
        assert!(
            f.as_object().unwrap().keys().all(|k| !k.ends_with("Hash")),
            "{name}"
        );
        for k in extra {
            let mut g = f.clone();
            g[k] = json!(hx(&[1; 32]));
            let out = match name.split('/').next().unwrap() {
                "depositHidden" => deposit_hidden(&d, &g),
                "depositPublic" => deposit_public(&d, &g),
                "withdraw" => withdraw(&d, &g),
                "withdrawHidden" => withdraw_hidden(&d, &g),
                "ragequit" => ragequit(&d, &g),
                _ => asp_root(&d, &g),
            };
            assert_eq!(out.err(), Some(Error::Argument), "{name} + {k}");
            if f.get("w").is_some() {
                let mut g = f.clone();
                g["w"]["chainUid"] = json!(hx(&d.chain_uid));
                let out = if name.starts_with("withdrawHidden") {
                    withdraw_hidden(&d, &g)
                } else {
                    withdraw(&d, &g)
                };
                assert_eq!(out.err(), Some(Error::Argument), "{name}: w.chainUid");
            }
        }
    }
}

/// CTR-GOV-0034's exclusion row of `typed_ops.json`: the builder gives its digest, and with a non-zero relayer and fee
/// recipient that its `mode` leaves unbound the same digest (both 0 in the signed message, as the router hashes them).
#[test]
fn exclusion_relayed_digest() {
    let t = load("typed/typed_ops.json");
    let op = &t["ops"]["UAZetherPoolExclude"];
    let dm = &op["domains"]["gov_router"];
    let router: [u8; 20] = hex::decode(
        dm["domain"]["verifyingContract"]
            .as_str()
            .unwrap()
            .trim_start_matches("0x"),
    )
    .unwrap()
    .try_into()
    .unwrap();
    let chain_id: u64 = dm["domain"]["chainId"].as_str().unwrap().parse().unwrap();
    let uid = b32(&dm["domain"]["salt"]);
    let want = dm["digest"].as_str().unwrap();
    let built = exclude(&router, chain_id, &uid, &op["message"]).unwrap();
    assert_eq!(hx(&built.signed.as_ref().unwrap().digest().unwrap()), want);
    assert_eq!(
        built.purpose,
        Some(scaas_ua::purpose_tag("metatx").unwrap()),
        "the router's purpose"
    );
    assert_eq!(
        op["message"]["mode"], 0,
        "relayer and fee recipient unbound"
    );
    let mut m = op["message"].clone();
    m["relayer"] = json!("0x00000000000000000000000000000000000000aa");
    m["feeRecipient"] = json!("0x00000000000000000000000000000000000000bb");
    let relayed = exclude(&router, chain_id, &uid, &m).unwrap();
    let td = relayed.signed.unwrap();
    assert_eq!(
        hx(&td.digest().unwrap()),
        want,
        "an unbound relayer and fee recipient are 0 in the digest"
    );
    assert_eq!(
        td.to_value()["message"]["relayer"],
        "0x0000000000000000000000000000000000000000"
    );
}

/// ZAP-0053's custody attestation, role 1: the typehash and both digests of `typed.json`'s custody list, under the
/// registry's portable domain (a native member's typed digest, a UA member's `uaMessage` under `PURPOSE_ZETHER_POOL`),
/// `recordDigest` the public deposit's signed digest built here; a struct other than a deposit is refused.
#[test]
fn custody_role1_rows() {
    let t = load("zether-pool/typed.json");
    let c = &t["custody"];
    let ts = type_string("ZetherPoolCustody").unwrap();
    assert_eq!(ts, c["typeString"].as_str().unwrap());
    assert_eq!(
        hx(&scaas_ua::keccak256(ts.as_bytes())),
        c["typehash"].as_str().unwrap()
    );
    let d = domain(&t);
    let dep = deposit_public(&d, &deposit_public_in())
        .unwrap()
        .signed
        .unwrap();
    let zp = scaas_ua::purpose_tag("zether-pool").unwrap();
    let rows: Vec<&Value> = c["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["message"]["role"] == 1)
        .collect();
    assert_eq!(rows.len(), 2);
    for r in rows {
        let m = &r["message"];
        assert_eq!(
            hx(&dep.digest().unwrap()),
            r["depositRecord"]["depositDigest"].as_str().unwrap()
        );
        let out = custody_deposit(
            &b32(&m["msig"]),
            &b32(&m["member"]),
            &dep,
            payee(&r["depositRecord"]["payee"]).as_ref(),
        )
        .unwrap();
        let td = out.signed.unwrap();
        assert_eq!(
            hx(&td.struct_hash().unwrap()),
            r["structHash"].as_str().unwrap()
        );
        let dg = td.digest().unwrap();
        assert_eq!(hx(&dg), r["typedDigest"].as_str().unwrap(), "{}", r["name"]);
        assert_eq!(out.purpose, Some(zp));
        if let Some(um) = r.get("uaMessage") {
            let kind = r["memberKind"].as_u64().unwrap() as u16;
            assert_eq!(
                hx(&scaas_ua::ua_message(kind, &zp, &dg).unwrap()),
                um.as_str().unwrap()
            );
        }
    }
    let asp = asp_root(&d, &asp_root_in()).unwrap().signed.unwrap();
    assert_eq!(
        custody_deposit(&[1; 32], &[2; 32], &asp, None).err(),
        Some(Error::Argument),
        "not a deposit"
    );
}

/// The five payee terms of a row (`null`: self).
fn payee(v: &Value) -> Option<PayeeTerms> {
    (!v.is_null()).then(|| PayeeTerms {
        recipient: b32(&v["recipient"]),
        kem_version: v["kemVersion"].as_u64().unwrap(),
        kem_pk_hash: b32(&v["kemPkHash"]),
        k: v["k"].as_u64().unwrap() as u32,
        a_k: b32(&v["aK"]),
    })
}

/// Task 7's follow-up (controller call 298; ZAP-0053 "Role 1 binds the payee"): `ZetherPoolCustodyDeposit`'s type
/// string and typehash; each row of its list (a payee's, a self-deposit's, each term changed alone) and each role-1
/// custody row carries as `recordDigest` the record built here from the row's deposit and payee terms, never the
/// deposit's digest itself.
#[test]
fn custody_role1_rows_carry_the_deposit_record() {
    let t = load("zether-pool/typed.json");
    let c = &t["custody"];
    let rec = &c["depositRecord"];
    let ts = type_string("ZetherPoolCustodyDeposit").unwrap();
    assert_eq!(ts, rec["typeString"].as_str().unwrap());
    assert_eq!(
        hx(&scaas_ua::keccak256(ts.as_bytes())),
        rec["typehash"].as_str().unwrap()
    );
    let dep = deposit_public(&domain(&t), &deposit_public_in())
        .unwrap()
        .signed
        .unwrap();
    let record_of = |p: Option<PayeeTerms>| {
        let td = custody_deposit(&[1; 32], &[2; 32], &dep, p.as_ref())
            .unwrap()
            .signed
            .unwrap();
        td.to_value()["message"]["recordDigest"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let rows = rec["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 7);
    for r in rows {
        assert_eq!(
            hx(&dep.digest().unwrap()),
            r["depositDigest"].as_str().unwrap()
        );
        let p = (r["name"] != "self").then(|| payee(r).unwrap());
        assert_eq!(
            record_of(p),
            r["recordDigest"].as_str().unwrap(),
            "{}",
            r["name"]
        );
    }
    for r in c["rows"].as_array().unwrap() {
        if r["message"]["role"] == 1 {
            let got = record_of(payee(&r["depositRecord"]["payee"]));
            assert_eq!(got, r["message"]["recordDigest"].as_str().unwrap());
            assert_ne!(got, hx(&dep.digest().unwrap()), "not the deposit's digest");
        }
    }
}
