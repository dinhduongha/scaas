// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether anonymity L4 Task 3 (ZAP-0079's "the SDK" column; S6, RFP-0004, RFP-0005): the SDK reads each list of
//! `smartcontracts/vectors/zether-pool/` and `smartcontracts/vectors/ua/` that names it as a reader, through the call its
//! product path takes into `scaas-ua` ([`super`]'s thin paths, `entries::registry_call` for the registration), never a
//! second implementation. Each list's count is asserted; a refusal row answers its exact code through the SDK's code table
//! and produces nothing; no outcome is inferred. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

use super::*;
use crate::vault::{ImportWords, MemoryStore};
use crate::{Limits, RuntimeChoice, SdkConfig};
use alloy::primitives::U256;
use scaas_ua::wallet::SecretBytes;
use serde_json::{json, Value};
use zeroize::Zeroizing;

fn root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../smartcontracts/vectors")
}
pub(crate) fn load(f: &str) -> Value {
    serde_json::from_slice(&std::fs::read(root().join(f)).unwrap()).unwrap()
}
pub(crate) fn bytes(v: &Value) -> Vec<u8> {
    crate::text::unhex(v.as_str().unwrap()).unwrap()
}
fn arr<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap()
}
fn num(v: &Value) -> u64 {
    match v.as_str() {
        Some(s) => s.parse().unwrap(),
        None => v.as_u64().unwrap(),
    }
}
fn hx(b: &[u8]) -> String {
    crate::text::hex(b)
}
/// The code an SDK result answers, or `accept`.
fn code<T>(r: Result<T, SdkError>) -> String {
    match r {
        Ok(_) => "accept".into(),
        Err(e) => e.code().into(),
    }
}
fn list<'a>(v: &'a Value, k: &str) -> &'a Vec<Value> {
    v[k].as_array().unwrap()
}

/// SAU-0033, SAU-0039: the spend word of each pool payout with a second auditor as the contract wrote it, at the slot this SDK reads, and
/// what it takes the word for (`ZetherSecondAuditorStateVectors.t.sol`).
#[test]
fn rows_second_auditor_spends() {
    use crate::confidential::pool_read::{is_credit, is_second, is_taxed, slot_of};
    let v = load("zether/state_second_auditor.json");
    let mut kinds = vec![];
    for r in list(&v, "spends") {
        let w = &r["nullifierWords"][0];
        let at = slot_of("nullifiers[V]", &arr(&r["nf"])).unwrap();
        assert_eq!(hx(&at), w["slot"].as_str().unwrap());
        let word: [u8; 32] = arr(&w["word"]);
        let kind = num(&r["kind"]);
        assert_eq!(u64::from(word[31]), kind);
        assert!(is_second(&word));
        assert_eq!((is_credit(&word), is_taxed(&word)), (kind == 5, kind == 6));
        kinds.push(kind);
    }
    assert_eq!(kinds, [5, 6, 5, 6]);
}

/// An SDK over a memory store with the fixture mnemonic `pq_kat` imported (its passphrase empty, as the SDK's import
/// takes it): the seed id.
async fn sdk_with_pq_kat() -> (Arc<Sdk>, String) {
    let keys = load("ua/keys.json");
    let m = list(&keys, "mnemonics")
        .iter()
        .find(|m| m["id"] == "pq_kat")
        .unwrap();
    assert_eq!(
        m["passphrase"], "",
        "the fixture's seed takes no passphrase"
    );
    let sec = |s: &str| {
        Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(s.as_bytes().to_vec())).unwrap())
    };
    let sdk = Sdk::open(SdkConfig {
        chain_profiles: vec![],
        store: MemoryStore::new(),
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap();
    let seed = sdk
        .vault()
        .import_words(ImportWords {
            label: "main".into(),
            words: sec(m["words"].as_str().unwrap()),
            vault_passphrase: sec("river-otter-7 ünï"),
        })
        .await
        .unwrap()
        .id;
    (sdk, seed)
}

/// `derivations.json` `seeds`: the fixture seed's `a_0` and every `a_k` of both versions, from the spend handle the SDK
/// opens (ZAP-0053); the other seed's row takes a BIP-39 passphrase the SDK's import does not (counted, not read).
#[tokio::test(flavor = "multi_thread")]
async fn derivation_address_rows() {
    let v = load("zether-pool/derivations.json");
    let seeds = list(&v, "seeds");
    assert_eq!(seeds.len(), 2);
    let (sdk, seed) = sdk_with_pq_kat().await;
    let r = seeds.iter().find(|r| r["id"] == "pq_kat").unwrap();
    let (_s, h) = spend(
        &sdk,
        &seed,
        arr(&r["ua"]),
        arr(&r["chainUid"]),
        arr(&r["token"]),
    )
    .unwrap();
    assert_eq!(hx(&h.address(0, 0).unwrap()), r["a0"].as_str().unwrap());
    let mut n = 0;
    for ver in list(r, "versions") {
        for a in list(ver, "addresses") {
            let (vv, k) = (num(&ver["version"]), num(&a["k"]) as u32);
            assert_eq!(
                hx(&h.address(vv, k).unwrap()),
                a["a"].as_str().unwrap(),
                "v{vv} k{k}"
            );
            n += 1;
        }
    }
    assert_eq!(n, 4, "the fixture seed's addresses");
}

/// The import body of a `viewKeyImport` row: its named fields and KEM records (the bytes go by their own argument).
pub(crate) fn import_body(r: &Value) -> Value {
    json!({"named": r["named"], "kemRecords": r["kemRecords"]})
}

/// `derivations.json` `viewKeyImport` (16 rows): each through the SDK's import; a refused row answers its code and makes
/// no handle; an accepted one gives the row's `check`, `rebuilt` and `outside`.
#[test]
fn view_key_import_rows() {
    let v = load("zether-pool/derivations.json");
    let rows = list(&v, "viewKeyImport");
    assert_eq!(rows.len(), 16);
    let mut refused = 0;
    for r in rows {
        let name = r["name"].as_str().unwrap();
        let got = view_import(&bytes(&r["bytes"]), &import_body(r));
        match r.get("error") {
            Some(e) => {
                assert_eq!(code(got), e.as_str().unwrap(), "{name}");
                refused += 1;
            }
            None => {
                let (_h, out) = got.unwrap_or_else(|e| panic!("{name}: {}", e.code()));
                assert_eq!(out["check"], r["check"], "{name} check");
                let nums = |x: &Value| {
                    x.as_array()
                        .map(|a| a.iter().map(num).collect::<Vec<_>>())
                        .unwrap_or_default()
                };
                assert_eq!(nums(&out["rebuilt"]), nums(&r["rebuilt"]), "{name} rebuilt");
                assert_eq!(nums(&out["outside"]), nums(&r["outside"]), "{name} outside");
            }
        }
    }
    assert_eq!(refused, 11);
}

/// `derivations.json` `viewKeyMalformed` (61 rows): each refused row, given to the SDK's import with the genuine row's
/// named fields, answers its code (the wire form is read before the names); the accepted rows are the parse's
/// (`vectors`' hook, the same `scaas-ua` reader), counted.
#[test]
fn view_key_malformed_rows() {
    let v = load("zether-pool/derivations.json");
    let rows = list(&v, "viewKeyMalformed");
    assert_eq!(rows.len(), 61);
    let genuine = list(&v, "viewKeyImport")
        .iter()
        .find(|r| r["name"] == "genuine/full")
        .unwrap();
    let (mut refused, mut accepted) = (0, 0);
    for r in rows {
        let name = r["name"].as_str().unwrap();
        match r.get("error") {
            Some(e) => {
                let got = view_import(&bytes(&r["bytes"]), &import_body(genuine));
                assert_eq!(code(got), e.as_str().unwrap(), "{name}");
                refused += 1;
            }
            None => {
                assert_eq!(r["accept"], true, "{name}: a row of an unknown shape");
                #[cfg(feature = "vectors")]
                assert!(
                    scaas_ua::wallet::vectors_view_key_parse(&bytes(&r["bytes"])).is_ok(),
                    "{name}"
                );
                accepted += 1;
            }
        }
    }
    assert_eq!((refused, accepted), (51, 10));
}

// --- the typed rows' inputs: the generator's word stream (`keccak256(tag)`), as `clientkeys`' generator and L3's reader
// rebuild them; the digests are the facade's ---

fn w(tag: &str) -> String {
    hx(&scaas_ua::keccak256(tag.as_bytes()))
}
fn stream(tag: &str, n: usize) -> String {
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
    hx(&scaas_ua::facade::zether_pool::typed::ctx_of(
        &scaas_ua::keccak256(tag.as_bytes()),
    ))
}
fn pok(tag: &str) -> Value {
    json!({"a": g1(&format!("{tag}.a")), "zV": scalar(&format!("{tag}.zV")), "zR0": scalar(&format!("{tag}.zR0")), "zR1": scalar(&format!("{tag}.zR1"))})
}
fn delivery(populated: bool) -> Value {
    if populated {
        json!({"kemScheme": 1, "kemCt": stream("kemCt", 1600), "sealedNote": stream("sealedNote", 93), "creatorMemo": stream("memo", 49)})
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
    let t = json!({"accSeq": 7, "sendCounter": 3, "validUntilBlock": "1000000", "salt": stream("t.salt", 16),
        "beneficiaryUA": w("t.beneficiaryUA"), "decoyFee": "0", "yFrom": g1("t.yFrom"), "dOut": g1("t.dOut"),
        "cDeb": g1("t.cDeb"), "legs": [{"yTo": g1("hPool"), "cOut": g1("t.cOut"), "cAud": g1("t.cAud"), "dAud": g1("t.dAud")}],
        "sealedMemo": stream("t.sealedMemo", 77)});
    let sigma = json!({"cCp": g1("sigma.cCp"), "a1": g1("sigma.a1"), "a2": g1("sigma.a2"), "zV": scalar("sigma.zV"),
        "zS": scalar("sigma.zS"), "zR0": scalar("sigma.zR0"), "zR1": scalar("sigma.zR1"), "pok": pok("sigma.pok")});
    json!({"depositor": w("depositor"), "transfer": t, "leaf": w("leaf"), "label": w("label"), "delivery": delivery(populated),
        "validUntilBlock": 999000, "transferProof": stream("transferProof", 1312), "sigma": sigma,
        "depositProof": stream("depositProof", 384)})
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

/// A `typed.json` row's command and input, by the row's name (`None`: a row of an unknown shape).
pub(crate) fn typed_input(name: &str) -> Option<(&'static str, Value)> {
    Some(match name {
        "depositHidden/delivery" => ("poolTypedDepositHidden", deposit_hidden_in(true)),
        "depositHidden/self" => ("poolTypedDepositHidden", deposit_hidden_in(false)),
        "depositPublic" => (
            "poolTypedDepositPublic",
            json!({"depositor": w("pub.depositor"), "denomination": 1000000, "rightPair": w("pub.rightPair"),
                "salt": stream("pub.salt", 16), "nonce": 4, "delivery": delivery(true), "validUntilBlock": 998000}),
        ),
        "withdraw/public/link" => ("poolTypedWithdraw", withdraw_in(1, true, true)),
        "withdraw/zether/nolink" => ("poolTypedWithdraw", withdraw_in(2, false, false)),
        "withdrawHidden/link" => ("poolTypedWithdrawHidden", withdraw_hidden_in(true, true)),
        "withdrawHidden/nolink" => ("poolTypedWithdrawHidden", withdraw_hidden_in(false, false)),
        "ragequit" => (
            "poolTypedRagequit",
            json!({"label": w("rq.label"), "leafIndex": 41, "amount": 500000, "nullifier": w("rq.nullifier"),
                "validUntilBlock": 995000, "proof": stream("rq.proof", 512)}),
        ),
        "aspRoot" => (
            "poolTypedAspRoot",
            json!({"root": w("asp.root"), "seq": 12, "validUntilBlock": 994000}),
        ),
        _ => return None,
    })
}

/// `typed.json`: every struct's type string (10, through the facade's `poolTypeString`) and every row's two digests (9:
/// the statement's and `ctx`, the signed one), from the SDK's call of the facade's builder; a digest the row omits is
/// none in the answer.
#[test]
fn typed_rows() {
    let v = load("zether-pool/typed.json");
    let structs = list(&v, "structs");
    assert_eq!(structs.len(), 10);
    for s in structs {
        let out = free("poolTypeString", &json!({"name": s["name"]})).unwrap();
        assert_eq!(out["typeString"], s["typeString"], "{}", s["name"]);
    }
    let d = &v["domain"];
    let domain =
        json!({"contract": d["verifyingContract"], "chainId": d["chainId"], "chainUid": d["salt"]});
    let rows = list(&v, "rows");
    assert_eq!(rows.len(), 9);
    for r in rows {
        let name = r["name"].as_str().unwrap();
        let (cmd, fields) =
            typed_input(name).unwrap_or_else(|| panic!("a row of an unknown shape: {name}"));
        let out = free(cmd, &json!({"domain": domain, "fields": fields}))
            .unwrap_or_else(|e| panic!("{name}: {}", e.code()));
        for k in ["statementDigest", "signedDigest"] {
            assert_eq!(
                out[k],
                r.get(k).cloned().unwrap_or(Value::Null),
                "{name} {k}"
            );
        }
        if let Some(ctx) = r.get("ctx") {
            let got = U256::from_be_slice(&bytes(&out["ctx"]));
            assert_eq!(got.to_string(), ctx.as_str().unwrap(), "{name} ctx");
        }
    }
}

/// `delivery.json` `sealing.requests` (30) and `sealing.resends` (14): ZAP-0076's wire forms with their malformed
/// forms, through the SDK's call of the payer's check and the resend's check.
#[test]
fn request_and_resend_rows() {
    let v = load("zether-pool/delivery.json");
    let s = &v["sealing"];
    let (mut n, mut accepted) = (0, 0);
    for r in list(s, "requests") {
        let name = r["name"].as_str().unwrap();
        let p = &r["paying"];
        let got = free(
            "poolRequestCheck",
            &json!({"request": r["fields"], "chainUid": p["chainUid"], "token": p["token"]}),
        );
        let want = r["outcome"].as_str().unwrap();
        if want == "accept" {
            let out = got.unwrap_or_else(|e| panic!("{name}: {}", e.code()));
            assert_eq!(num(&out["kemVersion"]), num(&r["kemVersion"]), "{name}");
            assert_eq!(out["k"].as_u64(), r["k"].as_u64(), "{name}");
            assert_eq!(out["aK"], r["aK"], "{name}");
            accepted += 1;
        } else {
            assert_eq!(code(got), want, "{name}");
        }
        n += 1;
    }
    assert_eq!(n, 30);
    for r in list(s, "resends") {
        let name = r["name"].as_str().unwrap();
        let got = free("poolResendCheck", &json!({"resend": r["fields"]}));
        let want = r["outcome"].as_str().unwrap();
        if want == "accept" {
            let out = got.unwrap_or_else(|e| panic!("{name}: {}", e.code()));
            assert_eq!(num(&out["leafIndex"]), num(&r["leafIndex"]), "{name}");
            assert_eq!(num(&out["kemVersion"]), num(&r["kemVersion"]), "{name}");
            accepted += 1;
        } else {
            assert_eq!(code(got), want, "{name}");
        }
        n += 1;
    }
    assert_eq!((n, accepted), (44, 5));
}

/// `ua/payment_request.json`: each `UAPaymentRequestRecord` and `UAPaymentKemRecord` row's digest from the SDK's call
/// of the facade's record builders.
#[test]
fn payment_record_rows() {
    let v = load("ua/payment_request.json");
    let rows = list(&v, "rows");
    assert_eq!(rows.len(), 4);
    for r in rows {
        let out = free("poolPaymentRequestRecord", &json!({"record": r["record"]})).unwrap();
        assert_eq!(out["hash"], r["hashStruct"]);
        assert_eq!(out["digest"], r["digest"]);
    }
    let kem = list(&v, "kemRecords");
    assert_eq!(kem.len(), 2);
    // the record's digest by `scaas-ua`'s call (the facade's `poolPaymentKemRecord` takes the stored `kemPkHash` beside
    // the key, which these rows, the registry's view, do not carry)
    for r in kem {
        let c = &r["record"];
        let d = scaas_ua::ua_portable::payment_kem_record_digest(
            &arr(&c["ua"]),
            num(&c["family"]) as u8,
            num(&c["version"]),
            &bytes(&c["kemPk"]),
        )
        .unwrap();
        assert_eq!(hx(&d), r["digest"].as_str().unwrap());
    }
}

/// `ua/portable.json` `registrationCalldata`: the six registration entries with zero, one and two `UAPaymentKemAttr`
/// entries, each built by the call the SDK's registration takes (`entries::registry_call`), byte for byte.
#[test]
fn registration_calldata_rows() {
    let v = load("ua/portable.json");
    let rows = list(&v["registrationCalldata"], "rows");
    let mut seen = std::collections::BTreeSet::new();
    for r in rows {
        let entry = r["entry"].as_str().unwrap();
        let k = num(&r["paymentKemCount"]);
        assert_eq!(list(&r["args"]["attrs"], "paymentKems").len() as u64, k);
        let data = scaas_ua::wallet::entries::registry_call(entry, &r["args"]).unwrap();
        assert_eq!(hx(&data), r["calldata"].as_str().unwrap(), "{entry} {k}");
        seen.insert((entry.to_string(), k));
    }
    assert_eq!((rows.len(), seen.len()), (18, 18), "six entries x 0, 1, 2");
}

/// The release rows: the transcript `srs/eip4844-2p15.json` loads (its sha256 the one `POOL_TRANSCRIPT_SHA256` names,
/// `proofs-release.json`'s `transcriptSha256`), each key row's digest is the loaded key's (`keys-release.json`, 19 rows),
/// and the ragequit's circuits (16, 17) verify under the release keys through the SDK's call (the one verifier
/// `scaas-ua` offers; every circuit's proof is the contract's and the pool crate's, `zether-pool-vectors release`). Other
/// bytes are refused `PoolTranscript`.
#[test]
fn release_rows() {
    let srs = std::fs::read(root().join("zether-pool/srs/eip4844-2p15.json")).unwrap();
    let proofs = load("zether-pool/proofs-release.json");
    assert_eq!(
        hx(&scaas_ua::sha256(&srs)),
        proofs["transcriptSha256"].as_str().unwrap(),
        "the transcript's sha256"
    );
    let mut other = srs.clone();
    *other.last_mut().unwrap() ^= 1;
    assert_eq!(code(keys_load(&other)), "PoolTranscript", "other bytes");
    keys_load(&srs).unwrap();
    let keys: Value = load("zether-pool/keys-release.json");
    let keys = keys.as_array().unwrap();
    assert_eq!(keys.len(), 19);
    for k in keys {
        let c = num(&k["circuitId"]);
        let out = free("poolKeyDigest", &json!({"circuitId": c})).unwrap();
        assert_eq!(out["digest"], k["digest"], "circuit {c}");
    }
    let rows = list(&proofs, "rows");
    assert_eq!(rows.len(), 19);
    let mut verified = 0;
    for r in rows {
        let c = num(&r["circuitId"]);
        if c != 16 && c != 17 {
            continue;
        }
        let public: Vec<u8> = list(r, "public").iter().flat_map(bytes).collect();
        let out = free(
            "poolVerifyRagequit",
            &json!({"circuitId": c, "public": hx(&public), "proof": r["proof"]}),
        )
        .unwrap_or_else(|e| panic!("circuit {c}: {}", e.code()));
        assert_eq!(out["verified"], true);
        verified += 1;
    }
    assert_eq!(verified, 2);
}
