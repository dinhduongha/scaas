// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether pool L3 Task 13 (ZAP-0053 "Custody attestation", Codex L3L4 E-2, E-3; "Role 1 binds the payee", controller call
//! 298): the building member attests a record it built (`Argument`, nothing signed, for a record of another seed), a
//! native member over the typed digest, a UA member `uaMessage(kind, PURPOSE_ZETHER_POOL, digest)`; a cosigner's check
//! accepts only an attestation that verifies under the member's key, names a member of the `msig` and carries the digest
//! asked (role 1: rebuilt with the payee shown), shows the attested member, and for role 3 asks the role-2 attestation it
//! kept for the version while it is the landed record's ("not verified" otherwise). Rows `smartcontracts/vectors/
//! zether-pool/typed.json` `custody` (Task 7). UNAUDITED.
use scaas_ua::facade::zether_pool::typed::{PayeeTerms, PoolDomain};
use scaas_ua::ua_portable::{PaymentRequestRecord, PORTABLE_DOMAIN_SEPARATOR};
use scaas_ua::wallet::{
    custody_check, AllowRawDigest, CustodyAsked, CustodyAttestation, CustodyMember, CustodyRecord,
    CustodyVerdict, KeyRef, NativeKey, Network, PaymentKemRecord, SignRequest, Signer, UaKey,
    Wallet, ZetherPoolSpend,
};
use serde_json::Value;
use std::sync::atomic::{AtomicUsize, Ordering};

type Word = [u8; 32];

/// What the attesting member is shown (zether-pool L3 Task 19): the handle's `msig`, `key`'s own member id, `role`.
fn terms(h: &ZetherPoolSpend, key: &dyn Signer, role: u8) -> scaas_ua::wallet::CustodyShown {
    let member = match key.key_ref() {
        KeyRef::Ua { kind, key_data } => scaas_ua::derive_ua(kind, &key_data, false).unwrap(),
        KeyRef::Native { address, .. } => {
            let a = hex::decode(address.unwrap().trim_start_matches("0x")).unwrap();
            let mut id = [0u8; 32];
            id[12..].copy_from_slice(&a);
            id
        }
    };
    scaas_ua::wallet::CustodyShown {
        msig: h.ua(),
        member,
        role,
    }
}

fn load(f: &str) -> Value {
    let p = format!(
        "{}/../../smartcontracts/vectors/{f}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}
fn typed() -> Value {
    load("zether-pool/typed.json")
}
fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap()
}
fn b32(v: &Value) -> Word {
    bytes(v).try_into().unwrap()
}
fn b20(v: &Value) -> [u8; 20] {
    bytes(v).try_into().unwrap()
}
fn num(v: &Value) -> u64 {
    v.as_u64().unwrap()
}
fn code<T>(r: scaas_ua::wallet::Result<T>) -> String {
    match r {
        Ok(_) => "accept".into(),
        Err(e) => e.code().into(),
    }
}
fn wallet(id: &str) -> Wallet {
    #[cfg(feature = "vectors")]
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    let k = load("ua/keys.json");
    let m = k["mnemonics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == id)
        .unwrap();
    Wallet::from_mnemonic(
        m["words"].as_str().unwrap(),
        m["passphrase"].as_str().unwrap(),
    )
    .unwrap()
}

/// Seed A's wallet with the scenario's member keys imported: A (`evm-eoa`, import 0), B (import 1, signing as the
/// `secp256k1` UA `0x0108`), D (not a member, import 2); each secret `keccak256("custody.key.<name>")`, as the generator.
struct Scene {
    w: Wallet,
    h: ZetherPoolSpend,
    a: NativeKey,
    b: UaKey,
    d: NativeKey,
}
fn scene() -> Scene {
    let c = &typed()["custody"]["scenario"];
    let w = wallet(c["seeds"]["A"].as_str().unwrap());
    let h = w
        .zether_pool_spend(b32(&c["msig"]), b32(&c["chainUid"]), b20(&c["token"]))
        .unwrap();
    let sk = |n: &str| scaas_ua::keccak256(format!("custody.key.{n}").as_bytes());
    let a = w.import_native_key(Network::Evm, &sk("A")).unwrap();
    w.import_native_key(Network::Evm, &sk("B")).unwrap();
    let b = w.imported_ua_key(Network::Evm, 1, 0x0108).unwrap();
    let d = w.import_native_key(Network::Evm, &sk("D")).unwrap();
    Scene { w, h, a, b, d }
}

fn member(m: &Value) -> CustodyMember {
    CustodyMember {
        kind: num(&m["kind"]) as u16,
        id: b32(&m["id"]),
        key_data: bytes(&m["keyData"]),
    }
}
fn members() -> Vec<CustodyMember> {
    typed()["custody"]["scenario"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(member)
        .collect()
}
fn msig() -> Word {
    b32(&typed()["custody"]["scenario"]["msig"])
}
/// The `msig`'s first structure (review E-5: the `msig` is derived from it).
fn first() -> Vec<u8> {
    bytes(&typed()["custody"]["scenario"]["first"])
}
type Structure = (Word, Option<u64>, Vec<u8>, Word, u64);
/// A `checks` row's `structures` (the `msig`'s current one, as `poolCustodyCheck` reads them); none: the first.
fn structures(row: &Value) -> Vec<Structure> {
    row.get("structures")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|s| {
                    (
                        b32(&s["id"]),
                        s["version"].as_u64(),
                        bytes(&s["keyData"]),
                        b32(&s["enabled"]),
                        num(&s["tag"]),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}
/// The cosigner's check over the scenario's `msig`, its structure read from `ss` (an `MsigAt` answers one structure
/// per `(id, version)`: the door's list refusals are `door_check_rows`', re-review FR2-1).
fn check(
    ss: &[Structure],
    ms: &[CustodyMember],
    asked: &CustodyAsked<'_>,
    a: &CustodyAttestation,
) -> scaas_ua::wallet::Result<CustodyVerdict> {
    let at = |id: Word, v: Option<u64>| {
        ss.iter()
            .find(|s| s.0 == id && s.1 == v)
            .map(|s| (s.2.clone(), s.3, s.4))
    };
    custody_check(&msig(), &first(), &at, ms, asked, a)
}
fn attestation(a: &Value) -> CustodyAttestation {
    let m = &a["message"];
    CustodyAttestation {
        msig: b32(&m["msig"]),
        member: b32(&m["member"]),
        role: num(&m["role"]) as u8,
        record_digest: b32(&m["recordDigest"]),
        signature: bytes(&a["signature"]),
    }
}
fn payee(v: &Value) -> Option<PayeeTerms> {
    (!v.is_null()).then(|| PayeeTerms {
        recipient: b32(&v["recipient"]),
        kem_version: num(&v["kemVersion"]),
        kem_pk_hash: b32(&v["kemPkHash"]),
        k: num(&v["k"]) as u32,
        a_k: b32(&v["aK"]),
    })
}
fn request(q: &Value) -> PaymentRequestRecord {
    PaymentRequestRecord {
        ua: b32(&q["ua"]),
        family: num(&q["family"]) as u8,
        chain_uid: b32(&q["chainUid"]),
        token: b20(&q["token"]),
        seq: num(&q["seq"]) as u32,
        kem_version: num(&q["kemVersion"]),
        kem_pk_hash: b32(&q["kemPkHash"]),
        k: num(&q["k"]) as u32,
        a_k: bytes(&q["aK"]),
    }
}
/// The scenario's request whose digest is `asked`.
fn request_asked(asked: &Word) -> PaymentRequestRecord {
    typed()["custody"]["scenario"]["requests"]
        .as_object()
        .unwrap()
        .values()
        .map(request)
        .find(|r| r.digest().unwrap() == *asked)
        .unwrap()
}
fn check_row(name: &str) -> Value {
    typed()["custody"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == name)
        .unwrap()
        .clone()
}
/// The cosigner's check of a `checks` row, over `ms` (the `msig`'s members as read; the row's `membersRead` instead
/// when it names them) and the row's `structures`.
fn run_check(row: &Value, ms: &[CustodyMember]) -> scaas_ua::wallet::Result<CustodyVerdict> {
    let read: Vec<CustodyMember>;
    let ms = match row.get("membersRead").and_then(Value::as_array) {
        Some(r) => {
            read = r.iter().map(member).collect();
            &read[..]
        }
        None => ms,
    };
    let asked = b32(&row["asked"]);
    let rec = &row["record"];
    let p = payee(row.get("payee").unwrap_or(&Value::Null));
    let (req, dom, kem);
    let kept = row.get("kept").filter(|k| !k.is_null()).map(attestation);
    let a = match num(&row["role"]) {
        1 => {
            dom = door_domain(&rec["domain"]);
            CustodyAsked::Deposit {
                domain: &dom,
                deposit: &rec["deposit"],
                payee: p.as_ref(),
            }
        }
        2 => {
            kem = kem_record(rec);
            assert_eq!(kem.kem_pk_hash, b32(&rec["kemPkHash"]));
            CustodyAsked::KemRecord(&kem)
        }
        _ => {
            req = request_asked(&asked);
            CustodyAsked::Request {
                record: &req,
                kept: kept.as_ref(),
                registered: b32(&row["registeredKemPkHash"]),
            }
        }
    };
    check(&structures(row), ms, &a, &attestation(&row["attestation"]))
}
fn outcome(r: scaas_ua::wallet::Result<CustodyVerdict>) -> (String, Option<Word>) {
    match r {
        Ok(CustodyVerdict::Verified { member }) => ("verified".into(), Some(member)),
        Ok(CustodyVerdict::NotVerified) => ("notVerified".into(), None),
        Err(e) => (e.code().into(), None),
    }
}

/// Every `checks` row with its outcome and, when verified, the member it names.
#[test]
fn cosigner_check_rows() {
    let rows = typed()["custody"]["checks"].as_array().unwrap().clone();
    assert_eq!(rows.len(), 25);
    let ms = members();
    // re-review FR2-1: the `structures/` rows refuse a list (a numbered structure with no current one, two of one
    // `(id, version)`) that an `MsigAt` cannot express; the door refuses them (`door_check_rows`), the API never sees one
    let door_only = |r: &&Value| r["name"].as_str().unwrap().starts_with("structures/");
    assert_eq!(rows.iter().filter(door_only).count(), 2);
    for r in rows.iter().filter(|r| !door_only(r)) {
        let (o, m) = outcome(run_check(r, &ms));
        assert_eq!(o, r["outcome"].as_str().unwrap(), "{}", r["name"]);
        assert_eq!(m, r.get("member").map(b32), "{}", r["name"]);
    }
}

/// Every `checks` row through the free door's `poolCustodyCheck` (review E-5: `first` and the `structures` as read): the
/// row's outcome and member, the members as read giving key data only.
#[test]
fn door_check_rows() {
    let t = typed();
    let sc = &t["custody"]["scenario"];
    let pick =
        |m: &Value| serde_json::json!({"kind": m["kind"], "id": m["id"], "keyData": m["keyData"]});
    let h = scaas_ua::facade::zether_pool::cmd::PoolHandles::default();
    // re-review RR3-1: the table's reader of `custody.checks` runs every row, the two `structures/` rows too
    let rows = t["custody"]["checks"].as_array().unwrap();
    assert_eq!(rows.len(), 25);
    for r in rows {
        let read = r.get("membersRead").unwrap_or(&sc["members"]);
        let a = &r["attestation"];
        let mut att = a["message"].clone();
        att["signature"] = a["signature"].clone();
        let asked = match num(&r["role"]) {
            1 => serde_json::json!({"deposit": {"domain": r["record"]["domain"],
                "deposit": r["record"]["deposit"], "payee": r.get("payee")}}),
            2 => serde_json::json!({"kemRecord": r["record"]}),
            _ => {
                let q = sc["requests"]
                    .as_object()
                    .unwrap()
                    .values()
                    .find(|q| request(q).digest().unwrap() == b32(&r["asked"]))
                    .unwrap();
                let kept = r["kept"].as_object().map(|k| {
                    let mut m = k["message"].clone();
                    m["signature"] = k["signature"].clone();
                    m
                });
                serde_json::json!({"request": {"record": q, "kept": kept, "registered": r["registeredKemPkHash"]}})
            }
        };
        let body = serde_json::json!({
            "msig": sc["msig"],
            "first": sc["first"],
            "structures": r.get("structures").cloned().unwrap_or(serde_json::json!([])),
            "members": read.as_array().unwrap().iter().map(pick).collect::<Vec<_>>(),
            "asked": asked,
            "attestation": att,
        });
        let got = scaas_ua::facade::zether_pool::cmd::pool_call(
            "poolCustodyCheck",
            body.to_string().as_bytes(),
            &h,
        );
        let want = match r["outcome"].as_str().unwrap() {
            "verified" => Ok(serde_json::json!({"verified": r["member"]})),
            "notVerified" => Ok(serde_json::json!("notVerified")),
            e => Err(e.to_string()),
        };
        let got = got
            .map(|j| serde_json::from_str::<Value>(&j).unwrap())
            .map_err(|e| e.code().to_string());
        assert_eq!(got, want, "{}", r["name"]);
    }
}

/// Group F: the check rebuilds the digest from the record asked. Another depositor's deposit, another UA's or family's KEM
/// record, a `kemPkHash` that is not its key's, a field missing or added, or a chain word that is not the domain's is
/// refused under a member's genuine attestation of that very record; one changed field under the row's attestation too.
#[test]
fn check_rebuilds_the_record_it_is_asked() {
    let (s, ms) = (scene(), members());
    let by_a = |a: CustodyAttestation| CustodyAttestation {
        signature: s
            .a
            .sign_digest(&custody_digest(&a), AllowRawDigest)
            .unwrap(),
        ..a
    };
    let row = check_row("role1/native");
    let genuine = attestation(&row["attestation"]);
    let dom = door_domain(&row["record"]["domain"]);
    let dep = &row["record"]["deposit"];
    let run = |deposit: &Value, a: &CustodyAttestation| {
        let asked = CustodyAsked::Deposit {
            domain: &dom,
            deposit,
            payee: None,
        };
        outcome(check(&[], &ms, &asked, a)).0
    };
    assert_eq!(run(dep, &genuine), "verified");
    // A's genuine attestation of the changed deposit itself: what refuses it is the record's own check
    let attested = |deposit: &Value| {
        let td = scaas_ua::wallet::scaas_typed_data(
            "ZetherPoolDepositPublic",
            Some("SCaaS ZetherToken"),
            &dom.contract,
            dom.chain_id,
            &dom.chain_uid,
            deposit,
        )
        .unwrap();
        let own = scaas_ua::facade::zether_pool::typed::custody_deposit(
            &msig(),
            &genuine.member,
            &td,
            None,
        )
        .unwrap();
        let rec = b32(&own.signed.unwrap().to_value()["message"]["recordDigest"]);
        by_a(CustodyAttestation {
            record_digest: rec,
            ..genuine.clone()
        })
    };
    assert_eq!(run(dep, &attested(dep)), "verified", "the control");
    let with = |k: &str, v: Value| {
        let mut d = dep.clone();
        d[k] = v;
        d
    };
    let other = serde_json::json!(format!("0x{}", "11".repeat(32)));
    for k in ["depositor", "chainUid"] {
        let d = with(k, other.clone());
        assert_eq!(run(&d, &attested(&d)), "Argument", "{k}");
    }
    let mut less = dep.clone();
    less.as_object_mut().unwrap().remove("nonce");
    for (what, d) in [
        (
            "another denomination",
            with("denomination", serde_json::json!(7)),
        ),
        ("a digest beside the fields", with("digest", other)),
        ("a field missing", less),
    ] {
        assert_eq!(run(&d, &genuine), "Argument", "{what}");
    }

    let row = check_row("role2/native");
    let genuine = attestation(&row["attestation"]);
    let run = |k: &PaymentKemRecord| {
        let d =
            scaas_ua::ua_portable::payment_kem_record_digest(&k.ua, k.family, k.version, &k.kem_pk)
                .unwrap();
        let a = by_a(CustodyAttestation {
            record_digest: d,
            ..genuine.clone()
        });
        outcome(check(&[], &ms, &CustodyAsked::KemRecord(k), &a)).0
    };
    let k = || kem_record(&row["record"]);
    assert_eq!(run(&k()), "verified", "the control");
    assert_eq!(run(&PaymentKemRecord { ua: [9; 32], ..k() }), "Argument");
    assert_eq!(run(&PaymentKemRecord { family: 2, ..k() }), "Argument");
    let hash = PaymentKemRecord {
        kem_pk_hash: [9; 32],
        ..k()
    };
    assert_eq!(run(&hash), "Argument", "not its key's hash");
}

/// The member shown is the verified attestation's, whatever order the members are listed in (here C first).
#[test]
fn member_shown_from_attestation() {
    let mut ms = members();
    ms.rotate_left(2); // C, A, B
    assert_eq!(
        num(&typed()["custody"]["scenario"]["members"][2]["kind"]),
        1
    );
    let r = check_row("role1/native");
    let (o, m) = outcome(run_check(&r, &ms));
    assert_eq!((o.as_str(), m), ("verified", Some(b32(&r["member"]))));
    assert_ne!(m, Some(ms[0].id));
}

fn custody_digest(a: &CustodyAttestation) -> Word {
    let w = |n: u64| {
        let mut x = [0u8; 32];
        x[24..].copy_from_slice(&n.to_be_bytes());
        x
    };
    let th = scaas_ua::keccak256(
        b"ZetherPoolCustody(bytes32 msig,bytes32 member,uint8 role,bytes32 recordDigest)",
    );
    let sh = scaas_ua::keccak256(
        &[
            &th[..],
            &a.msig,
            &a.member,
            &w(a.role as u64),
            &a.record_digest,
        ]
        .concat(),
    );
    scaas_ua::keccak256(&[&[0x19, 0x01][..], &PORTABLE_DOMAIN_SEPARATOR, &sh].concat())
}

/// A native member's attestation verifies by its own address over the typed digest: A's own is verified; the same
/// statement signed by another address (D), or A's key naming C, refused.
#[test]
fn native_member_attestation_verified_by_address() {
    let s = scene();
    let ms = members();
    let row = check_row("role1/native");
    let a = attestation(&row["attestation"]);
    // the helper's digest is the rows' (positive control of the signature made below)
    let r0 = &typed()["custody"]["rows"][0];
    let m0 = attestation(&serde_json::json!({"message": r0["message"], "signature": "0x"}));
    assert_eq!(custody_digest(&m0), b32(&r0["typedDigest"]));
    assert_eq!(outcome(run_check(&row, &ms)).0, "verified");
    let by_d = CustodyAttestation {
        signature: s
            .d
            .sign_digest(&custody_digest(&a), AllowRawDigest)
            .unwrap(),
        ..a.clone()
    };
    let asked = CustodyAsked::Deposit {
        domain: &door_domain(&row["record"]["domain"]),
        deposit: &row["record"]["deposit"],
        payee: None,
    };
    assert_eq!(code(check(&[], &ms, &asked, &by_d)), "Argument");
    assert_eq!(
        outcome(run_check(&check_row("names-C-signed-by-A"), &ms)).0,
        "Argument"
    );
    drop(s.w);
}

/// Controller call 298: X's deposit and attestation beside X's request (the control), Y's request, then self.
#[test]
fn role1_payee_swapped_in_the_proposal_refused() {
    let ms = members();
    for (n, o) in [
        ("role1/payee-X", "verified"),
        ("role1/payee-X-beside-Y", "Argument"),
        ("role1/payee-X-beside-self", "Argument"),
    ] {
        assert_eq!(outcome(run_check(&check_row(n), &ms)).0, o, "{n}");
    }
}

/// A self-deposit's attestation shown beside a request: refused; beside self (the control): verified.
#[test]
fn role1_self_attestation_refused_beside_a_request() {
    let ms = members();
    assert_eq!(
        outcome(run_check(&check_row("role1/self-beside-X"), &ms)).0,
        "Argument"
    );
    assert_eq!(
        outcome(run_check(&check_row("role1/native"), &ms)).0,
        "verified"
    );
}

/// Each of the five payee terms changed alone (the `depositRecord` rows' changed values) beside X's attestation: refused.
#[test]
fn role1_each_term_changed_alone_refused() {
    let ms = members();
    let t = typed();
    let row = check_row("role1/payee-X");
    let x = payee(&row["payee"]).unwrap();
    let a = attestation(&row["attestation"]);
    let ok = |p: &PayeeTerms| {
        let asked = CustodyAsked::Deposit {
            domain: &door_domain(&row["record"]["domain"]),
            deposit: &row["record"]["deposit"],
            payee: Some(p),
        };
        outcome(check(&[], &ms, &asked, &a)).0
    };
    assert_eq!(ok(&x), "verified");
    let changed: Vec<Value> = t["custody"]["depositRecord"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["name"].as_str().unwrap().ends_with("-changed"))
        .cloned()
        .collect();
    assert_eq!(changed.len(), 5);
    for r in &changed {
        let mut p = x;
        match r["name"].as_str().unwrap() {
            "payee/recipient-changed" => p.recipient = b32(&r["recipient"]),
            "payee/kemVersion-changed" => p.kem_version = num(&r["kemVersion"]),
            "payee/kemPkHash-changed" => p.kem_pk_hash = b32(&r["kemPkHash"]),
            "payee/k-changed" => p.k = num(&r["k"]) as u32,
            "payee/aK-changed" => p.a_k = b32(&r["aK"]),
            n => panic!("{n}"),
        }
        assert_ne!(p, x);
        assert_eq!(ok(&p), "Argument", "{}", r["name"]);
    }
}

/// E-3, both landing orders over the same kept attestation: B's record landed, A's request's member not verified; A's
/// landed, accepted.
#[test]
fn role3_kept_attestation_counts_only_while_landed() {
    let ms = members();
    assert_eq!(
        outcome(run_check(&check_row("role3/landed-B-kept-A"), &ms)).0,
        "notVerified"
    );
    assert_eq!(
        outcome(run_check(&check_row("role3/landed-A-kept-A"), &ms)).0,
        "verified"
    );
    assert_eq!(
        outcome(run_check(&check_row("role3/none-kept"), &ms)).0,
        "notVerified"
    );
}

/// Counts the signatures it is asked for, then signs as the key it wraps.
struct Counting<'a>(&'a dyn Signer, AtomicUsize);
impl Signer for Counting<'_> {
    fn wallet_store(&self) -> Option<scaas_ua::wallet::StoreId> {
        self.0.wallet_store()
    }
    fn key_ref(&self) -> KeyRef {
        self.0.key_ref()
    }
    fn sign_request(&self, req: &SignRequest) -> scaas_ua::wallet::Result<Vec<u8>> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.sign_request(req)
    }
}

/// A row's EIP-712 domain as the pool's (review cx-F-5: a role-1 attesting row names its deposit's domain).
fn domain_of(d: &Value) -> PoolDomain {
    PoolDomain {
        contract: b20(&d["verifyingContract"]),
        chain_id: num(&d["chainId"]),
        chain_uid: b32(&d["salt"]),
    }
}
/// A `checks` row's domain, in the door's fields.
fn door_domain(d: &Value) -> PoolDomain {
    PoolDomain {
        contract: b20(&d["contract"]),
        chain_id: num(&d["chainId"]),
        chain_uid: b32(&d["chainUid"]),
    }
}
fn kem_record(r: &Value) -> PaymentKemRecord {
    let kem_pk = bytes(&r["kemPk"]);
    PaymentKemRecord {
        ua: b32(&r["ua"]),
        family: num(&r["family"]) as u8,
        version: num(&r["version"]),
        kem_pk_hash: scaas_ua::keccak256(&kem_pk),
        kem_pk,
    }
}
/// The registry's `kemPkHash` of version 1 (A's record landed).
fn registered_a1() -> Word {
    scaas_ua::keccak256(&bytes(
        &typed()["custody"]["scenario"]["kemRecords"]["A1"]["kemPk"],
    ))
}

/// Every `attesting` row on seed A's handle, signed by member A: the own three signed (their digests the rows', their
/// signatures the cosigner rows' attestations, each verified by the check), the three of seed B and the own deposit on
/// another contract's domain (review cx-F-5) refused with nothing signed.
#[test]
fn attesting_rows() {
    let s = scene();
    let t = typed();
    let rows = t["custody"]["attesting"].as_array().unwrap();
    assert_eq!(rows.len(), 7);
    let reg = registered_a1();
    for r in rows {
        let dom = r.get("domain").map(domain_of);
        let key = Counting(&s.a, AtomicUsize::new(0));
        let (kem, req) = (
            r.get("record").map(kem_record_or_none),
            r.get("record").map(request_or_none),
        );
        let rec = match num(&r["role"]) {
            1 => CustodyRecord::Deposit {
                domain: dom.as_ref().unwrap(),
                deposit: &r["deposit"],
                payee: None,
                delivery: &r["delivery"],
                creator: false,
            },
            2 => CustodyRecord::KemRecord(kem.as_ref().unwrap().as_ref().unwrap()),
            _ => CustodyRecord::Request {
                record: req.as_ref().unwrap().as_ref().unwrap(),
                registered: &reg,
            },
        };
        let got = attest_confirmed(&s.h, &key, rec, &terms(&s.h, &key, num(&r["role"]) as u8));
        let n = key.1.load(Ordering::SeqCst);
        if r["outcome"] == "Argument" {
            assert_eq!((code(got), n), ("Argument".into(), 0), "{}", r["name"]);
            continue;
        }
        let got = got.unwrap();
        assert_eq!(n, 1, "{}", r["name"]);
        let a = &got.attestation;
        assert_eq!(a.record_digest, b32(&r["recordDigest"]), "{}", r["name"]);
        assert_eq!((a.msig, a.role), (msig(), num(&r["role"]) as u8));
        let twin = check_row(&format!("role{}/native", r["role"]));
        assert_eq!(*a, attestation(&twin["attestation"]), "{}", r["name"]);
        assert_eq!(got.record["role"], r["role"], "{}", r["name"]);
        // Codex P4-3: the decoded record the member confirms, each field changed alone: refused, nothing signed
        let decoded = s.h.custody_decode(rec).unwrap();
        assert_eq!(
            decoded, got.record["record"],
            "{}: the fields attested",
            r["name"]
        );
        let rows = each_leaf_changed(&decoded);
        assert!(rows.len() >= 3, "{}: fields to change", r["name"]);
        for (path, changed) in rows {
            let k2 = Counting(&s.a, AtomicUsize::new(0));
            let role = num(&r["role"]) as u8;
            let e =
                s.h.custody_attest(&k2, rec, &terms(&s.h, &k2, role), &changed);
            let n = k2.1.load(Ordering::SeqCst);
            assert_eq!(
                (code(e), n),
                ("Argument".into(), 0),
                "{}: {path}",
                r["name"]
            );
        }
    }
}
fn kem_record_or_none(r: &Value) -> Option<PaymentKemRecord> {
    r.get("kemPk").map(|_| kem_record(r))
}
fn request_or_none(r: &Value) -> Option<PaymentRequestRecord> {
    r.get("aK").map(|_| request(r))
}

/// A UA member signs `uaMessage(kind, PURPOSE_ZETHER_POOL, digest)`: B's role-1 attestation on seed A's own deposit is the
/// `role1/ua` row's and the check verifies it with B shown.
#[test]
fn ua_member_attests_by_ua_message() {
    let s = scene();
    let t = typed();
    let r = &t["custody"]["attesting"][0];
    let got = attest_confirmed(
        &s.h,
        &s.b,
        CustodyRecord::Deposit {
            domain: &domain_of(&r["domain"]),
            deposit: &r["deposit"],
            payee: None,
            delivery: &r["delivery"],
            creator: false,
        },
        &terms(&s.h, &s.b, 1),
    )
    .unwrap();
    let row = check_row("role1/ua");
    assert_eq!(got.attestation, attestation(&row["attestation"]));
    let asked = CustodyAsked::Deposit {
        domain: &door_domain(&row["record"]["domain"]),
        deposit: &row["record"]["deposit"],
        payee: None,
    };
    let (o, m) = outcome(check(&[], &members(), &asked, &got.attestation));
    assert_eq!((o.as_str(), m), ("verified", Some(b32(&row["member"]))));
}

/// E-2: the attesting call takes the record's named fields only: a deposit with a digest beside its fields, or a field
/// missing, is `Argument` with nothing signed (the control signs).
#[test]
fn attesting_call_takes_no_digest() {
    let s = scene();
    let t = typed();
    let r = &t["custody"]["attesting"][0];
    let dom = domain_of(&r["domain"]);
    let call = |dep: &Value| {
        let key = Counting(&s.a, AtomicUsize::new(0));
        let c = code(attest_confirmed(
            &s.h,
            &key,
            CustodyRecord::Deposit {
                domain: &dom,
                deposit: dep,
                payee: None,
                delivery: &r["delivery"],
                creator: false,
            },
            &terms(&s.h, &key, 1),
        ));
        (c, key.1.load(Ordering::SeqCst))
    };
    assert_eq!(call(&r["deposit"]), ("accept".into(), 1));
    let mut extra = r["deposit"].clone();
    extra["recordDigest"] = r["recordDigest"].clone();
    assert_eq!(call(&extra), ("Argument".into(), 0));
    let mut less = r["deposit"].clone();
    less.as_object_mut().unwrap().remove("deliveryHash");
    assert_eq!(call(&less), ("Argument".into(), 0));
    // the delivery given is the one the struct hashes
    let mut other = r["deposit"].clone();
    other["deliveryHash"] = serde_json::json!(format!("0x{}", "11".repeat(32)));
    assert_eq!(call(&other), ("Argument".into(), 0));
}

/// Role 1 for a payee: the deposit's owner is the request's `a_k` (`rightPair` rebuilt from this seed's `ρ` for that
/// owner); the self-deposit shown for X is refused, and (feature `vectors`, which rebuilds X's deposit) X's deposit is
/// attested for X only, its attestation the `role1/payee-X` row's.
#[test]
fn role1_payee_deposit_attested_for_its_payee_only() {
    let s = scene();
    let t = typed();
    let x = payee(&t["custody"]["scenario"]["payees"]["X"]).unwrap();
    let r = &t["custody"]["attesting"][0];
    let dom = domain_of(&r["domain"]);
    let call = |dep: &Value, p: Option<&PayeeTerms>| {
        attest_confirmed(
            &s.h,
            &s.a,
            CustodyRecord::Deposit {
                domain: &dom,
                deposit: dep,
                payee: p,
                delivery: &r["delivery"],
                creator: false,
            },
            &terms(&s.h, &s.a, 1),
        )
    };
    assert_eq!(code(call(&r["deposit"], Some(&x))), "Argument");
    #[cfg(feature = "vectors")]
    {
        let dep = &r["deposit"];
        let salt: [u8; 16] = bytes(&dep["salt"]).try_into().unwrap();
        let rho =
            s.h.vectors_rho(2, num(&dep["nonce"]), &salt, &x.a_k)
                .unwrap();
        let pair = zether_pool::tree::words::hash2_word(2, &x.a_k, &rho).unwrap();
        let mut dx = dep.clone();
        dx["rightPair"] = serde_json::json!(format!("0x{}", hex::encode(pair)));
        let row = check_row("role1/payee-X");
        let got = call(&dx, Some(&x)).unwrap();
        assert_eq!(got.attestation, attestation(&row["attestation"]));
        assert_eq!(code(call(&dx, None)), "Argument");
    }
}

/// Role 3's same-seed check on its own: seed B's `a_k` under the record word zero or A's registered hash (the word rule
/// alone passes both), and seed A's own request while B's record landed, each refused with nothing signed; A's own
/// request (the control) signed.
#[test]
fn role3_foreign_seed_refused_whatever_its_word() {
    let s = scene();
    let t = typed();
    let sc = &t["custody"]["scenario"]["requests"];
    let reg_a = registered_a1();
    let reg_b = scaas_ua::keccak256(&bytes(
        &t["custody"]["scenario"]["kemRecords"]["B1"]["kemPk"],
    ));
    let call = |q: &PaymentRequestRecord, reg: &Word| {
        let key = Counting(&s.a, AtomicUsize::new(0));
        let c = code(attest_confirmed(
            &s.h,
            &key,
            CustodyRecord::Request {
                record: q,
                registered: reg,
            },
            &terms(&s.h, &key, 3),
        ));
        (c, key.1.load(Ordering::SeqCst))
    };
    let own = request(&sc["A1"]);
    assert_eq!(call(&own, &reg_a), ("accept".into(), 1));
    for word in [[0u8; 32], reg_a] {
        let mut b = request(&sc["B1"]);
        b.kem_pk_hash = word;
        assert_eq!(call(&b, &reg_a), ("Argument".into(), 0));
    }
    let mut zero = own.clone();
    zero.kem_pk_hash = [0; 32];
    assert_eq!(call(&zero, &reg_b), ("Argument".into(), 0));
}

/// A UA member's key data must hash to its id: B listed with D's key, and an attestation naming B signed by D's key,
/// refused; B's own (the control) verified.
#[test]
fn ua_member_key_data_bound_to_its_id() {
    // D: a secp256k1 key held by the test (Task 16, R3-4: no `ua-rs` route signs a caller's digest under the pool's
    // purpose; before, D was the wallet's imported key signing through `sign_ua`)
    let d_sk = k256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
    let d_pk = k256::PublicKey::from(d_sk.verifying_key());
    let d_kd = k256::elliptic_curve::sec1::ToSec1Point::to_sec1_point(&d_pk, false).as_bytes()[1..]
        .to_vec();
    let mut ms = members();
    let row = check_row("role1/ua");
    let asked = CustodyAsked::Deposit {
        domain: &door_domain(&row["record"]["domain"]),
        deposit: &row["record"]["deposit"],
        payee: None,
    };
    let a = attestation(&row["attestation"]);
    assert_eq!(outcome(check(&[], &ms, &asked, &a)).0, "verified");
    let b = ms.iter_mut().find(|m| m.id == a.member).unwrap();
    b.key_data = d_kd;
    let m = scaas_ua::ua_message(
        0x0108,
        &scaas_ua::purpose_tag("zether-pool").unwrap(),
        &custody_digest(&a),
    )
    .unwrap();
    let (sig, rec) = d_sk.sign_prehash_recoverable(&m);
    let mut signature = sig.to_bytes().to_vec();
    signature.push(27 + rec.to_byte());
    let by_d = CustodyAttestation {
        signature,
        ..a.clone()
    };
    assert_eq!(code(check(&[], &ms, &asked, &by_d)), "Argument");
}

/// `custody_attest` with the record's decoded fields as `custody_decode` gives them, the fields the member confirms
/// (Codex P4-3); a record the rebuild refuses has none, and is refused before they are compared.
fn attest_confirmed(
    h: &scaas_ua::wallet::ZetherPoolSpend,
    key: &dyn scaas_ua::wallet::Signer,
    r: scaas_ua::wallet::CustodyRecord<'_>,
    t: &scaas_ua::wallet::CustodyShown,
) -> scaas_ua::wallet::Result<scaas_ua::wallet::CustodyAttested> {
    let confirmed = h.custody_decode(r).unwrap_or_default();
    h.custody_attest(key, r, t, &confirmed)
}

/// Every leaf of a JSON value, each changed alone (a string's last character, a number + 1, a boolean flipped, a null set).
fn each_leaf_changed(v: &Value) -> Vec<(String, Value)> {
    fn walk(v: &Value, path: &str, root: &Value, out: &mut Vec<(String, Value)>) {
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    walk(x, &format!("{path}/{k}"), root, out)
                }
            }
            Value::Array(a) => {
                for (i, x) in a.iter().enumerate() {
                    walk(x, &format!("{path}/{i}"), root, out)
                }
            }
            leaf => {
                let changed = match leaf {
                    Value::String(s) => {
                        let mut t = s.clone();
                        let last = t.pop().unwrap_or('0');
                        t.push(if last == '0' { '1' } else { '0' });
                        Value::String(t)
                    }
                    Value::Number(n) => serde_json::json!(n.as_u64().unwrap_or(0) + 1),
                    Value::Bool(b) => Value::Bool(!b),
                    _ => serde_json::json!(0),
                };
                let mut r = root.clone();
                *r.pointer_mut(path).unwrap() = changed;
                out.push((path.to_string(), r));
            }
        }
    }
    let mut out = Vec::new();
    walk(v, "", v, &mut out);
    out
}
