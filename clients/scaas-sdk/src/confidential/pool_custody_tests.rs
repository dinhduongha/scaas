// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether anonymity L4 Task 15: group custody through the SDK (ZAP-0053's vectors, `zether-pool/typed.json` `custody`: an
//! `msig` of A, B and C, seed A `pq_kat`). UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]
use super::*;
use crate::confidential::pool::rows_tests::{bytes, load};
use crate::confidential::pool::{open_set, spend};
use crate::confidential::pool_store::by_id::shelf;
use crate::confidential::pool_store::tests::{with_seed, Recording};
use crate::confidential::pool_store::Scope;
use crate::Sdk;
use scaas_ua::wallet::{KeyRef, Network, SignRequest};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

fn custody() -> Value {
    load("zether-pool/typed.json")["custody"].clone()
}

fn w(v: &Value) -> W {
    bytes(v).try_into().unwrap()
}

/// The scenario's `msig` as a cosigner read it, with a row's own structures or members where it has them.
fn group(c: &Value, row: &Value) -> Group {
    let sc = &c["scenario"];
    let bare = |m: &Value| json!({"kind": m["kind"], "id": m["id"], "keyData": m["keyData"]});
    let read = row.get("membersRead").unwrap_or(&sc["members"]);
    Group {
        msig: w(&sc["msig"]),
        first: sc["first"].as_str().unwrap().into(),
        structures: row.get("structures").cloned().unwrap_or(json!([])),
        members: read.as_array().unwrap().iter().map(bare).collect(),
    }
}

/// A vector's attestation as `ua-rs` gives and takes it.
fn att(a: &Value) -> Value {
    let m = &a["message"];
    json!({"msig": m["msig"], "member": m["member"], "role": m["role"], "recordDigest": m["recordDigest"],
        "signature": a["signature"]})
}

fn row<'a>(c: &'a Value, name: &str) -> &'a Value {
    let mut rows = c["checks"].as_array().unwrap().iter();
    rows.find(|r| r["name"] == name).unwrap()
}

/// The request record of the scenario whose digest a role-3 row asks about.
fn request(c: &Value, r: &Value) -> Value {
    let all = c["scenario"]["requests"].as_object().unwrap().values();
    let digest = |q: &Value| {
        scaas_ua::ua_portable::PaymentRequestRecord {
            ua: w(&q["ua"]),
            family: 1,
            chain_uid: w(&q["chainUid"]),
            token: bytes(&q["token"]).try_into().unwrap(),
            seq: q["seq"].as_u64().unwrap() as u32,
            kem_version: q["kemVersion"].as_u64().unwrap(),
            kem_pk_hash: w(&q["kemPkHash"]),
            k: q["k"].as_u64().unwrap() as u32,
            a_k: bytes(&q["aK"]),
        }
        .digest()
        .unwrap()
    };
    let mut all = all.filter(|q| digest(q) == w(&r["asked"]));
    all.next().expect("the row's request").clone()
}

/// The scenario's KEM record whose digest `a` attests, in the door's fields.
fn kem_record(c: &Value, a: &Value) -> Value {
    let all = c["scenario"]["kemRecords"].as_object().unwrap().values();
    let full = all.map(|r| {
        let mut r = r.clone();
        r["kemPkHash"] = json!(hex(&scaas_ua::keccak256(&bytes(&r["kemPk"]))));
        r
    });
    let digest = |r: &Value| {
        let v = r["version"].as_u64().unwrap();
        scaas_ua::ua_portable::payment_kem_record_digest(&w(&r["ua"]), 1, v, &bytes(&r["kemPk"]))
            .unwrap()
    };
    let mut full = full.filter(|r| digest(r) == w(&a["recordDigest"]));
    full.next().expect("the attested record")
}

fn asked(c: &Value, r: &Value) -> Asked {
    match r["role"].as_u64().unwrap() {
        1 => Asked::Deposit {
            domain: r["record"]["domain"].clone(),
            deposit: r["record"]["deposit"].clone(),
            payee: Some(r["payee"].clone()).filter(|p| !p.is_null()),
        },
        2 => Asked::KemVersion {
            record: r["record"].clone(),
        },
        _ => Asked::Request {
            record: request(c, r),
            registered: w(&r["registeredKemPkHash"]),
        },
    }
}

/// A cosigner: a wallet of its own with the pool handle of the `msig`.
struct Cosigner {
    sdk: Arc<Sdk>,
    seed: String,
    h: ZetherPoolSpend,
    _set: Arc<crate::vault::OpenSeed>,
}

async fn cosigner(c: &Value) -> Cosigner {
    let (sdk, seed) = with_seed(Arc::new(Recording::default())).await;
    let sc = &c["scenario"];
    let token = bytes(&sc["token"]).try_into().unwrap();
    let (_set, h) = spend(&sdk, &seed, w(&sc["msig"]), w(&sc["chainUid"]), token).unwrap();
    Cosigner { sdk, seed, h, _set }
}

impl Cosigner {
    async fn at(&self, g: &Group) -> Shelf<'_> {
        shelf(&self.sdk, &self.seed, &Scope::Ua { ua: g.msig }).await
    }
    async fn check(&self, g: &Group, q: &Asked, a: &Value) -> Result<ZetherAnonCustody, SdkError> {
        check(&self.at(g).await, &self.h, g, q, a).await
    }
    /// The approval of the version whose record `a` attests.
    async fn approve(&self, c: &Value, a: &Value) -> Result<(), SdkError> {
        let q = Asked::KemVersion {
            record: kem_record(c, a),
        };
        let g = group(c, &json!({}));
        approve_version(&self.at(&g).await, &self.h, &g, &q, a).await
    }
}

/// Every `checks` row through the SDK, its `kept` attestation the one this cosigner approved: the member shown is the
/// attestation's, a refusal is `CustodyAttestationRefused`, and with none that counts the member is not verified.
#[tokio::test(flavor = "multi_thread")]
async fn custody_check_rows() {
    let c = custody();
    let mut seen = std::collections::BTreeMap::new();
    for r in c["checks"].as_array().unwrap() {
        let name = r["name"].as_str().unwrap();
        let me = cosigner(&c).await;
        if let Some(k) = r.get("kept").filter(|k| !k.is_null()) {
            me.approve(&c, &att(k)).await.unwrap();
        }
        let (g, q) = (group(&c, r), asked(&c, r));
        let got = me.check(&g, &q, &att(&r["attestation"])).await;
        let outcome = r["outcome"].as_str().unwrap();
        *seen.entry(outcome).or_insert(0) += 1;
        match outcome {
            "verified" => {
                let got = got.unwrap_or_else(|e| panic!("{name}: {e:?}"));
                assert_eq!(got.member.as_deref(), r["member"].as_str(), "{name}");
                assert_eq!(u64::from(got.role), r["role"].as_u64().unwrap());
                if got.role > 1 {
                    use ZetherAnonCustodian::{Member, Nobody};
                    let who = (got.spends, got.recovers, got.ragequits);
                    assert_eq!(who, (Member, Member, Nobody), "{name}: who holds it");
                }
            }
            "notVerified" => assert_eq!(got.unwrap().member, None, "{name}"),
            _ => assert_eq!(
                got.unwrap_err().code(),
                "CustodyAttestationRefused",
                "{name}"
            ),
        }
    }
    assert!(seen["verified"] >= 8 && seen["Argument"] >= 12 && seen["notVerified"] == 2);
}

/// Role 1 binds the payee (controller call 298): another payee's valid request, then the group itself, in the place of the
/// builder's is refused; the builder's own is shown as the attested payee, who alone spends it.
#[tokio::test(flavor = "multi_thread")]
async fn role1_check_refuses_a_swapped_request() {
    use ZetherAnonCustodian::{Group as TheGroup, Member, Payee};
    let c = custody();
    let me = cosigner(&c).await;
    let r = row(&c, "role1/payee-X");
    let (g, a) = (group(&c, r), att(&r["attestation"]));
    let with = |payee: Option<&Value>| Asked::Deposit {
        domain: r["record"]["domain"].clone(),
        deposit: r["record"]["deposit"].clone(),
        payee: payee.cloned(),
    };
    let x = &c["scenario"]["payees"]["X"];
    let y = &c["scenario"]["payees"]["Y"];
    for (what, payee) in [("another payee", Some(y)), ("the group itself", None)] {
        let got = me.check(&g, &with(payee), &a).await;
        assert_eq!(
            got.unwrap_err().code(),
            "CustodyAttestationRefused",
            "{what}"
        );
    }
    let got = me.check(&g, &with(Some(x)), &a).await.unwrap();
    assert_eq!(got.payee.as_deref(), x["recipient"].as_str());
    assert_eq!(
        (got.spends, got.recovers, got.ragequits),
        (Payee, Member, TheGroup)
    );
    let own = row(&c, "role1/native");
    let got = me
        .check(&g, &asked(&c, own), &att(&own["attestation"]))
        .await
        .unwrap();
    assert_eq!((got.payee, got.spends), (None, Member));
}

/// Two members each propose version 1 and either lands: the cosigner's approval counts only for the one it approved, kept
/// over a reopen; approving both, each counts for its own record. A role-2 attestation handed with a request is not read.
#[tokio::test(flavor = "multi_thread")]
async fn custody_kept_for_the_landed_version() {
    let c = custody();
    let g = group(&c, &json!({}));
    let (ka, kb) = (
        att(&row(&c, "role2/native")["attestation"]),
        att(&row(&c, "role2/ua")["attestation"]),
    );
    // A's request under A's version, and B's under B's (`role3/A-for-a-version-B-made` asks the second with A's attestation)
    let a = row(&c, "role3/native");
    let lost = row(&c, "role3/landed-B-kept-A");
    let me = cosigner(&c).await;
    // nothing approved yet: the member is not verified
    let none = me.check(&g, &asked(&c, a), &att(&a["attestation"])).await;
    assert_eq!(none.unwrap().member, None, "none kept");
    me.approve(&c, &ka).await.unwrap();
    let won = me.check(&g, &asked(&c, a), &att(&a["attestation"])).await;
    assert_eq!(won.unwrap().member.as_deref(), ka["member"].as_str());
    let got = me
        .check(&g, &asked(&c, lost), &att(&lost["attestation"]))
        .await;
    assert_eq!(got.unwrap().member, None, "the losing proposal's approval");
    // the other approved too: A's still counts under A's record, and B's version refuses A
    me.approve(&c, &kb).await.unwrap();
    let won = me.check(&g, &asked(&c, a), &att(&a["attestation"])).await;
    assert_eq!(
        won.unwrap().member.as_deref(),
        ka["member"].as_str(),
        "both kept"
    );
    let got = me
        .check(&g, &asked(&c, lost), &att(&lost["attestation"]))
        .await;
    assert_eq!(
        got.unwrap_err().code(),
        "CustodyAttestationRefused",
        "A's attestation under B's landed version"
    );
    // not approved: a role-2 attestation of another record
    let q = Asked::KemVersion {
        record: kem_record(&c, &kb),
    };
    let r = approve_version(&me.at(&g).await, &me.h, &g, &q, &ka).await;
    assert_eq!(r.unwrap_err().code(), "CustodyAttestationRefused");
}

/// Review S4-11: the version an approval is kept under is the record's own. B's version 7 under another number is no longer the
/// record B attested: refused, nothing kept; the record itself is kept for 7, and A's request at 7 is held to it.
#[tokio::test(flavor = "multi_thread")]
async fn custody_kept_under_the_records_own_version() {
    let c = custody();
    let g = group(&c, &json!({}));
    // `role3/A-for-a-version-B-made`: A's request under B's version 7, with B's role-2 attestation as the one kept
    let r = row(&c, "role3/A-for-a-version-B-made");
    let b7 = att(&r["kept"]);
    let me = cosigner(&c).await;
    let mut record = kem_record(&c, &b7);
    assert_eq!(record["version"], 7);
    record["version"] = json!(1);
    let q = Asked::KemVersion { record };
    let e = approve_version(&me.at(&g).await, &me.h, &g, &q, &b7).await;
    assert_eq!(e.unwrap_err().code(), "CustodyAttestationRefused");
    let ask = || async { me.check(&g, &asked(&c, r), &att(&r["attestation"])).await };
    assert_eq!(ask().await.unwrap().member, None, "nothing kept");
    me.approve(&c, &b7).await.unwrap();
    assert_eq!(ask().await.unwrap_err().code(), "CustodyAttestationRefused");
}

/// Counts what the key is asked to sign.
struct Counting<'a>(&'a dyn Signer, AtomicUsize);
impl Signer for Counting<'_> {
    fn key_ref(&self) -> KeyRef {
        self.0.key_ref()
    }
    fn sign_request(&self, r: &SignRequest) -> scaas_ua::wallet::Result<Vec<u8>> {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.sign_request(r)
    }
    fn wallet_store(&self) -> Option<scaas_ua::wallet::StoreId> {
        self.0.wallet_store()
    }
}

/// Every `attesting` row on seed A's handle, signed by member A: its own three attested and taken by a cosigner's check,
/// another seed's record `Argument` with nothing signed.
#[tokio::test(flavor = "multi_thread")]
async fn custody_attest_rows() {
    let c = custody();
    let me = cosigner(&c).await;
    let set = open_set(&me.sdk, &me.seed).unwrap();
    let sk = scaas_ua::keccak256(b"custody.key.A");
    let key = set.wallet.import_native_key(Network::Evm, &sk).unwrap();
    let a = w(&row(&c, "role1/native")["member"]);
    let msig = w(&c["scenario"]["msig"]);
    let mut signed = vec![];
    for r in c["attesting"].as_array().unwrap() {
        let name = r["name"].as_str().unwrap();
        let role = r["role"].as_u64().unwrap() as u8;
        let mut rec = r.get("record").cloned().unwrap_or_default();
        let d = &r["domain"];
        let domain = json!({"contract": d["verifyingContract"], "chainId": d["chainId"], "chainUid": d["salt"]});
        let record = match role {
            1 => json!({"deposit": {"domain": domain, "deposit": r["deposit"], "payee": null,
                "delivery": r["delivery"], "creator": false}}),
            2 => {
                let h = scaas_ua::keccak256(&bytes(&rec["kemPk"]));
                rec["kemPkHash"] = json!(hex(&h));
                json!({"kemRecord": rec})
            }
            _ => json!({"request": {"record": rec,
                "registered": row(&c, "role3/native")["registeredKemPkHash"]}}),
        };
        let k = Counting(&key, AtomicUsize::new(0));
        // what the member confirms: the decoded record, none for a record of another seed (refused before it is compared)
        let shown = decode(&me.h, &record);
        let confirmed = shown.as_ref().cloned().unwrap_or_default();
        let got = attest(&me.h, &k, &msig, &a, role, &record, &confirmed);
        let n = k.1.load(Ordering::SeqCst);
        if r["outcome"] == "Argument" {
            assert_eq!((got.unwrap_err().code(), n), ("Argument", 0), "{name}");
            assert_eq!(shown.unwrap_err().code(), "Argument", "{name}: shown");
            continue;
        }
        // nothing signed before the member confirmed these very fields
        let k2 = Counting(&key, AtomicUsize::new(0));
        for other in [json!({}), Value::Null] {
            let e = attest(&me.h, &k2, &msig, &a, role, &record, &other);
            assert_eq!(e.unwrap_err().code(), "Argument", "{name}: {other}");
        }
        assert_eq!(k2.1.load(Ordering::SeqCst), 0, "{name}: unconfirmed");
        let got = got.unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(n, 1, "{name}");
        assert_eq!(
            got["attestation"]["recordDigest"], r["recordDigest"],
            "{name}"
        );
        assert_eq!(got["record"]["role"], role, "{name}");
        assert_eq!(got["record"]["record"], confirmed, "{name}");
        let twin = att(&row(&c, &format!("role{role}/native"))["attestation"]);
        assert_eq!(got["attestation"], twin, "{name}: a cosigner's row");
        signed.push(role);
    }
    assert_eq!(signed, [1, 2, 3]);
}
