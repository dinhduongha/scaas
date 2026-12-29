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
use crate::confidential::pool_deposit::tests::D;
use crate::confidential::pool_receive::tests::code;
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
        check(Some((&self.at(g).await, &self.h)), g, q, a).await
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
            _ => assert_eq!(code(got), "CustodyAttestationRefused", "{name}"),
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
        assert_eq!(code(got), "CustodyAttestationRefused", "{what}");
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
        code(got),
        "CustodyAttestationRefused",
        "A's attestation under B's landed version"
    );
    // not approved: a role-2 attestation of another record
    let q = Asked::KemVersion {
        record: kem_record(&c, &kb),
    };
    let r = approve_version(&me.at(&g).await, &me.h, &g, &q, &ka).await;
    assert_eq!(code(r), "CustodyAttestationRefused");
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
    assert_eq!(code(e), "CustodyAttestationRefused");
    let ask = || async { me.check(&g, &asked(&c, r), &att(&r["attestation"])).await };
    assert_eq!(ask().await.unwrap().member, None, "nothing kept");
    me.approve(&c, &b7).await.unwrap();
    assert_eq!(code(ask().await), "CustodyAttestationRefused");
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
            assert_eq!((code(got), n), ("Argument", 0), "{name}");
            assert_eq!(code(shown), "Argument", "{name}: shown");
            continue;
        }
        // nothing signed before the member confirmed these very fields
        let k2 = Counting(&key, AtomicUsize::new(0));
        for other in [json!({}), Value::Null] {
            let e = attest(&me.h, &k2, &msig, &a, role, &record, &other);
            assert_eq!(code(e), "Argument", "{name}: {other}");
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

// --- L6 Task 24: the public calls, the `msig` read from the chain's registry ---

#[cfg(feature = "account")]
pub(crate) mod public {
    use super::*;
    use crate::confidential::pool_custody::ZetherAnonCustodian as Who;
    use crate::confidential::pool_deposit::{ZetherAnonDepositPublic, ZetherAnonGroupDeposit};
    use crate::confidential::pool_read::tests::fake_chain::Fake;
    use crate::confidential::pool_read::tests::{forget, log, publish, register, REGISTRY};
    use crate::confidential::pool_view::{ZetherAnonTier, ZetherAnonViewScope};
    use crate::confidential::Confidential;
    use crate::op::addr20;
    use crate::op::{KeyRef, MsigSlot};
    use scaas_ua::ua_portable::{MsigMember, MsigStructure};

    pub(crate) const P256: u16 = 0x0108;
    const EOA: u16 = 0x0001;

    /// The seed's own native EVM key, or its P-256 key `i`.
    pub(crate) fn key(seed: &str, i: Option<u32>) -> KeyRef {
        match i {
            None => KeyRef::Native {
                seed: seed.into(),
                network: "evm".into(),
                index: 0,
            },
            Some(index) => KeyRef::Ua {
                seed: seed.into(),
                kind: P256,
                account: 0,
                index,
            },
        }
    }

    /// The `msig` 2 of 3 of the seed's native key and its P-256 keys 1 and 2, on the fake chain's registry; `extra`: its
    /// P-256 key `n` as a later member.
    pub(crate) struct M {
        pub ua: W,
        pub first: Vec<u8>,
        /// each slot's key ([`key`]), in slot order
        pub keys: Vec<Option<u32>>,
        /// each UA member's key data by id
        pub data: Vec<(W, Vec<u8>)>,
    }

    fn member_of(d: &D, i: Option<u32>) -> (MsigMember, Option<Vec<u8>>) {
        let set = open_set(&d.r.s, &d.r.seed).unwrap();
        let (kind, id, data) = match i {
            None => {
                let k = set.wallet.native_key(Network::Evm, 0, None).unwrap();
                let a = addr20(&k.address().unwrap().to_ascii_lowercase()).unwrap();
                (EOA, crate::confidential::words::pad(&a), None)
            }
            Some(i) => {
                let k = set.wallet.ua_key(P256, 0, i).unwrap();
                (P256, k.ua().unwrap(), Some(k.key_data()))
            }
        };
        let m = MsigMember {
            kind,
            id,
            weight: 1,
        };
        (m, data)
    }

    /// Puts `rows` in the place of the registry's answers to the same calls.
    pub(crate) fn answers(c: &Fake, rows: Vec<(String, String)>) {
        let mut c = c.lock().unwrap();
        for (call, out) in rows {
            c.answers.retain(|(_, p, _)| *p != call);
            c.answers.push((REGISTRY.into(), call, out));
        }
    }

    /// `registrationOf(ua)`: the key data `kd` of the kind `kind`.
    pub(crate) fn registration(ua: &W, kind: u16, kd: &[u8]) -> (String, String) {
        let sel = &scaas_ua::keccak256(b"registrationOf(bytes32)")[..4];
        let n = |x: usize| format!("{x:064x}");
        let mut body = alloy::hex::encode(kd);
        while !body.len().is_multiple_of(64) {
            body.push('0');
        }
        (
            format!("{}{}", hex(sel), &hex(ua)[2..]),
            format!("0x{}{}{}{body}", n(kind.into()), n(0x40), n(kd.len())),
        )
    }

    impl M {
        pub(crate) fn new(d: &D) -> M {
            let mut all: Vec<_> = [None, Some(1), Some(2)]
                .into_iter()
                .map(|i| (member_of(d, i), i))
                .collect();
            all.sort_by_key(|((m, _), _)| m.id);
            let first = MsigStructure {
                threshold: 2,
                members: all.iter().map(|((m, _), _)| *m).collect(),
            }
            .key_data();
            let m = M {
                ua: scaas_ua::derive_ua(0x0120, &first, false).unwrap(),
                first,
                keys: all.iter().map(|(_, i)| *i).collect(),
                data: all
                    .into_iter()
                    .filter_map(|((m, k), _)| Some((m.id, k?)))
                    .collect(),
            };
            let rows = m.data.iter().map(|(id, k)| registration(id, P256, k));
            answers(&d.r.c, rows.collect());
            m.now(d, &m.first.clone(), 0, 0b111);
            register(&d.r.c, &m.ua, 0x0120);
            m
        }

        /// The registry's record of it: `now` its current structure at `version`, these slots enabled, every one accepted.
        pub(crate) fn now(&self, d: &D, now: &[u8], version: u64, enabled: u64) {
            let r = crate::account::msig::tests::record_answers;
            answers(&d.r.c, r(&self.first, now, version, enabled, 0b1111));
        }

        /// The slot of the member key `i`.
        pub(crate) fn at(&self, i: Option<u32>) -> u16 {
            self.keys.iter().position(|k| *k == i).unwrap() as u16
        }

        pub(crate) fn slot(&self, seed: &str, i: Option<u32>) -> MsigSlot {
            MsigSlot::Member {
                index: self.at(i),
                key: key(seed, i),
            }
        }

        pub(crate) fn signer(&self, slots: Vec<MsigSlot>) -> KeyRef {
            KeyRef::Msig {
                ua: hex(&self.ua),
                slots,
            }
        }

        /// A deposit of `v` by it, for itself, no slot named.
        pub(crate) fn deposit(&self, d: &D, v: u64) -> ZetherAnonDepositPublic {
            ZetherAnonDepositPublic {
                key: self.signer(vec![]),
                ..d.public(v)
            }
        }

        pub(crate) fn attesting(
            &self,
            d: &D,
            i: Option<u32>,
            record: ZetherAnonCustodyRecord,
        ) -> ZetherAnonCustodyAttest {
            ZetherAnonCustodyAttest {
                seed: d.r.seed.clone(),
                key: key(&d.r.seed, i),
                chain: "local".into(),
                token: d.r.token.clone(),
                msig: hex(&self.ua),
                record,
                confirmed: None,
            }
        }

        /// The attestation of `record` by the member `i`, shown and then confirmed.
        pub(crate) async fn attested(
            &self,
            d: &D,
            i: Option<u32>,
            record: &ZetherAnonCustodyRecord,
        ) -> ZetherAnonCustodyAttestation {
            let api = d.r.api();
            let mut q = self.attesting(d, i, record.clone());
            let shown = api.zether_anon_custody_attest(q.clone(), None).await;
            let shown = shown.unwrap();
            assert_eq!(shown.attestation, None, "nothing signed yet");
            q.confirmed = Some(shown.shown);
            let out = api.zether_anon_custody_attest(q, None).await.unwrap();
            out.attestation.expect("confirmed")
        }

        pub(crate) fn asking(
            &self,
            d: &D,
            record: &ZetherAnonCustodyRecord,
            a: &ZetherAnonCustodyAttestation,
        ) -> ZetherAnonCustodyCheck {
            ZetherAnonCustodyCheck {
                seed: d.r.seed.clone(),
                chain: "local".into(),
                token: d.r.token.clone(),
                msig: hex(&self.ua),
                record: record.clone(),
                attestation: a.clone(),
                approve: false,
            }
        }
    }

    pub(crate) async fn proposed(
        api: &Confidential,
        q: &ZetherAnonDepositPublic,
        builder: Option<&str>,
    ) -> ZetherAnonGroupDeposit {
        let r = api.zether_anon_deposit_propose(q.clone(), builder.map(str::to_owned), true, None);
        r.await.unwrap()
    }

    /// Role 1's record of the deposit `q` its builder made as `built`.
    pub(crate) fn record(
        q: &ZetherAnonDepositPublic,
        built: &ZetherAnonGroupDeposit,
    ) -> ZetherAnonCustodyRecord {
        ZetherAnonCustodyRecord::Deposit {
            deposit: ZetherAnonCustodyDeposit {
                denomination: q.denomination.clone(),
                payee: q.confirmed.clone(),
                valid_until_block: q.valid_until_block,
                built: built.clone(),
            },
        }
    }

    fn deposit_of(r: &ZetherAnonCustodyRecord) -> ZetherAnonCustodyDeposit {
        match r {
            ZetherAnonCustodyRecord::Deposit { deposit } => deposit.clone(),
            _ => panic!(),
        }
    }

    fn signs(d: &D) -> u32 {
        d.r.s.signs.load(Ordering::SeqCst)
    }

    /// The leaf of `x` as its fields give it: a proposal whose builder states its own changed fields' leaf.
    fn restated(d: &D, m: &M, mut x: ZetherAnonCustodyDeposit) -> ZetherAnonCustodyRecord {
        let at = At::of(&d.r.s, "local", &d.r.token).unwrap();
        let v = free(
            "poolDepositLeaf",
            &json!({"domain": at.domain(), "depositor": hex(&m.ua), "rightPair": x.built.right_pair,
                "denomination": x.denomination.parse::<u64>().unwrap(), "nonce": x.built.nonce}),
        );
        let v = v.unwrap();
        x.built.leaf = v["leaf"].as_str().unwrap().into();
        x.built.label = v["label"].as_str().unwrap().into();
        ZetherAnonCustodyRecord::Deposit { deposit: x }
    }

    /// ZAP-0077's custody row through the public calls: the member is shown the decoded record before it signs and signs only
    /// what its seed built; a UA member and a native one are each read by the check from the registry and named with who can
    /// spend, recover and ragequit; each fact changed alone is `CustodyAttestationRefused`.
    #[tokio::test(flavor = "multi_thread")]
    async fn custody_of_an_msig_deposit() {
        let d = D::new("lineage_bundle", "final").await;
        let m = M::new(&d);
        let api = d.r.api();
        let (payee, h) = d.payee();
        let q = ZetherAnonDepositPublic {
            key: m.signer(vec![]),
            ..d.paying(42, d.request(&h, 3)).await
        };
        let built = proposed(&api, &q, None).await;
        let r = record(&q, &built);
        let refused =
            async |what: &str, r: &ZetherAnonCustodyRecord, a: &ZetherAnonCustodyAttestation| {
                let e = api.zether_anon_custody_check(m.asking(&d, r, a), None);
                assert_eq!(code(e.await), "CustodyAttestationRefused", "{what}");
            };
        for i in [None, Some(1)] {
            let before = signs(&d);
            let shown = api.zether_anon_custody_attest(m.attesting(&d, i, r.clone()), None);
            let shown = shown.await.unwrap().shown;
            assert_eq!(signs(&d), before, "shown first");
            let v: Value = serde_json::from_str(&shown).unwrap();
            let id = member_of(&d, i).0.id;
            assert_eq!(v["msig"], hex(&m.ua));
            assert_eq!((&v["member"], &v["role"]), (&json!(hex(&id)), &json!(1)));
            assert_eq!(v["record"]["payee"]["recipient"], hex(&payee));
            assert_eq!(
                v["record"]["deposit"]["nonce"],
                json!(built.nonce.to_string())
            );
            // another text than the one shown: nothing signed
            let mut other = v.clone();
            other["record"]["payee"]["k"] = json!(4);
            let mut role = v.clone();
            role["role"] = json!(2);
            for c in [other.to_string(), role.to_string(), "{}".into(), "x".into()] {
                let mut q = m.attesting(&d, i, r.clone());
                q.confirmed = Some(c);
                let e = api.zether_anon_custody_attest(q, None).await;
                assert_eq!((code(e), signs(&d)), ("Argument", before));
            }
            let a = m.attested(&d, i, &r).await;
            assert_eq!(signs(&d), before + 1);
            let c = api.zether_anon_custody_check(m.asking(&d, &r, &a), None);
            let c = c.await.expect("the control");
            assert_eq!(c.member, Some(hex(&id)));
            assert_eq!(c.payee, Some(hex(&payee)));
            let who = (c.spends, c.recovers, c.ragequits);
            assert_eq!(who, (Who::Payee, Who::Member, Who::Group));

            let mut bad = a.clone();
            let mut sig = bytes(&json!(a.signature));
            sig[5] ^= 1;
            bad.signature = hex(&sig);
            refused("a signature not under the member's key", &r, &bad).await;
            let another = member_of(&d, if i.is_none() { Some(1) } else { None }).0.id;
            let named = ZetherAnonCustodyAttestation {
                member: hex(&another),
                ..a.clone()
            };
            refused("another member's name", &r, &named).await;
            let named = ZetherAnonCustodyAttestation {
                role: 2,
                ..a.clone()
            };
            refused("another role's number", &r, &named).await;
            // the record: one field of the deposit another, its leaf stated as that deposit's
            let x = deposit_of(&r);
            let with = |f: &dyn Fn(&mut ZetherAnonCustodyDeposit)| {
                let mut x = x.clone();
                f(&mut x);
                restated(&d, &m, x)
            };
            let own = d.paying(42, d.request(&h, 4)).await.confirmed;
            for (what, r) in [
                ("the denomination", with(&|x| x.denomination = "43".into())),
                ("another request", with(&|x| x.payee = own.clone())),
                ("self", with(&|x| x.payee = None)),
                ("the next counter", with(&|x| x.built.nonce += 1)),
                (
                    "the delivery",
                    with(&|x| {
                        x.built.delivery.sealed_note =
                            x.built.delivery.sealed_note.replacen("0x", "0x00", 1)
                    }),
                ),
                ("the last block", with(&|x| x.valid_until_block += 1)),
            ] {
                refused(what, &r, &a).await;
            }
        }
        // a record another seed built is attested by none of its own keys: here, one whose right pair is not this seed's
        let mut x = deposit_of(&r);
        x.built.right_pair = hex(&crate::confidential::words::be(7));
        let before = signs(&d);
        let e = api.zether_anon_custody_attest(m.attesting(&d, None, restated(&d, &m, x)), None);
        assert_eq!((code(e.await), signs(&d)), ("Argument", before));
        // a leaf that is not the deposit's is refused by name in both calls
        let mut x = deposit_of(&r);
        x.built.leaf = hex(&crate::confidential::words::be(7));
        let x = ZetherAnonCustodyRecord::Deposit { deposit: x };
        let e = api.zether_anon_custody_attest(m.attesting(&d, None, x.clone()), None);
        assert_eq!((code(e.await), signs(&d)), ("LeafMismatch", before));
        let a = m.attested(&d, None, &r).await;
        let e = api.zether_anon_custody_check(m.asking(&d, &x, &a), None);
        assert_eq!(code(e.await), "LeafMismatch");
    }

    /// The seed's native member's signature over the custody statement of these words, whatever they are.
    fn stating(d: &D, msig: &W, role: u8, digest: &str) -> ZetherAnonCustodyAttestation {
        let set = open_set(&d.r.s, &d.r.seed).unwrap();
        let k = set.wallet.native_key(Network::Evm, 0, None).unwrap();
        let member = hex(&member_of(d, None).0.id);
        let t = json!({"msig": hex(msig), "member": member, "role": role, "recordDigest": digest});
        let t = free("poolTypedCustody", &t).unwrap();
        let sig = k.sign_digest(&w(&t["digest"]), scaas_ua::wallet::AllowRawDigest);
        ZetherAnonCustodyAttestation {
            msig: hex(msig),
            member,
            role,
            record_digest: digest.into(),
            signature: hex(&sig.unwrap()),
        }
    }

    /// Who is a member is the registry's word at a final block: a stranger's key and an attestation of another `msig` with the
    /// same member are refused; a member `updateMsig` disabled after it attested is refused, one it added before is taken.
    /// Every read of the check is of that one block.
    #[tokio::test(flavor = "multi_thread")]
    async fn custody_members_are_the_registrys() {
        let d = D::new("lineage_bundle", "final").await;
        let m = M::new(&d);
        let api = d.r.api();
        let q = m.deposit(&d, 42);
        let built = proposed(&api, &q, None).await;
        let r = record(&q, &built);
        let ask = async |a: &ZetherAnonCustodyAttestation| {
            api.zether_anon_custody_check(m.asking(&d, &r, a), None)
                .await
        };
        let a = m.attested(&d, Some(1), &r).await;
        let c = ask(&a).await.expect("the control");
        assert_eq!(
            (c.spends, c.payee),
            (Who::Member, None),
            "a deposit for itself"
        );

        // P-256 key 3: registered, and no member
        let (added, data) = member_of(&d, Some(3));
        answers(&d.r.c, vec![registration(&added.id, P256, &data.unwrap())]);
        let stranger = m.attested(&d, Some(3), &r).await;
        assert_eq!(code(ask(&stranger).await), "CustodyAttestationRefused");
        // `updateMsig` adds it
        let mut s = MsigStructure::from_key_data(&m.first).unwrap();
        s.members.push(added);
        m.now(&d, &s.key_data(), 1, 0b1111);
        let c = ask(&stranger).await.expect("added before it attested");
        assert_eq!(c.member, Some(stranger.member.clone()));
        assert!(ask(&a).await.is_ok(), "the first members stay");
        // and disables the attesting one
        m.now(&d, &s.key_data(), 2, 0b1111 & !(1 << m.at(Some(1))));
        assert_eq!(code(ask(&a).await), "CustodyAttestationRefused");
        assert!(ask(&stranger).await.is_ok(), "the control");
        m.now(&d, &m.first, 0, 0b111);
        assert!(ask(&a).await.is_ok(), "the control");

        // another `msig`, 1 of the same members, holds the same record's digest under its own id
        let mut one = MsigStructure::from_key_data(&m.first).unwrap();
        one.threshold = 1;
        let other = M {
            ua: scaas_ua::derive_ua(0x0120, &one.key_data(), false).unwrap(),
            first: one.key_data(),
            keys: m.keys.clone(),
            data: m.data.clone(),
        };
        other.now(&d, &other.first, 0, 0b111);
        register(&d.r.c, &other.ua, 0x0120);
        let q2 = other.deposit(&d, 42);
        let r2 = record(&q2, &proposed(&api, &q2, None).await);
        let foreign = other.attested(&d, Some(1), &r2).await;
        let e = api.zether_anon_custody_check(other.asking(&d, &r2, &foreign), None);
        assert!(e.await.is_ok(), "the control");
        assert_eq!(code(ask(&foreign).await), "CustodyAttestationRefused");
        let renamed = ZetherAnonCustodyAttestation {
            msig: hex(&m.ua),
            ..foreign
        };
        assert_eq!(code(ask(&renamed).await), "CustodyAttestationRefused");
        // the member's own signature over a statement of the right record that names the other `msig`, or another role
        let own = m.attested(&d, None, &r).await;
        let digest = &own.record_digest;
        assert_eq!(stating(&d, &m.ua, 1, digest), own);
        assert!(ask(&own).await.is_ok(), "the control");
        for (what, x) in [
            ("another msig", stating(&d, &other.ua, 1, digest)),
            ("another role", stating(&d, &m.ua, 2, digest)),
            ("another role", stating(&d, &m.ua, 3, digest)),
        ] {
            assert_eq!(code(ask(&x).await), "CustodyAttestationRefused", "{what}");
        }
        // no `msig` of that id
        let mut q = m.asking(&d, &r, &a);
        q.msig = hex(&[9; 32]);
        assert!(api.zether_anon_custody_check(q, None).await.is_err());

        forget(&d.r.c);
        ask(&a).await.unwrap();
        let blocks: std::collections::BTreeSet<String> = log(&d.r.c)
            .iter()
            .filter(|r| r["method"] == "eth_call")
            .map(|r| r["params"][1].to_string())
            .collect();
        assert_eq!(blocks.len(), 1, "one block: {blocks:?}");
        let last = d.r.c.lock().unwrap().finalized;
        let last = crate::confidential::pool_read::tests::fake_chain::hash_of(last);
        assert!(blocks.first().unwrap().contains(&last), "a final one");
    }

    /// Roles 2 and 3 through the public calls: a version's attestation is kept only by `approve`, and a published request is
    /// held to it and to the hash the registry holds; another member's version refuses the request, none kept verifies no one.
    #[tokio::test(flavor = "multi_thread")]
    async fn custody_of_a_version_and_its_request() {
        let d = D::new("lineage_bundle", "final").await;
        let m = M::new(&d);
        let api = d.r.api();
        let set = open_set(&d.r.s, &d.r.seed).unwrap();
        let k = set.wallet.payment_kem_key(m.ua, 1, 1).unwrap();
        let version = ZetherAnonCustodyRecord::KemVersion {
            version: 1,
            kem_pk: hex(&k.kem_pk()),
            kem_pk_hash: hex(&k.kem_pk_hash()),
        };
        publish(&d.r.c, &m.ua, &[(1, k.kem_pk_hash())]);
        let at = At::of(&d.r.s, "local", &d.r.token).unwrap();
        let (_, h) = spend(&d.r.s, &d.r.seed, m.ua, at.chain_uid, at.token).unwrap();
        let q = h.issue_request(1, 3, &k.kem_pk_hash()).unwrap();
        let request = ZetherAnonCustodyRecord::Request {
            seq: 0,
            kem_version: 1,
            kem_pk_hash: hex(&[0; 32]),
            k: 3,
            a_k: q["aK"].as_str().unwrap().into(),
        };
        let a2 = m.attested(&d, None, &version).await;
        let a3 = m.attested(&d, None, &request).await;
        let ask = async |q: ZetherAnonCustodyCheck| api.zether_anon_custody_check(q, None).await;
        let named = Some(a2.member.clone());
        assert_eq!(ask(m.asking(&d, &request, &a3)).await.unwrap().member, None);
        // looked at, not approved: nothing is kept
        let c = ask(m.asking(&d, &version, &a2)).await.unwrap();
        assert_eq!((c.member, c.ragequits), (named.clone(), Who::Nobody));
        assert_eq!(ask(m.asking(&d, &request, &a3)).await.unwrap().member, None);
        // an attestation of the other record keeps nothing either
        let approve = |record, a| ZetherAnonCustodyCheck {
            approve: true,
            ..m.asking(&d, record, a)
        };
        let e = ask(approve(&version, &a3)).await;
        assert_eq!(code(e), "CustodyAttestationRefused");
        assert_eq!(code(ask(approve(&request, &a3)).await), "Argument");
        assert_eq!(ask(m.asking(&d, &request, &a3)).await.unwrap().member, None);
        ask(approve(&version, &a2)).await.unwrap();
        let c = ask(m.asking(&d, &request, &a3)).await.unwrap();
        assert_eq!((c.member, c.spends), (named.clone(), Who::Member));
        // the other member's attestation of the same request: the version is not its own
        let other = m.attested(&d, Some(1), &request).await;
        let e = ask(m.asking(&d, &request, &other)).await;
        assert_eq!(code(e), "CustodyAttestationRefused");
        // the registry holds another key for the version: the approval kept counts for none
        publish(&d.r.c, &m.ua, &[(1, [5; 32])]);
        assert_eq!(ask(m.asking(&d, &request, &a3)).await.unwrap().member, None);
    }

    /// `AnonTierRefused` on a view key for all that signs, builds or keeps; the check itself answers there.
    #[tokio::test(flavor = "multi_thread")]
    async fn custody_on_a_view_key() {
        let d = D::new("lineage_bundle", "final").await;
        let m = M::new(&d);
        let api = d.r.api();
        let set = open_set(&d.r.s, &d.r.seed).unwrap();
        let k = set.wallet.payment_kem_key(m.ua, 1, 1).unwrap();
        publish(&d.r.c, &m.ua, &[(1, k.kem_pk_hash())]);
        let scope = |ua: &W| ZetherAnonViewScope {
            seed: d.r.seed.clone(),
            chain: "local".into(),
            token: d.r.token.clone(),
            ua: hex(ua),
            tier: ZetherAnonTier::Incoming,
            version: Some(1),
        };
        let view = async |ua: &W| {
            let s = scope(ua);
            let t = api
                .zether_anon_view_key_terms(s.clone(), None)
                .await
                .unwrap();
            let b = api
                .zether_anon_view_key_export(s.clone(), None, t.check)
                .await;
            api.zether_anon_view_key_import(b.unwrap(), s, true)
                .await
                .unwrap()
        };
        let v = view(&m.ua).await;
        let q = m.deposit(&d, 42);
        let r = record(&q, &proposed(&api, &q, None).await);
        let a = m.attested(&d, None, &r).await;
        let on = Some(v.clone());
        let e = api.zether_anon_custody_attest(m.attesting(&d, None, r.clone()), on.clone());
        assert_eq!(code(e.await), "AnonTierRefused");
        let e = api
            .zether_anon_deposit_propose(q, None, true, on.clone())
            .await;
        assert_eq!(code(e), "AnonTierRefused");
        let c = api.zether_anon_custody_check(m.asking(&d, &r, &a), on.clone());
        assert_eq!(c.await.unwrap().member, Some(a.member.clone()));
        let approve = ZetherAnonCustodyCheck {
            approve: true,
            ..m.asking(&d, &r, &a)
        };
        let e = api.zether_anon_custody_check(approve, on);
        assert_eq!(code(e.await), "AnonTierRefused");
        // a view key of another UA
        let (other, _) = d.payee();
        let e = api.zether_anon_custody_check(m.asking(&d, &r, &a), Some(view(&other).await));
        assert_eq!(code(e.await), "Argument");
    }
}
