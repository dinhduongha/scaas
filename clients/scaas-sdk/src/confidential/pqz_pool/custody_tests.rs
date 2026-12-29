// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Task 17 on `typed-signer.json`'s `custody` rows: one `msig`, the same records built by member A's seed and by
//! member B's. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::super::fixture::{arr, row, token, vectors, wallet, SET};
use super::super::records::tests::{again, shelf, with_seed};
use super::*;
use crate::confidential::pool_shelf::testing::Recording;
use crate::confidential::pool_shelf::{names, Scope};
use scaas_ua::wallet::{NativeKey, Network, UaKey};
use std::sync::Arc;

struct Scene {
    rows: Value,
    g: Group,
}
struct Side {
    h: Handle,
    native: Option<NativeKey>,
    ua: Option<UaKey>,
    id: W,
}
impl Side {
    fn key(&self) -> &dyn Signer {
        match &self.native {
            Some(n) => n,
            None => self.ua.as_ref().unwrap(),
        }
    }
}
fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.err().map_or("ok", |e| e.code())
}

fn scene() -> Scene {
    let rows = vectors(&format!("pqz-pool/{SET}/typed-signer.json"));
    let m = &rows["custodyMsig"];
    let member = |m: &Value| json!({"kind": m["kind"], "id": m["id"], "keyData": m["keyData"]});
    let g = Group {
        msig: arr(&m["id"]),
        first: m["first"].as_str().unwrap().into(),
        structures: json!([]),
        members: m["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(member)
            .collect(),
    };
    Scene { rows, g }
}
impl Scene {
    fn side(&self, i: usize) -> Side {
        let m = &self.rows["custodyMsig"]["members"][i];
        let w = wallet(m["mnemonic"].as_str().unwrap());
        let kind = m["kind"].as_u64().unwrap() as u16;
        Side {
            h: Handle::Spend(w.pqz_pool_spend(self.g.msig).unwrap()),
            native: (kind == 1).then(|| w.native_key(Network::Evm, 0, None).unwrap()),
            ua: (kind != 1).then(|| w.ua_key(kind, 0, 0).unwrap()),
            id: arr(&m["id"]),
        }
    }
    fn row(&self, n: &str) -> &Value {
        row(&self.rows["custody"], n)
    }
    /// The record of row `n` as the building member hands it.
    fn record(&self, n: &str) -> Value {
        let (r, t) = (&self.row(n)["record"], token().json());
        let kem = |n: &str| {
            let k = &self.row(&format!("{}/kem", &n[..1]))["record"]["value"];
            let h = scaas_ua::keccak256(&crate::text::unhex(k["kemPk"].as_str().unwrap()).unwrap());
            let mut k = k.clone();
            k["kemPkHash"] = hex(&h).into();
            k
        };
        match r["struct"].as_str().unwrap() {
            "UAPaymentKemRecord" => json!({"kemRecord": kem(n)}),
            "UAPaymentRequestRecord" => json!({"request": {"token": t, "record": r["value"],
                "read": {"kemPkHash": kem(n)["kemPkHash"], "requestCount": 4, "readsAgreed": true}}}),
            _ => {
                let mut d = json!({"token": t, "domain": r["domain"], "record": deposit(r), "creator": r["creator"]});
                if !r["payee"].is_null() {
                    let q = vectors(&format!("pqz-pool/{SET}/requests.json"));
                    d["payee"] = row(&q["requests"], "genuine/note-only")["fields"].clone();
                }
                json!({"deposit": d})
            }
        }
    }
    fn payee(&self, n: &str) -> Option<&Value> {
        let p = &self.row(n)["record"]["payee"];
        (!p.is_null()).then_some(p)
    }
    fn role(&self, n: &str) -> u8 {
        self.row(n)["value"]["role"].as_u64().unwrap() as u8
    }
    fn attest(&self, s: &Side, n: &str) -> Value {
        let r = self.record(n);
        let shown = decode(&s.h, Tier::Spend, &r).unwrap();
        attest(&s.h, Tier::Spend, &self.by(s, n), &r, &shown).unwrap()
    }
    fn by<'a>(&'a self, s: &'a Side, n: &str) -> Attesting<'a> {
        Attesting {
            key: s.key(),
            msig: &self.g.msig,
            member: &s.id,
            role: self.role(n),
            payee: self.payee(n),
        }
    }
}
/// As the depositor signs it.
fn deposit(r: &Value) -> Value {
    match r["struct"].as_str().unwrap() {
        "PqzAuth" => {
            let c = &r["commitment"];
            let w = format!(
                "{}{}",
                c["w0"].as_str().unwrap(),
                &c["w1"].as_str().unwrap()[2..]
            );
            json!({"hidden": {"auth": r["value"], "opMemoHash": r["opMemoHash"], "commitment": w,
                "delivery": r["delivery"]}})
        }
        _ => json!({"public": {"deposit": r["value"]}}),
    }
}

#[test]
fn a_member_attests_what_its_seed_built_and_nothing_else() {
    let s = scene();
    let (a, b) = (s.side(0), s.side(1));
    for (side, who) in [(&a, "A"), (&b, "B")] {
        for n in [
            "public/self",
            "public/X",
            "hidden/self",
            "hidden/X",
            "kem",
            "request",
            "request/zero",
        ] {
            let n = format!("{who}/{n}");
            let at = s.attest(side, &n);
            assert_eq!(
                at["recordDigest"],
                s.row(&n)["value"]["recordDigest"],
                "{n}"
            );
            assert_eq!(at["member"], json!(hex(&side.id)));
        }
    }
    // the other member's record, another confirmed display, another member named, a payee not the one paid, a view handle
    let r = s.record("A/public/X");
    assert_eq!(
        code(decode(&b.h, Tier::Spend, &r)),
        "CustodyAttestationRefused"
    );
    assert_eq!(code(decode(&a.h, Tier::Full, &r)), "AnonTierRefused");
    let shown = decode(&a.h, Tier::Spend, &r).unwrap();
    let by = s.by(&a, "A/public/X");
    let go = |by: &Attesting<'_>, c: &Value| code(attest(&a.h, Tier::Spend, by, &r, c));
    assert_eq!(go(&by, &shown), "ok");
    let mut other = shown.clone();
    other["payee"]["k"] = 9.into();
    assert_eq!(go(&by, &other), "CustodyAttestationRefused");
    assert_eq!(
        go(
            &Attesting {
                member: &b.id,
                ..by
            },
            &shown
        ),
        "CustodyAttestationRefused"
    );
    assert_eq!(
        go(&Attesting { payee: None, ..by }, &shown),
        "CustodyAttestationRefused"
    );
    assert_eq!(
        code(attest(&a.h, Tier::Incoming, &by, &r, &shown)),
        "AnonTierRefused"
    );
}

#[test]
fn a_cosigner_reads_who_holds_a_deposit() {
    let s = scene();
    let a = s.side(0);
    let look_in = |n: &str, payee: Option<&Value>, at: &Value, lineage| {
        let r = &s.row(n)["record"];
        let d = deposit(r);
        let q = Asked::Deposit {
            domain: &r["domain"],
            record: &d,
            payee,
            lineage,
        };
        check(&s.g, &q, at)
    };
    let look = |n: &str, payee: Option<&Value>, at: &Value| look_in(n, payee, at, true);
    for n in ["A/public/self", "A/hidden/self"] {
        let c = look(n, None, &s.attest(&a, n)).unwrap();
        assert_eq!((c.role, c.member, c.payee), (1, Some(hex(&a.id)), None));
        assert_eq!(
            (c.spends, c.recovers, c.ragequits),
            (
                PqzAnonCustodian::Member,
                PqzAnonCustodian::Member,
                PqzAnonCustodian::Group
            )
        );
    }
    for n in ["A/public/X", "A/hidden/X"] {
        let (p, at) = (s.payee(n).unwrap(), s.attest(&a, n));
        let c = look(n, Some(p), &at).unwrap();
        assert_eq!(c.payee.as_deref(), p["recipient"].as_str());
        assert_eq!(
            (c.spends, c.recovers),
            (PqzAnonCustodian::Payee, PqzAnonCustodian::Member)
        );
        // the token's mode decides who takes it back without the payee: nobody under `LINEAGE`
        assert_eq!(c.ragequits, PqzAnonCustodian::Nobody);
        let c = look_in(n, Some(p), &at, false).unwrap();
        assert_eq!(c.ragequits, PqzAnonCustodian::Group);
        // the payee shown is part of what is checked: none, another one
        assert_eq!(code(look(n, None, &at)), "CustodyAttestationRefused");
        let mut x = p.clone();
        x["recipient"] = hex(&[5; 32]).into();
        assert_eq!(code(look(n, Some(&x), &at)), "CustodyAttestationRefused");
        // a flipped signature, a member of no group, another record's attestation
        for (k, v) in [
            ("signature", json!(hex(&[1; 65]))),
            ("member", json!(hex(&[1; 32]))),
        ] {
            let mut bad = at.clone();
            bad[k] = v;
            assert_eq!(
                code(look(n, Some(p), &bad)),
                "CustodyAttestationRefused",
                "{k}"
            );
        }
        assert_eq!(
            code(look(n, Some(p), &s.attest(&a, "A/public/self"))),
            "CustodyAttestationRefused"
        );
    }
}

#[test]
fn a_request_is_held_to_the_kept_attestation_of_its_version() {
    let s = scene();
    let (a, b) = (s.side(0), s.side(1));
    let kem = &s.record("A/kem")["kemRecord"];
    let k = s.attest(&a, "A/kem");
    let c = check(&s.g, &Asked::KemVersion(kem), &k).unwrap();
    assert_eq!((c.role, c.ragequits), (2, PqzAnonCustodian::Nobody));
    assert_eq!(approve_version(&s.g, kem, &k).unwrap(), 1);
    assert_eq!(
        code(approve_version(&s.g, kem, &s.attest(&b, "B/kem"))),
        "CustodyAttestationRefused"
    );

    let req = &s.row("A/request")["record"]["value"];
    let at = s.attest(&a, "A/request");
    let look = |kept: &[Value], registered: W, reads_agreed| {
        let q = Asked::Request {
            record: req,
            registered,
            reads_agreed,
            kept,
        };
        check(&s.g, &q, &at)
    };
    let own = arr(&kem["kemPkHash"]);
    let ok = look(std::slice::from_ref(&k), own, true).unwrap();
    assert_eq!((ok.role, ok.member), (3, Some(hex(&a.id))));
    // none kept: shown, not verified
    assert_eq!(look(&[], own, true).unwrap().member, None);
    // one kept of a record the registry does not hold says nothing, alone or beside the right one
    let other = s.attest(&b, "B/kem");
    let of = |l: &[Value]| look(l, own, true).unwrap().member;
    assert_eq!(of(std::slice::from_ref(&other)), None);
    assert_eq!(of(&[k.clone(), other.clone()]), Some(hex(&a.id)));
    // another member's request under the version this cosigner knows as A's; its own role-2 attestation beside it is not
    // kept and changes nothing
    let zero = &s.row("B/request/zero")["record"]["value"];
    let by_b = s.attest(&b, "B/request/zero");
    let swap = |kept: &[Value]| {
        let q = Asked::Request {
            record: zero,
            registered: own,
            reads_agreed: true,
            kept,
        };
        check(&s.g, &q, &by_b)
    };
    assert_eq!(
        code(swap(std::slice::from_ref(&k))),
        "CustodyAttestationRefused"
    );
    assert_eq!(code(swap(&[other, k.clone()])), "CustodyAttestationRefused");
    assert_eq!(swap(&[]).unwrap().member, None);
    let of_another = look(std::slice::from_ref(&k), [1; 32], true);
    assert_eq!(code(of_another), "KemHashMismatch");
    assert_ne!(code(look(&[k], own, false)), "ok");
}

/// PQP-0117, PQP-0090: the approved role-2 attestation is kept sealed under the `msig`'s own scope, and a published request is held to
/// what this cosigner kept of its version, read back by another session; nothing of it is in the store in clear.
#[tokio::test(flavor = "multi_thread")]
async fn an_approved_version_is_kept_and_holds_the_request() {
    let s = scene();
    let (a, b) = (s.side(0), s.side(1));
    let kem = &s.record("A/kem")["kemRecord"];
    let k = s.attest(&a, "A/kem");
    let req = &s.row("A/request")["record"]["value"];
    let own = (arr(&kem["kemPkHash"]), true);
    let zero = &s.row("B/request/zero")["record"]["value"];
    let (by_a, by_b) = (s.attest(&a, "A/request"), s.attest(&b, "B/request/zero"));

    let store = Arc::new(Recording::default());
    let (sdk, seed) = with_seed(store.clone()).await;
    let ua = Scope::Ua { ua: s.g.msig };
    let at = shelf(&sdk, &seed, &ua);
    // none kept: shown, not verified
    let c = check_request(&at, &b.h, &s.g, req, own, &by_a)
        .await
        .unwrap();
    assert_eq!(c.member, None);
    // what is not approved is not kept: the other member's of the same record's name
    let other = keep_version(&at, &b.h, &s.g, kem, &s.attest(&b, "B/kem")).await;
    assert_eq!(code(other), "CustodyAttestationRefused");
    assert!(names(&at).await.unwrap().is_empty());
    keep_version(&at, &b.h, &s.g, kem, &k).await.unwrap();
    // each version's are read alone
    for (version, n) in [(1, 1), (2, 0), (11, 0)] {
        assert_eq!(kept_of(&at, &b.h, version).await.unwrap().len(), n);
    }
    drop(sdk);
    let sdk = again(store.clone(), &seed).await;
    let at = shelf(&sdk, &seed, &ua);
    let c = check_request(&at, &b.h, &s.g, req, own, &by_a)
        .await
        .unwrap();
    assert_eq!((c.role, c.member), (3, Some(hex(&a.id))));
    let c = check_request(&at, &b.h, &s.g, zero, own, &by_b).await;
    assert_eq!(code(c), "CustodyAttestationRefused");
    let digest: W = arr(&k["recordDigest"]);
    assert!(!store.holds_in_clear(&digest) && !store.holds_in_clear(b"recordDigest"));
}
