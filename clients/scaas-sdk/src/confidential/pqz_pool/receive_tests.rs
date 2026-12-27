// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Tasks 13 to 16's receiving calls over the fake chain of the Zether pool's own tests, whose engine they share
//! (`pool_receive_tests.rs` holds the owed steps, the restarts and the sends): what this pool decides otherwise. Every refusal
//! beside its control. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]
use super::super::pages::abi::*;
use super::super::viewkey::{PqzAnonTier, PqzAnonViewScope};
use super::*;
use crate::confidential::pool_read::tests::fake_chain::{hash_of, keccak_hex, Fake};
use crate::confidential::pool_read::tests::{publish_in, put as put_word, FACTORY, REGISTRY};
use crate::confidential::pool_receive::tests::{blob, code, code_at, kem, R};
use crate::confidential::pool_shelf::{open_set, put};
use crate::confidential::pqz::ns;
use crate::confidential::receive::list_slot;
use crate::confidential::words::{add, be, map_slot, pad, rec_slot};
use alloy::sol_types::SolCall;
use scaas_ua::facade::pqz_ffi::stmt::pool::{PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2};

const OTHER: &str = "0xabababababababababababababababababababab";

/// The wallet and the chains of [`R`], its token a PQZ one with a pool.
struct P(R);

impl std::ops::Deref for P {
    type Target = R;
    fn deref(&self) -> &R {
        &self.0
    }
}

pub(crate) fn answer(c: &Fake, to: &str, sel: [u8; 4], out: &[u8]) {
    let mut c = c.lock().unwrap();
    let of = (to.to_ascii_lowercase(), hex(&sel));
    c.answers.retain(|(t, s, _)| (t, s) != (&of.0, &of.1));
    c.answers.push((of.0, of.1, hex(out)));
}

/// `token` of `c` is a PQZ token whose pool hashes by `matrix`.
pub(crate) fn pqz_token(c: &Fake, token: &str, matrix: u8) {
    let mut rec = [0; 32];
    (rec[29], rec[31]) = (4, 1);
    put_word(c, FACTORY, &rec_slot(&addr20(token).unwrap()), &rec);
    put_word(c, token, &ns("disclosureMode"), &[0; 32]);
    let config = PqzPoolConfig {
        hashMatrix: matrix,
        ..Default::default()
    };
    let psid = [PQZH_POOL_ID_MDS, PQZH_POOL_ID_P2][usize::from(matrix)];
    answer(c, token, poolOnCall::SELECTOR, &be(1));
    let config = poolConfigCall::abi_encode_returns(&config);
    answer(c, token, poolConfigCall::SELECTOR, &config);
    answer(c, token, poolPsidCall::SELECTOR, &psid);
}

impl P {
    async fn new() -> P {
        let r = R::new().await;
        let code = r.c.lock().unwrap().code[&r.token].clone();
        r.c.lock().unwrap().code.insert(OTHER.into(), code);
        pqz_token(&r.c, &r.token, 0);
        pqz_token(&r.c, OTHER, 0);
        P(r)
    }

    fn own(&self, version: u64) -> W {
        let set = open_set(&self.s, &self.seed).unwrap();
        let k = set.wallet.payment_kem_key(self.ua, FAMILY, version);
        k.unwrap().kem_pk_hash()
    }

    /// The registry of `c` lists this wallet's own family-2 keys of `versions`, in its words and in its views.
    fn lists(&self, c: &Fake, versions: &[u64]) {
        let own: Vec<_> = versions.iter().map(|v| (*v, self.own(*v))).collect();
        publish_in(c, FAMILY.into(), &self.ua, &own);
        let count = be(versions.len() as u64);
        answer(c, REGISTRY, paymentKemCountCall::SELECTOR, &count);
        let list = paymentKemVersionsCall::abi_encode_returns(&versions.to_vec());
        answer(c, REGISTRY, paymentKemVersionsCall::SELECTOR, &list);
        c.lock().unwrap().on_rpc = Some(Arc::new(move |_, r| {
            let p = &r["params"][0];
            let d = unhex(p["input"].as_str().or(p["data"].as_str())?).ok()?;
            let of = paymentKemAtCall::abi_decode(&d).ok()?;
            let (_, hash) = own.iter().find(|(v, _)| *v == of.version)?;
            let out = paymentKemAtReturn {
                kem: KemKey {
                    scheme: 0,
                    mlkemEk: Default::default(),
                    x25519: B256::ZERO,
                },
                kemPkHash: (*hash).into(),
                sig: vec![9; 65].into(),
            };
            let out = paymentKemAtCall::abi_encode_returns(&out);
            (of.family == FAMILY).then(|| json!({ "result": hex(&out) }))
        }));
    }

    /// `token`'s published requests on the registry, each `(version, k)`.
    fn requests(&self, token: &str, l: &[(u64, u32)]) {
        let list = list_slot(&self.ua, FAMILY, &addr20(token).unwrap());
        put_word(&self.c, REGISTRY, &list, &be(l.len() as u64));
        let first = scaas_ua::keccak256(&list);
        for (i, (v, k)) in (0..).zip(l) {
            let mut w = be(*v);
            w[20..24].copy_from_slice(&k.to_be_bytes());
            put_word(&self.c, REGISTRY, &add(&first, 4 * i), &w);
        }
    }

    async fn confirm(&self, entries: Vec<AnonDedication>) -> &'static str {
        let api = self.api();
        code(api.pqz_anon_dedications_confirm(self.req(1), entries).await)
    }

    async fn asks(&self, r: AnonReceiveRequest) -> &'static str {
        code(self.api().pqz_anon_request(r).await)
    }

    async fn kem_asks(&self, r: AnonReceiveRequest) -> &'static str {
        code(self.api().pqz_anon_publish_kem(r).await)
    }

    async fn sends(&self, p: Arc<AnonReceive>) -> Result<AnonReceived, SdkError> {
        let q = self.api().pqz_anon_receive_quote(p.clone()).await?;
        let terms = p.terms();
        self.api().pqz_anon_receive_submit(p, q, terms).await
    }

    /// The request `r` issued: its fields.
    async fn issued(&self, r: AnonReceiveRequest) -> Result<Value, SdkError> {
        let p = self.api().pqz_anon_request(r).await?;
        let got = self.sends(p).await?.request.unwrap();
        Ok(serde_json::from_str(&got).unwrap())
    }

    async fn sent_none(&self) -> bool {
        self.sent(0).await.is_empty() && self.other.lock().unwrap().sent.is_empty()
    }
}

fn at(token: &str, r: AnonReceiveRequest) -> AnonReceiveRequest {
    AnonReceiveRequest {
        token: token.into(),
        ..r
    }
}

/// PQP-0116's first-receive row: version 1 first and once, by the versions held and not their count; a version 1 the store has as
/// another pool's, on any chain, is refused and nothing sent.
#[tokio::test(flavor = "multi_thread")]
async fn first_receive_steps_and_a_dedicated_version_1() {
    let t = P::new().await;
    let api = t.api();
    let p = api.pqz_anon_request(t.dedicated(7)).await.unwrap();
    assert_eq!(kem(&p.steps()), ["kem 1", "kem 7", "request 7/1"]);
    // a plan is its own pool's
    let r = api.zether_anon_receive_submit(p.clone(), None, p.terms());
    assert_eq!(code(r.await), "PreparedUnknown");
    let p = api.pqz_anon_publish_kem(t.req(1)).await.unwrap();
    assert_eq!(kem(&p.steps()), ["kem 1"]);
    t.lists(&t.c, &[7]);
    assert_eq!(t.confirm(vec![t.entry(7)]).await, "Ok");
    let p = api.pqz_anon_publish_request(t.req(7)).await.unwrap();
    assert_eq!(kem(&p.steps()), ["kem 1", "publish 7/1"]);
    assert_eq!(t.kem_asks(at(OTHER, t.req(1))).await, "Ok", "the control");
    // nor where both pools' plans have the same steps and terms: none here, version 1 being on the registry under each family
    t.lists(&t.c, &[1, 7]);
    assert_eq!(t.confirm(vec![t.entry(7)]).await, "Ok");
    let p = api.pqz_anon_publish_kem(at(OTHER, t.req(1))).await.unwrap();
    assert!(p.steps().is_empty() && p.terms().is_empty());
    t.0.lists(&t.c, &[1]);
    let r = api.zether_anon_receive_submit(p, None, vec![]).await;
    assert_eq!(code(r), "PreparedUnknown", "the same steps");

    let t = P::new().await;
    t.lists(&t.other, &[1]);
    let mut there = t.entry(1);
    let chain = t.s.chain("other").unwrap();
    there.chain_uid = chain.chain_profile.chain_uid.clone();
    assert_eq!(t.confirm(vec![there]).await, "Ok");
    assert_eq!(t.kem_asks(t.req(1)).await, "KemVersionDedicated");
    assert_eq!(t.asks(t.req(1)).await, "KemVersionDedicated");
    assert!(t.sent_none().await);
}

/// PQP-0126, ZAP-0087: the wallet that registers its UA with version 1, before any registry it uses listed one, knows every version of it:
/// both pools' first requests are planned without a confirmation, and the wallet tells a note no request asked for. A UA that had a
/// version before, on any chain, a registry that does not answer, and another wallet's record leave the question to the user.
#[tokio::test(flavor = "multi_thread")]
async fn a_registration_makes_version_1_known() {
    use crate::confidential::pool_store::Zether;
    use crate::confidential::receive::{publishes_first, Me};
    let entry = |t: &P, family: u8, version: u64, own: bool| {
        let set = open_set(&t.s, &t.seed).unwrap();
        let ua = if own { t.ua } else { [9; 32] };
        let k = set.wallet.payment_kem_key(ua, family, version).unwrap();
        let (scheme, rest) = (k.kem_pk()[0], k.kem_pk()[1..].to_vec());
        let (ek, x) = rest.split_at(rest.len() - 32);
        json!({"family": family, "version": version.to_string(),
            "kem": {"scheme": scheme, "mlkemEk": hex(ek), "x25519": hex(x)}})
    };
    let of = |l: Vec<Value>| json!({"attrs": {"paymentKems": l}});
    let state = async |t: &P| {
        let r = t.req(1);
        let me = Me::<Pqz>::of(&t.s, &r).await.unwrap();
        me.list().await.unwrap().made_here
    };
    for (name, landed) in [("register", true), ("setPaymentKemKey", false)] {
        let t = P::new().await;
        for (family, l) in [(1, entry(&t, 1, 1, true)), (2, entry(&t, 2, 1, true))] {
            if name == "register" && family == 1 {
                let both = of(vec![l, entry(&t, 2, 1, true)]);
                publishes_first(&t.s, name, t.ua, &both).await;
            } else if name != "register" {
                publishes_first(&t.s, name, t.ua, &l).await;
            }
        }
        if landed {
            t.lists(&t.c, &[1]);
        }
        assert_eq!(t.asks(t.req(1)).await, "Ok", "{name}");
        assert!(state(&t).await, "{name}");
        // the Zether pool's list, whose registry row lists version 1
        t.0.lists(&t.c, &[1]);
        let r = t.req(1);
        let me = Me::<Zether>::of(&t.s, &r).await.unwrap();
        me.list().await.unwrap().known_here(true).unwrap();
    }
    for (what, name, own, before, silent) in [
        ("listed on another chain", "register", true, true, false),
        ("a registry not read", "register", true, false, true),
        ("another wallet's", "register", false, false, false),
        ("no registration", "setKemKey", true, false, false),
    ] {
        let t = P::new().await;
        if before {
            // of both pools' families, each in its own words
            t.0.lists(&t.other, &[1]);
            t.lists(&t.other, &[1]);
        }
        if silent {
            t.other.lock().unwrap().on_rpc = Some(Arc::new(|_, _| {
                Some(json!({"error": {"code": -32000, "message": "down"}}))
            }));
        }
        let l = of(vec![entry(&t, 1, 1, own), entry(&t, 2, 1, own)]);
        publishes_first(&t.s, name, t.ua, &l).await;
        t.other.lock().unwrap().on_rpc = None;
        t.lists(&t.c, &[1]);
        assert_eq!(
            t.asks(t.req(1)).await,
            "KemDedicationsUnconfirmed",
            "{what}"
        );
        assert!(!state(&t).await, "{what}");
        let r = t.req(1);
        let me = Me::<Zether>::of(&t.s, &r).await.unwrap();
        assert!(me.list().await.unwrap().known_here(true).is_err(), "{what}");
    }
}

/// PQP-0126: a version is one pool's over every chain. The identical dedication is taken; another chain's token alone, another token,
/// another version for the pool, both pairs together with every confirmation given, and the shared version are refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_version_is_dedicated_to_one_pool_over_all_chains() {
    let t = P::new().await;
    t.lists(&t.c, &[1, 7]);
    assert_eq!(t.confirm(vec![t.entry(7)]).await, "Ok");
    assert_eq!(t.kem_asks(t.dedicated(7)).await, "Ok");
    let mut there = t.dedicated(7);
    there.chain = "other".into();
    pqz_token(&t.other, &t.token, 0);
    assert_eq!(t.kem_asks(there.clone()).await, "KemVersionDedicated");
    there.dedicate = Some(vec![t.entry(7)]);
    assert_eq!(t.kem_asks(there).await, "KemVersionDedicated");
    for (r, want) in [
        (at(OTHER, t.dedicated(7)), "KemVersionDedicated"),
        (at(OTHER, t.req(7)), "Ok"),
        (t.dedicated(9), "KemVersionDedicated"),
        (at(OTHER, t.dedicated(9)), "Ok"),
        (at(OTHER, t.dedicated(1)), "KemVersionDedicated"),
    ] {
        let what = format!("{} {}", r.token, r.version);
        assert_eq!(t.kem_asks(r).await, want, "{what}");
    }
    // a version no pool has, for two pools at once: refused, not dedicated to the first of them
    let mut two = at(OTHER, t.dedicated(9));
    two.dedicate = Some(vec![t.entry(9)]);
    assert_eq!(t.kem_asks(two).await, "KemVersionDedicated", "two pools");
    for (r, want) in [
        (t.req(7), "Ok"),
        (t.req(1), "KemVersionDedicated"),
        (at(OTHER, t.req(7)), "KemVersionDedicated"),
        (at(OTHER, t.req(1)), "Ok"),
    ] {
        let what = format!("{} {}", r.token, r.version);
        assert_eq!(t.asks(r).await, want, "{what}");
    }
    // used on another chain, by this wallet's word or not
    t.lists(&t.other, &[9]);
    assert_eq!(
        t.kem_asks(at(OTHER, t.dedicated(9))).await,
        "KemVersionDedicated"
    );
    assert!(t.sent_none().await);
}

/// PQP-0116's dedication row on a wallet restored from its seed: nothing before the confirmation, an empty list valid, a version
/// another device publishes later refused until confirmed; the four entries that do not hold, beside an accepted list.
#[tokio::test(flavor = "multi_thread")]
async fn a_restored_wallet_waits_for_its_confirmation() {
    let t = P::new().await;
    t.lists(&t.c, &[1, 7]);
    assert_eq!(t.asks(t.req(1)).await, "KemDedicationsUnconfirmed");
    assert_eq!(
        t.kem_asks(t.dedicated(9)).await,
        "KemDedicationsUnconfirmed"
    );
    let mut unlisted = t.entry(7);
    unlisted.version = 8;
    let mut nowhere = t.entry(7);
    nowhere.chain_uid = hex(&[0x55; 32]);
    let mut twice = t.entry(1);
    twice.token = t.token.clone();
    let many = vec![t.entry(7); 1025];
    for (what, l) in [
        ("a version its chain does not list", vec![unlisted]),
        ("a chain this wallet has no registry of", vec![nowhere]),
        ("two versions of one pool", vec![t.entry(7), twice]),
        ("1,025", many.clone()),
    ] {
        assert_eq!(t.confirm(l).await, "Argument", "{what}");
    }
    assert_eq!(t.asks(t.req(1)).await, "KemDedicationsUnconfirmed");
    assert_eq!(t.confirm(many[..1024].to_vec()).await, "Ok");
    let mut against = t.entry(7);
    against.token = OTHER.into();
    assert_eq!(t.confirm(vec![against]).await, "Argument", "held already");
    assert_eq!(t.asks(t.req(7)).await, "Ok");
    t.lists(&t.c, &[1, 7, 9]);
    let nine = at(OTHER, t.req(9));
    assert_eq!(t.asks(nine.clone()).await, "KemDedicationsUnconfirmed");
    assert_eq!(
        t.asks(t.req(7)).await,
        "Ok",
        "the known versions still issue"
    );
    assert_eq!(t.confirm(vec![]).await, "Ok", "an empty list is one");
    assert_eq!(t.asks(nine).await, "Ok");
    assert!(t.sent_none().await);
}

/// PQP-0117: one address number is one payer's. The next is above every one issued, seen in a delivery or in a request the UA
/// published for the token, over a restart and with this wallet's own records gone; a number at or below one of them is refused.
#[tokio::test(flavor = "multi_thread")]
async fn the_next_address_number_is_above_every_one_seen() {
    let t = P::new().await;
    t.lists(&t.c, &[1]);
    assert_eq!(t.confirm(vec![]).await, "Ok");
    let k = |k| AnonReceiveRequest { k, ..t.req(1) };
    let mut seen = std::collections::BTreeSet::new();
    for want in [1u32, 2] {
        let f = t.issued(k(None)).await.unwrap();
        assert_eq!(f["k"], format!("0x{want:08x}"));
        assert!(seen.insert(f["aK"].to_string()));
        t.restart();
    }
    for bad in [0, 1, 2] {
        assert_eq!(t.asks(k(Some(bad))).await, "Argument", "{bad}");
    }
    // no gap limit: the scan's own window reaches it
    let f = t.issued(k(Some(40))).await.unwrap();
    assert_eq!(f["k"], "0x00000028");
    // two plans of one number: one request
    let (a, b) = (t.api().pqz_anon_request(k(None)).await, t.asks(k(None)));
    assert_eq!(b.await, "Ok");
    let (a, b) = (a.unwrap(), t.api().pqz_anon_request(k(None)).await.unwrap());
    assert_eq!(a.steps(), b.steps());
    t.sends(a).await.unwrap();
    assert_eq!(code(t.sends(b).await), "PreparedUnknown");
    // this wallet's records as they were before all of it: what the chain shows is still used
    let req = t.req(1);
    let me = Me::<Pqz>::of(&t.s, &req).await.unwrap();
    for n in names(&me.pool_at).await.unwrap() {
        crate::confidential::pool_shelf::remove(&me.pool_at, &n)
            .await
            .unwrap();
    }
    t.requests(&t.token, &[(1, 60), (7, 90), (1, 50)]);
    let p = t.api().pqz_anon_request(k(None)).await.unwrap();
    assert_eq!(kem(&p.steps()), ["request 1/61"]);
    assert_eq!(t.asks(k(Some(60))).await, "Argument");
    let used = Name::Used { version: 1, k: 77 };
    put(&me.pool_at, &used, "").await.unwrap();
    let p = t.api().pqz_anon_request(k(None)).await.unwrap();
    assert_eq!(kem(&p.steps()), ["request 1/78"]);
}

/// A request is issued under the registered key alone, its address by the token's own hash instance.
#[tokio::test(flavor = "multi_thread")]
async fn request_a_k_differs_per_hash_matrix() {
    let t = P::new().await;
    t.lists(&t.c, &[1]);
    assert_eq!(t.confirm(vec![]).await, "Ok");
    let k = |k| AnonReceiveRequest { k, ..t.req(1) };
    let mds = t.issued(k(Some(3))).await.unwrap();
    pqz_token(&t.c, OTHER, 1);
    let p2 = t.issued(at(OTHER, k(Some(3)))).await.unwrap();
    assert_eq!((&mds["k"], &mds["kemPk"]), (&p2["k"], &p2["kemPk"]));
    assert_ne!(mds["aK"], p2["aK"]);
    assert_eq!(mds["chainUid"], t.uid);
    publish_in(&t.c, 2, &t.ua, &[(1, [3; 32])]);
    assert_eq!(t.asks(k(None)).await, "KemKeyNotOwn");
    assert_eq!(t.kem_asks(t.req(1)).await, "KemKeyNotOwn");
}

/// An issuance reads its token at the chain profile's final block, also where the chain serves no `finalized` one.
#[tokio::test(flavor = "multi_thread")]
async fn issuance_read_without_a_finalized_tag() {
    use super::super::world::{token, World};
    let mut w = World::payee(false).await;
    w.by_depth().await;
    let of = (token().chain_uid, token().token);
    let read = issuance(&w.sdk, "local", w.depositors.0, of, false).await;
    assert_eq!(code(read), "Ok");
}

/// PQP-0092's hidden payout: the UA's own current registry key as the final block has it, never a superseded one; none, or one asked
/// of a published request, is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_hidden_payout_names_the_current_key() {
    let t = P::new().await;
    t.lists(&t.c, &[1]);
    assert_eq!(t.confirm(vec![]).await, "Ok");
    let hidden = || AnonReceiveRequest {
        hidden_payout: true,
        ..t.req(1)
    };
    let key_word = |version: u64, ptr: u8| {
        let at = pad(&[ptr; 20]);
        let w = [be(version), at, [0; 32], be(1)].concat();
        let sel = unhex(&keccak_hex(b"pqzKeyOf(bytes32)")[..10]).unwrap();
        answer(&t.c, REGISTRY, sel.try_into().unwrap(), &w);
    };
    key_word(0, 0);
    assert_eq!(t.asks(hidden()).await, "PayoutBundleNotCurrent");
    let key = |b: u8| {
        let mut k = vec![0; 18_432];
        k[0] = b;
        k
    };
    code_at(&t.c, [0x4a; 20], &key(1));
    code_at(&t.c, [0x4b; 20], &key(2));
    for (version, ptr, k) in [(1u64, 0x4a, key(1)), (2, 0x4b, key(2))] {
        key_word(version, ptr);
        let b = t.issued(hidden()).await.unwrap()["bundle"].clone();
        let want = json!({"scope": "0x01", "version": hex(&version.to_be_bytes()), "pqzKey": hex(&k),
            "pqzKeyHash": hex(&scaas_ua::facade::pqz_pool::pqz_key_hash(&k).unwrap())});
        assert_eq!(b, want);
    }
    assert!(t.issued(t.req(1)).await.unwrap().get("bundle").is_none());
    let r = t.api().pqz_anon_publish_request(hidden()).await;
    assert_eq!(code(r), "Argument");
}

fn kem_log(t: &P, ua: &W, version: u64, block: u64) -> Value {
    let sig = keccak_hex(b"UAPaymentKemSet(bytes32,uint8,uint64,bytes32)");
    json!({"address": REGISTRY.to_ascii_lowercase(), "topics": [sig, hex(ua), hex(&be(FAMILY.into())), hex(&be(version))],
        "data": hex(&t.own(version)), "blockNumber": format!("{block:#x}"), "blockHash": hash_of(block),
        "transactionHash": hex(&[0xab; 32]), "transactionIndex": "0x0", "logIndex": "0x0", "removed": false})
}

/// Ruling 16: the block a dedicated version landed at and the shared ones before it, from the UA's own log after a restore; the
/// query names that UA alone; no logs, no point, and nothing refused for it.
#[tokio::test(flavor = "multi_thread")]
async fn dedication_point_read_from_own_ua_log_after_restore() {
    let t = P::new().await;
    t.lists(&t.c, &[1, 3, 7, 8]);
    let mut other = t.entry(3);
    other.token = OTHER.into();
    assert_eq!(t.confirm(vec![t.entry(7), other]).await, "Ok");
    {
        let logs = [
            kem_log(&t, &t.ua, 1, 2),
            kem_log(&t, &t.ua, 7, 5),
            kem_log(&t, &[9; 32], 7, 3),
        ];
        let mut c = t.c.lock().unwrap();
        c.logs.extend(logs);
        c.requests.clear();
    }
    let of = |v: u64, point: Option<u64>| {
        let used = |token: &str, point, earlier| PqzAnonVersionUse::Dedicated {
            chain_uid: t.uid.clone(),
            token: token.into(),
            point,
            earlier,
        };
        let used = match v {
            3 => used(OTHER, None, vec![1]),
            7 => used(&t.token, point, vec![1]),
            _ => PqzAnonVersionUse::Shared,
        };
        PqzAnonVersion {
            version: v,
            used,
            outside: false,
        }
    };
    let want = |point| [1, 3, 7, 8].map(|v| of(v, point)).to_vec();
    let read = || async { t.api().pqz_anon_versions(t.req(1)).await.unwrap() };
    assert_eq!(read().await.versions, want(Some(5)));
    let asked: Vec<String> = t.c.lock().unwrap().requests.clone();
    let asked: Vec<_> = asked.iter().filter(|r| r.contains("eth_getLogs")).collect();
    assert!(!asked.is_empty());
    for r in asked {
        assert!(r.contains(&hex(&t.ua)[2..]), "{r}");
    }
    let was = t.c.lock().unwrap().on_rpc.take().unwrap();
    t.c.lock().unwrap().on_rpc = Some(Arc::new(move |c, r| match r["method"].as_str() {
        Some("eth_getLogs") => Some(json!({"error": {"code": -32601, "message": "no logs"}})),
        _ => was(c, r),
    }));
    assert_eq!(read().await.versions, want(None), "absent, not refused");
    // another seed's key for the same UA
    let mut own: Vec<_> = [1, 3, 7].map(|v| (v, t.own(v))).to_vec();
    own.push((8, [8; 32]));
    publish_in(&t.c, FAMILY.into(), &t.ua, &own);
    let outside: Vec<bool> = read().await.versions.iter().map(|v| v.outside).collect();
    assert_eq!(outside, [false, false, false, true]);
    assert_eq!(t.asks(t.req(7)).await, "Ok");
}

/// PQP-0092 "Paying by UA": the request this wallet signed and landed is read back as the one it issues, note-only; none published, a
/// signature, a word or a key altered, and a key that is not the hash the request names are refused, each beside the honest read.
#[tokio::test(flavor = "multi_thread")]
async fn published_request_read_and_verified() {
    let t = P::new().await;
    let api = t.api();
    t.lists(&t.c, &[1]);
    assert_eq!(t.confirm(vec![]).await, "Ok");
    let of =
        |token: &str| api.pqz_anon_published_request("local".into(), hex(&t.ua), token.to_owned());
    let read = || of(&t.token);
    assert_eq!(code(read().await), "AnonRequestNone");
    let p = api.pqz_anon_publish_request(t.req(1)).await.unwrap();
    assert_eq!(kem(&p.steps()), ["publish 1/1"]);
    t.sends(p).await.unwrap();
    let req = t.req(1);
    let me = Me::<Pqz>::of(&t.s, &req).await.unwrap();
    // its signature alone is no published request
    assert_eq!(code(read().await), "AnonRequestNone");
    let v = api.pqz_anon_versions(t.req(1)).await.unwrap().notice;
    assert_eq!((v.published, v.pending), (None, true));
    let (kept, record) = t.stored(&me).await;
    let v = api.pqz_anon_versions(t.req(1)).await.unwrap().notice;
    assert_eq!((v.published, v.pending), (Some(1), false));
    let got: Value = serde_json::from_str(&read().await.unwrap()).unwrap();
    let hash = t.own(1);
    let tok = issuance(&t.s, "local", t.ua, me.pair, false).await.unwrap();
    assert_eq!(got, issue(&me.h, &tok, (1, 1), &hash).unwrap());
    assert_eq!(code(of(OTHER).await), "AnonRequestNone", "another token");
    // each altered alone
    let e = scaas_ua::keccak256(&list_slot(&t.ua, FAMILY, &me.pair.1));
    let sig = unhex(&kept.signature).unwrap();
    let mut bad = sig.clone();
    bad[40] ^= 1;
    code_at(&t.c, [0x63; 20], &bad);
    assert_eq!(code(read().await), "AnonRequestUnverified");
    code_at(&t.c, [0x63; 20], &sig);
    for i in [1, 2] {
        let was = unhex(&kept.a_k).unwrap()[32 * (i as usize - 1)..][..32].to_vec();
        put_word(&t.c, REGISTRY, &add(&e, i), &be(5));
        assert_eq!(code(read().await), "AnonRequestUnverified", "aK word {i}");
        put_word(&t.c, REGISTRY, &add(&e, i), &was.try_into().unwrap());
    }
    let mut other = record.clone();
    other[100] ^= 1;
    code_at(&t.c, [0x62; 20], &other);
    assert_eq!(code(read().await), "AnonRequestUnverified");
    code_at(&t.c, [0x62; 20], &record);
    let family = be(FAMILY.into());
    let own = map_slot(&be(1), &map_slot(&family, &map_slot(&t.ua, &be(28))));
    put_word(&t.c, REGISTRY, &own, &be(4));
    assert_eq!(code(read().await), "KemHashMismatch");
    put_word(&t.c, REGISTRY, &own, &hash);
    assert_eq!(code(read().await), "Ok");
    // the pointer list's length is held before a piece is read
    let pieces = map_slot(&be(1), &map_slot(&family, &map_slot(&t.ua, &be(27))));
    put_word(&t.c, REGISTRY, &pieces, &be(1 << 40));
    assert_eq!(code(read().await), "AnonRequestUnverified");
    let bytes = vec![0u8; record.len()];
    blob(&t.c, &pieces, 0x62, &bytes);
    assert_eq!(code(read().await), "AnonRequestUnverified", "no key at all");
}

/// The control of the refusals above: published and landed, the request is read back by its UA alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_published_request_is_read_back() {
    let t = P::new().await;
    let api = t.api();
    t.lists(&t.c, &[1]);
    assert_eq!(t.confirm(vec![]).await, "Ok");
    let p = api.pqz_anon_publish_request(t.req(1)).await.unwrap();
    t.sends(p).await.unwrap();
    let req = t.req(1);
    let me = Me::<Pqz>::of(&t.s, &req).await.unwrap();
    t.stored(&me).await;
    let r = api.pqz_anon_published_request("local".into(), hex(&t.ua), t.token.clone());
    let got: Value = serde_json::from_str(&r.await.unwrap()).unwrap();
    assert_eq!(got["recipient"], hex(&t.ua));
}

/// The late dedication (ZAP-0077's Change of 2026-12-09): the republication is signed and sent only once the version's record is
/// final, no signature of it in the store before, and it names the key by default, zero only when asked.
#[tokio::test(flavor = "multi_thread")]
async fn late_dedication_republishes_after_its_record() {
    let t = P::new().await;
    let api = t.api();
    t.lists(&t.c, &[1]);
    t.requests(&t.token, &[(1, 4)]);
    assert_eq!(t.confirm(vec![]).await, "Ok");
    let p = api.pqz_anon_publish_kem(t.dedicated(2)).await.unwrap();
    assert_eq!(kem(&p.steps()), ["kem 2", "publish 2/1"]);
    let notice = AnonPaymentNotice {
        published: Some(1),
        pending: false,
    };
    assert!(p.terms().contains(&AnonReceiveTerm::Notice(notice)));
    let group = t.sends(p).await.unwrap().owed.unwrap();
    assert_eq!(t.sent(1).await.len(), 1);
    let req = t.req(1);
    let me = Me::<Pqz>::of(&t.s, &req).await.unwrap();
    assert!(
        me.pending(1).await.unwrap().is_empty(),
        "signed before its record"
    );
    let go = || api.pqz_anon_receive_resume(t.req(1), group.clone());
    assert_eq!(go().await.unwrap(), None);
    t.lists(&t.c, &[1, 2]);
    assert!(go().await.unwrap().unwrap().op.is_some());
    assert_eq!(t.sent(2).await.len(), 2);
    let kept = me.pending(1).await.unwrap().remove(0);
    assert_eq!((kept.seq, kept.version, kept.k), (1, 2, 1));
    assert_eq!(kept.kem_pk_hash, hex(&t.own(2)));
    let bare = AnonReceiveRequest {
        unnamed_key: true,
        ..at(OTHER, t.req(1))
    };
    let p = api.pqz_anon_publish_request(bare).await.unwrap();
    assert!(p.terms().contains(&AnonReceiveTerm::KeyUnnamed));
}

/// The key of `tier` and `version` exported by `t`'s wallet and imported there, its check compared when `compared`.
async fn view(
    t: &P,
    tier: PqzAnonTier,
    version: Option<u64>,
    compared: bool,
) -> Arc<PqzAnonViewKey> {
    let api = t.api();
    let scope = PqzAnonViewScope {
        seed: t.seed.clone(),
        ua: hex(&t.ua),
        chain: "local".into(),
        tier,
        version,
    };
    let e = api
        .pqz_anon_view_key_terms(scope.clone(), None)
        .await
        .unwrap();
    let b = api.pqz_anon_view_key_export(scope.clone(), None, e.check.clone());
    let b = b.await.unwrap();
    let v = api.pqz_anon_view_key_import(b, scope, true).await.unwrap();
    if compared {
        let c = api.pqz_anon_view_key_check_confirm(v.clone(), e.check);
        c.await.unwrap();
    }
    v
}

/// PQP-0126's Change of 2026-12-14 (C-1): a per-version handle issues for the pool its key carries (the control), and for any other,
/// or under a shared version, `KemVersionDedicated` before any read, no number taken. A shared and a full one issue under a shared
/// version, each only once its check was compared.
#[tokio::test(flavor = "multi_thread")]
async fn a_view_handle_issues_only_for_what_its_key_carries() {
    let t = P::new().await;
    let api = t.api();
    t.lists(&t.c, &[1, 7]);
    assert_eq!(t.confirm(vec![t.entry(7)]).await, "Ok");
    let ask = |v: &Arc<PqzAnonViewKey>, token: &str, version, k| {
        api.pqz_anon_view_request(v.clone(), token.to_owned(), version, k, false)
    };
    let of = |r: String| serde_json::from_str::<Value>(&r).unwrap();
    let seven = view(&t, PqzAnonTier::Incoming, Some(7), false).await;
    let r = ask(&seven, &t.token, 7, None).await;
    assert_eq!(code(r), "ViewKeyCheckUnconfirmed");
    let seven = view(&t, PqzAnonTier::Incoming, Some(7), true).await;
    let one = view(&t, PqzAnonTier::Incoming, Some(1), true).await;
    let asked = || t.c.lock().unwrap().requests.len();
    let before = asked();
    for (v, token, version) in [
        (&seven, OTHER, 7),
        (&seven, &t.token, 1),
        (&one, &t.token, 1),
        (&one, OTHER, 1),
    ] {
        let r = ask(v, token, version, None).await;
        assert_eq!(code(r), "KemVersionDedicated", "{token} {version}");
    }
    assert_eq!(asked(), before, "read before it refused");
    let first = of(ask(&seven, &t.token, 7, None).await.unwrap());
    assert_eq!(first["k"], "0x00000001", "no number was taken");
    let next = of(ask(&seven, &t.token, 7, None).await.unwrap());
    assert_eq!(next["k"], "0x00000002");
    assert_eq!(code(ask(&seven, &t.token, 7, Some(2)).await), "Argument");
    // the same address as the wallet's own
    let own = AnonReceiveRequest {
        k: Some(1),
        ..t.req(7)
    };
    assert_eq!(t.issued(own).await.unwrap(), first);
    for tier in [PqzAnonTier::Incoming, PqzAnonTier::Full] {
        let v = view(&t, tier, None, true).await;
        assert_eq!(code(ask(&v, OTHER, 1, Some(30)).await), "Ok");
        assert_eq!(code(ask(&v, &t.token, 7, Some(30)).await), "Ok");
        assert_eq!(code(ask(&v, OTHER, 7, None).await), "KemVersionDedicated");
        // its confirm shows and checks; it keeps nothing
        let confirm = |l| api.pqz_anon_view_dedications_confirm(v.clone(), l);
        assert_eq!(code(confirm(vec![t.entry(7)]).await), "Ok");
        assert_eq!(code(confirm(vec![t.entry(7); 1025]).await), "Argument");
        // a version published after the export: nothing more on this chain, a confirmation here changing nothing
        t.lists(&t.c, &[1, 7, 9]);
        let mut nine = t.entry(9);
        nine.token = OTHER.into();
        assert_eq!(code(confirm(vec![nine]).await), "Ok");
        for (token, version) in [(OTHER, 1), (&*t.token, 7), (OTHER, 9)] {
            let r = ask(&v, token, version, None).await;
            assert_eq!(code(r), "KemDedicationsUnconfirmed", "{token} {version}");
        }
        assert_eq!(code(ask(&seven, &t.token, 7, None).await), "Ok");
        // a registry without version 1, or without the version asked for: a view handle publishes none
        t.lists(&t.c, &[7]);
        assert_eq!(code(ask(&v, &t.token, 7, None).await), "AnonTierRefused");
        t.lists(&t.c, &[1]);
        assert_eq!(code(ask(&v, &t.token, 7, None).await), "AnonTierRefused");
        t.lists(&t.c, &[1, 7]);
        assert_eq!(code(ask(&v, &t.token, 7, None).await), "Ok", "the control");
    }
    assert!(t.sent_none().await);
}
