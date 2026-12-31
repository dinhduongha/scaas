// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Zether anonymity L4 Tasks 20, 21 and 25: the deposits over the fake chain and its gateway, each landed there as the contract
//! writes it and found by the wallet that owns the note. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]
use super::*;
use crate::confidential::pool_notes::{
    scan, ZetherAnonAmount, ZetherAnonNoteState, ZetherAnonScanRequest,
};
use crate::confidential::pool_read::tests::fake_chain::{left_in, Fake, CHAIN_ID};
use crate::confidential::pool_read::tests::{
    forget, gateway_asked, get, keyed, log, note_root, pin_row, pin_slot, publish, put as put_word,
    register, serve, trace,
};
use crate::confidential::pool_receive::tests::{code, R};
use crate::confidential::words::{add, be};
use crate::op::{state, OpState, SubmitPath};

const RECIPIENT: &str = "0x1111111111111111111111111111111111111111";
const FAR: u64 = 1 << 40;

fn hx(b: &[u8]) -> String {
    hex(b)
}

fn w(h: &str) -> W {
    unhex(h).unwrap().try_into().unwrap()
}

/// `w` with its byte field `label` holding `v`.
pub(crate) fn with_field(mut w: W, label: &str, v: u64) -> W {
    let (_, _, byte, width) = pin_row(label);
    let (byte, width) = (byte as usize, width as usize);
    w[32 - byte - width..32 - byte].copy_from_slice(&v.to_be_bytes()[8 - width..]);
    w
}

/// The count `label` of the word `w`, and `w` with it one higher.
pub(crate) fn counted(w: W, label: &str) -> (u64, W) {
    let n = field_at(&w, label);
    (n, with_field(w, label, n + 1))
}

fn field_at(w: &W, label: &str) -> u64 {
    let (_, _, byte, width) = pin_row(label);
    let (byte, width) = (byte as usize, width as usize);
    w[32 - byte - width..32 - byte]
        .iter()
        .fold(0, |a, x| (a << 8) | u64::from(*x))
}

/// [`R`] with one gateway that lists its token: the relayer paid `RECIPIENT`, the hidden deposit's minimum `min`.
pub(crate) struct D {
    pub r: R,
    pub g: Fake,
    /// the gateways after the first
    pub more: Vec<Fake>,
}

/// The relayer paid at the gateway `i`.
pub(crate) fn relayer(i: usize) -> String {
    format!("0x{}", format!("{:02x}", 0x11 * (i + 1)).repeat(20))
}

impl D {
    pub async fn new(name: &str, at: &str) -> D {
        let d = D::over(name, at, 1).await;
        d.announce(RECIPIENT, "5");
        d
    }

    /// The same with `n` gateways, none of them announcing yet.
    pub async fn over(name: &str, at: &str, n: usize) -> D {
        let (mut all, mut urls) = (vec![], vec![]);
        for _ in 0..n {
            let g = crate::confidential::pool_read::tests::fake_chain::fake();
            urls.push(serve(g.clone()).await);
            all.push(g);
        }
        let r = R::over(name, at, urls).await;
        let g = all.remove(0);
        D { r, g, more: all }
    }

    /// The gateway `i`.
    pub fn at(&self, i: usize) -> &Fake {
        i.checked_sub(1).map_or(&self.g, |i| &self.more[i])
    }

    /// The gateway `i` takes both withdraws at `fee`, paid to [`relayer`], and the public entries.
    pub fn takes(&self, i: usize, fee: u64) {
        let fee = fee.to_string();
        let pool = json!({"token": self.r.token, "design": "zether",
            "relayer": format!("0x{}{}", "00".repeat(12), &relayer(i)[2..]),
            "fee_min": {"withdraw": fee, "withdraw_hidden": fee},
            "fee0_entries": ["mtxPoolDepositPublic", "mtxPoolRagequit"]});
        self.at(i).lock().unwrap().gw_info = json!({"api": 1, "chains": [{"chain": CHAIN_ID, "chain_key": "evm:31337",
            "chain_uid": self.r.uid, "family": "evm", "routes": ["ops"], "pool_tokens": [pool]}]});
    }

    fn announce(&self, relayer: &str, min: &str) {
        let pool = json!({"token": self.r.token, "design": "zether",
            "relayer": format!("0x{}{}", "00".repeat(12), &relayer[2..]), "fee_min": {"deposit_hidden": min},
            "fee0_entries": ["mtxPoolDepositPublic", "mtxPoolRagequit"]});
        self.g.lock().unwrap().gw_info = json!({"api": 1, "chains": [{"chain": CHAIN_ID, "chain_key": "evm:31337",
            "chain_uid": self.r.uid, "family": "evm", "routes": ["ops"], "pool_tokens": [pool]}]});
    }

    pub fn posts(&self) -> usize {
        self.g.lock().unwrap().bodies.len()
    }

    /// The UA of account 1 of the same words, registered: another owner.
    pub fn payee(&self) -> (W, scaas_ua::wallet::ZetherPoolSpend) {
        let set = crate::confidential::pool::open_set(&self.r.s, &self.r.seed).unwrap();
        let ua = set.wallet.ua_key(0x0101, 1, 0).unwrap().ua().unwrap();
        register(&self.r.c, &ua, 0x0101);
        let token = addr20(&self.r.token).unwrap();
        let h = spend(&self.r.s, &self.r.seed, ua, w(&self.r.uid), token)
            .unwrap()
            .1;
        publish(&self.r.c, &ua, &[(1, h.kem_pk_hash(1).unwrap())]);
        (ua, h)
    }

    /// The payee's request at `k`, as text.
    pub fn request(&self, h: &scaas_ua::wallet::ZetherPoolSpend, k: u32) -> AnonPayee {
        let v = h.issue_request(1, k, &h.kem_pk_hash(1).unwrap()).unwrap();
        AnonPayee::Request {
            request: v.to_string(),
        }
    }

    pub fn public(&self, v: u64) -> ZetherAnonDepositPublic {
        ZetherAnonDepositPublic {
            seed: self.r.seed.clone(),
            key: KeyRef::Ua {
                seed: self.r.seed.clone(),
                kind: 0x0101,
                account: 0,
                index: 0,
            },
            chain: "local".into(),
            token: self.r.token.clone(),
            denomination: v.to_string(),
            payee: None,
            confirmed: None,
            valid_until_block: FAR,
            dummy: false,
            group: None,
            attestation: None,
            second_auditor: None,
        }
    }

    async fn terms(&self, p: &AnonPayee) -> Result<AnonPayeeTerms, SdkError> {
        let c = self.r.api();
        c.zether_anon_payee_terms("local".into(), self.r.token.clone(), p.clone())
            .await
    }

    pub async fn paying(&self, v: u64, p: AnonPayee) -> ZetherAnonDepositPublic {
        ZetherAnonDepositPublic {
            confirmed: Some(self.terms(&p).await.unwrap()),
            payee: Some(p),
            ..self.public(v)
        }
    }

    pub async fn send(&self, p: &Arc<Prepared>) -> String {
        let op = self.r.s.op();
        let q = op.quote(p.clone(), SubmitPath::Gateway).await.unwrap();
        let id = op.submit(p.clone(), q).await.unwrap();
        crate::op::state::when(&self.r.s, &id, |r| r.state == "sent").await;
        id
    }

    /// The same wallet in another process whose chain profile, edited by `edit`, lists no gateway.
    pub async fn alone(mut self, edit: impl FnOnce(&mut crate::ChainProfile)) -> D {
        let none = |p: &mut crate::ChainProfile| {
            p.gateways.clear();
            edit(p);
        };
        let (s, seed) = self.r.peer(none).await;
        (self.r.s, self.r.seed) = (s, seed);
        self.forget_gateways();
        self
    }

    pub fn forget_gateways(&self) {
        (0..=self.more.len()).for_each(|i| forget(self.at(i)));
    }

    /// Whether no gateway was asked anything or given a job since.
    pub fn unasked(&self) {
        for i in 0..=self.more.len() {
            assert_eq!(gateway_asked(self.at(i)), 0, "gateway {i} asked");
        }
    }

    /// The wallet's own native account `index`: its key and its address.
    pub fn own(&self, index: u32) -> (KeyRef, String) {
        let key = KeyRef::Native {
            seed: self.r.seed.clone(),
            network: "evm".into(),
            index,
        };
        let a = crate::op::quote::payer_address(&self.r.s, &key).unwrap();
        (key, a.to_string())
    }

    /// `p` sent by the own account `index`, on the confirmation of the account `link` where one is given.
    pub async fn own_send(
        &self,
        p: &Arc<Prepared>,
        index: u32,
        link: Option<u32>,
    ) -> Result<String, SdkError> {
        let op = self.r.s.op();
        let payer = self.own(index).0;
        let q = op.quote(p.clone(), SubmitPath::SelfRelay { payer }).await?;
        let id = match link {
            None => op.submit(p.clone(), q).await?,
            Some(i) => {
                let payer = self.own(i).1;
                let link = crate::op::ConfirmPayerLink { payer };
                op.submit_linked(p.clone(), q, link).await?
            }
        };
        crate::op::state::when(&self.r.s, &id, |r| r.state == "sent").await;
        Ok(id)
    }

    /// `p`, whose own account is `index`, has no other path: every other one is refused by the quote and by the submit alike.
    pub async fn one_path(&self, p: &Arc<Prepared>, index: u32) {
        let op = self.r.s.op();
        let sent = || self.r.c.lock().unwrap().sent.len();
        let of = |i| SubmitPath::SelfRelay {
            payer: self.own(i).0,
        };
        let good = op.quote(p.clone(), of(index)).await.unwrap();
        assert_eq!(good.fee_to_relayer, "0");
        let before = (sent(), self.posts());
        for path in [SubmitPath::Gateway, of(index + 1)] {
            let q = crate::op::SubmitQuote {
                path: path.clone(),
                ..good.clone()
            };
            let quoted = op.quote(p.clone(), path.clone()).await;
            assert_eq!(code(quoted), "Argument", "{path:?}");
            let r = op.submit(p.clone(), q).await;
            assert_eq!(code(r), "Argument", "{path:?}");
        }
        for payer in [None, Some(self.own(index).0)] {
            let r = op.quote(p.clone(), SubmitPath::Auto { payer }).await;
            assert_eq!(code(r), "Argument", "never a default");
        }
        assert_eq!((sent(), self.posts()), before);
    }

    pub fn scan_of(&self, ua: &W) -> ZetherAnonScanRequest {
        ZetherAnonScanRequest {
            seed: self.r.seed.clone(),
            chain: "local".into(),
            token: self.r.token.clone(),
            ua: hx(ua),
            account: None,
            asp: None,
            table_bits: None,
            bound_bits: None,
        }
    }

    /// The scan of the wallet's Zether account 0, whose own hidden deposits the histories hold.
    pub fn zether_scan(&self) -> ZetherAnonScanRequest {
        let set = crate::confidential::pool::open_set(&self.r.s, &self.r.seed).unwrap();
        let k = set
            .wallet
            .zether_key(
                super::super::COIN_EVM,
                0,
                scaas_ua::facade::zether::USE_CONF,
            )
            .unwrap();
        ZetherAnonScanRequest {
            account: Some(0),
            table_bits: Some(18),
            bound_bits: Some(20),
            ..self.scan_of(&k.ua())
        }
    }

    /// The chain's final block two higher.
    pub fn later(&self) {
        let mut c = self.r.c.lock().unwrap();
        c.head += 2;
        c.finalized += 2;
    }

    /// `p`'s deposit written as the contract writes it, its leaf `leaf` when another took the label.
    pub fn land(&self, p: &Arc<Prepared>, leaf: Option<W>) -> u64 {
        let (c, t) = (&self.r.c, self.r.token.to_ascii_lowercase());
        let Ends::Deposit {
            ua,
            label,
            leaf: own,
            hidden,
            counter,
        } = p.t.pool.get().unwrap().ends.clone()
        else {
            panic!()
        };
        let (ua, label, leaf) = (w(&ua), w(&label), leaf.unwrap_or(w(&own)));
        let counters = get(c, &t, &pin_slot("nextIndex"));
        let at = field_at(&counters, "nextIndex");
        let mut leaves: Vec<W> = (0..at)
            .map(|i| get(c, &t, &keyed("leaves[U]", &be(i))))
            .collect();
        leaves.push(leaf);
        put_word(c, &t, &keyed("leaves[U]", &be(at)), &leaf);
        put_word(c, &t, &pin_slot("roots[0]"), &note_root(&leaves));
        let len = pin_slot("depositLabels.length");
        let n = field_at(&get(c, &t, &len), "depositLabels.length");
        put_word(c, &t, &add(&scaas_ua::keccak256(&len), n), &label);
        put_word(c, &t, &len, &be(n + 1));
        put_word(c, &t, &keyed("deposits[V].depositor", &label), &ua);
        let mut r = [0u8; 32];
        if !hidden {
            let v = dec(&p.t.message["denomination"]).unwrap();
            r[..8].copy_from_slice(&u64::try_from(v).unwrap().to_be_bytes());
            let salt = unhex(p.t.message["salt"].as_str().unwrap()).unwrap();
            r[8..24].copy_from_slice(&salt);
            let next = with_field([0; 32], "poolNonce[U]", counter + 1);
            put_word(c, &t, &keyed("poolNonce[U]", &ua), &next);
        }
        put_word(c, &t, &keyed("deposits[V].ref", &label), &r);
        let x = with_field([0; 32], "deposits[V].leafIndex", at);
        let x = with_field(x, "deposits[V].source", if hidden { 1 } else { 2 });
        let x = match hidden {
            true => with_field(x, "deposits[V].sendCounter", counter),
            false => x,
        };
        put_word(c, &t, &keyed("deposits[V].leafIndex", &label), &x);
        let mut counters = with_field(counters, "nextIndex", at + 1);
        counters = with_field(counters, "rootCount", 1);
        let d = &p.t.extra["delivery"];
        let of = |k: &str| unhex(d[k].as_str().unwrap()).unwrap();
        if !of("kemCt").is_empty() {
            let i = field_at(&counters, "deliveryCount");
            let ptr = [0xe0 + i as u8; 20];
            let scheme = dec(&d["kemScheme"]).unwrap().to::<u64>() as u8;
            let data = [
                vec![0, scheme],
                of("kemCt"),
                of("sealedNote"),
                of("creatorMemo"),
            ]
            .concat();
            c.lock().unwrap().code.insert(hx(&ptr), hx(&data));
            let mut r = with_field([0; 32], "deliveries[U].leafIndex", at);
            r[8..28].copy_from_slice(&ptr);
            put_word(c, &t, &keyed("deliveries[U].leafIndex", &be(i)), &r);
            counters = with_field(counters, "deliveryCount", i + 1);
        }
        put_word(c, &t, &pin_slot("nextIndex"), &counters);
        self.later();
        at
    }

    pub async fn state(&self, op: &str) -> OpState {
        self.r.s.op().state(op.into()).await.unwrap()
    }
}

fn line(p: &Arc<Prepared>, n: &str) -> Option<String> {
    let f = p.review().into_iter().find(|f| f.name == n)?;
    Some(f.value)
}

/// ZAP-0077's public-deposit row for oneself: reviewed, posted to the listing gateway, in flight until its label's record is
/// there with its leaf, then found by the wallet's own scan with its value and position.
#[tokio::test(flavor = "multi_thread")]
async fn public_deposit_for_oneself_lands_and_is_found() {
    let d = D::new("lineage_bundle", "final").await;
    let p = d.r.api().zether_anon_deposit_public(d.public(1000)).await;
    let p = p.unwrap();
    assert_eq!(line(&p, "payee").as_deref(), Some("self"));
    assert!(line(&p, "reveals").unwrap().contains("denomination"));
    let label = line(&p, "label").unwrap();
    assert_eq!(p.t.extra["delivery"]["kemCt"], json!("0x"), "no record");
    let op = d.send(&p).await;
    assert_eq!(d.posts(), 1);
    assert!(matches!(d.state(&op).await, OpState::InFlight { .. }));
    let at = d.land(&p, None);
    assert!(matches!(d.state(&op).await, OpState::Landed { .. }));
    let n = scan(&d.r.s, &d.scan_of(&d.r.ua)).await.unwrap().notes;
    let n = n.iter().find(|n| n.label == label).expect("the own note");
    let thousand = ZetherAnonAmount::Value {
        amount: "1000".into(),
    };
    assert_eq!((n.root, &n.value), (at, &thousand));
    assert_eq!(n.state, ZetherAnonNoteState::Spendable);
}

/// The same signed by the wallet's native EVM key: the signature's keyless digest is the registry line's.
#[tokio::test(flavor = "multi_thread")]
async fn public_deposit_by_a_native_key() {
    let d = D::new("lineage_bundle", "final").await;
    let key = KeyRef::Native {
        seed: d.r.seed.clone(),
        network: "evm".into(),
        index: 0,
    };
    let q = ZetherAnonDepositPublic { key, ..d.public(7) };
    let p = d.r.api().zether_anon_deposit_public(q).await.unwrap();
    d.send(&p).await;
    assert_eq!(d.posts(), 1);
}

/// A payment on a request handed off chain (ZAP-0055, ZAP-0056): the confirmation shows the request's key hash and `k`; no
/// request names the payee; the payee's scan finds the note; the payer resends its opening from what was kept sealed at its
/// submit.
#[tokio::test(flavor = "multi_thread")]
async fn confirmation_shows_the_request_kem_hash_and_k() {
    let d = D::new("lineage_bundle", "final").await;
    let (ua, h) = d.payee();
    let q = d.paying(42, d.request(&h, 3)).await;
    let shown = q.confirmed.clone().unwrap();
    assert_eq!((shown.k, shown.kem_version), (3, 1));
    assert_eq!(shown.kem_pk_hash, hx(&h.kem_pk_hash(1).unwrap()));
    forget(&d.r.c);
    let p = d.r.api().zether_anon_deposit_public(q).await.unwrap();
    let asked = serde_json::to_string(&log(&d.r.c)).unwrap();
    assert!(!left_in(&asked, &hx(&ua)), "a read keyed by the payee");
    assert_eq!(line(&p, "payee.k").as_deref(), Some("3"));
    assert_eq!(line(&p, "payee.kemPkHash"), Some(shown.kem_pk_hash.clone()));
    assert_eq!(line(&p, "payee.recipient"), Some(hx(&ua)));
    assert!(line(&p, "payee.exit").is_some());
    d.send(&p).await;
    let at = d.land(&p, None);
    let got = scan(&d.r.s, &d.scan_of(&ua)).await.unwrap().notes;
    let n = got.iter().find(|n| n.root == at).expect("the payee's note");
    assert_eq!(
        n.value,
        ZetherAnonAmount::Value {
            amount: "42".into()
        }
    );
    let own = d.scan_of(&d.r.ua);
    let n = scan(&d.r.s, &own).await.unwrap().notes;
    let n = n.iter().find(|n| n.root == at).expect("the outgoing one");
    assert_eq!(n.state, ZetherAnonNoteState::Outgoing);
    d.r.api().zether_anon_resend_opening(own, at).await.unwrap();
}

/// CLI-SDK-0010's confirmation: terms other than the shown ones (a request replaced since), none, or some without a payee
/// sign nothing; so do ZAP-0077's request refusals.
#[tokio::test(flavor = "multi_thread")]
async fn deposit_with_request_replaced_after_confirmation_sends_nothing() {
    let d = D::new("lineage_bundle", "final").await;
    let (ua, h) = d.payee();
    let good = d.paying(42, d.request(&h, 3)).await;
    let api = d.r.api();
    let signs = || d.r.s.signs.load(std::sync::atomic::Ordering::SeqCst);
    let before = signs();
    let mut cases = vec![];
    for (what, q) in [
        (
            "another k",
            ZetherAnonDepositPublic {
                payee: Some(d.request(&h, 4)),
                ..good.clone()
            },
        ),
        (
            "unconfirmed",
            ZetherAnonDepositPublic {
                confirmed: None,
                ..good.clone()
            },
        ),
        (
            "no payee",
            ZetherAnonDepositPublic {
                payee: None,
                ..good.clone()
            },
        ),
        (
            "a dummy beside a payee",
            ZetherAnonDepositPublic {
                dummy: true,
                ..good.clone()
            },
        ),
    ] {
        cases.push((what, q, "Argument"));
    }
    let AnonPayee::Request { request } = good.payee.clone().unwrap() else {
        panic!()
    };
    let with = |f: &dyn Fn(&mut Value)| {
        let mut v: Value = serde_json::from_str(&request).unwrap();
        f(&mut v);
        ZetherAnonDepositPublic {
            payee: Some(AnonPayee::Request {
                request: v.to_string(),
            }),
            ..good.clone()
        }
    };
    let flip = |v: &mut Value, k: &str| {
        let mut b = unhex(v[k].as_str().unwrap()).unwrap();
        *b.last_mut().unwrap() ^= 1;
        v[k] = json!(hx(&b));
    };
    cases.push(("token", with(&|v| flip(v, "token")), "AnonRequestForeign"));
    cases.push((
        "chain",
        with(&|v| flip(v, "chainUid")),
        "AnonRequestForeign",
    ));
    cases.push(("key", with(&|v| flip(v, "kemPk")), "KemHashMismatch"));
    // the payee's own request over an ML-KEM key whose coefficient 0 is `q` (CTR-UA-0079)
    let over_q = with(&|v| {
        let mut b = unhex(v["kemPk"].as_str().unwrap()).unwrap();
        (b[1], b[2]) = (0x01, b[2] & 0xf0 | 0x0d);
        (v["kemPk"], v["kemPkHash"]) = (json!(hx(&b)), json!(hx(&scaas_ua::keccak256(&b))));
    });
    let mut shown = over_q.confirmed.clone().unwrap();
    let AnonPayee::Request { request } = over_q.payee.as_ref().unwrap() else {
        panic!()
    };
    let v: Value = serde_json::from_str(request).unwrap();
    shown.kem_pk_hash = v["kemPkHash"].as_str().unwrap().to_owned();
    let over_q = ZetherAnonDepositPublic {
        confirmed: Some(shown),
        ..over_q
    };
    cases.push((
        "none published",
        ZetherAnonDepositPublic {
            payee: Some(AnonPayee::Published { ua: hx(&ua) }),
            ..good.clone()
        },
        "AnonRequestNone",
    ));
    for (what, q, want) in cases {
        assert_eq!(
            code(api.zether_anon_deposit_public(q).await),
            want,
            "{what}"
        );
    }
    assert_eq!((signs(), d.posts()), (before, 0), "signed or sent");
    // by the encapsulation, which the signed leaf waits for
    let refused = api.zether_anon_deposit_public(over_q).await;
    assert_eq!((code(refused), d.posts()), ("KemCheck", 0));
    let before = signs();
    api.zether_anon_deposit_public(good).await.unwrap();
    assert_eq!(signs(), before + 1, "control");
}

/// Ruling 11 (controller call 11): the dummy record, off unless asked, has a payment's lengths, is named by the review and
/// priced; the own scan still finds the note once.
#[tokio::test(flavor = "multi_thread")]
async fn self_deposit_dummy_record() {
    let d = D::new("lineage_bundle", "final").await;
    let (_, h) = d.payee();
    let api = d.r.api();
    let lens = |p: &Arc<Prepared>| {
        ["kemCt", "sealedNote", "creatorMemo"].map(|k| {
            let v = p.t.extra["delivery"][k].as_str().unwrap();
            v.len()
        })
    };
    let paid = d.paying(42, d.request(&h, 3)).await;
    let paid = api.zether_anon_deposit_public(paid).await.unwrap();
    let bare = api.zether_anon_deposit_public(d.public(9)).await.unwrap();
    let q = ZetherAnonDepositPublic {
        dummy: true,
        ..d.public(9)
    };
    let p = api.zether_anon_deposit_public(q).await.unwrap();
    assert_eq!(lens(&p), lens(&paid));
    assert_ne!(lens(&p), lens(&bare), "control");
    assert!(line(&p, "dummy").is_some() && line(&bare, "dummy").is_none());
    let variants = |p: &Arc<Prepared>| p.t.gas_variants.get().unwrap().clone();
    assert_eq!(variants(&p), variants(&paid), "priced as a payment");
    assert_ne!(variants(&p), variants(&bare));
    d.send(&p).await;
    let at = d.land(&p, None);
    let n = scan(&d.r.s, &d.scan_of(&d.r.ua)).await.unwrap().notes;
    assert_eq!(n.iter().filter(|n| n.root == at).count(), 1);
}

/// ZAP-0033, ZAP-0046: under `CREATOR` a payment's delivery carries the creator's memo and the review says the note stays
/// revocable; under `NAMED_ASP` it warns of the lock.
#[tokio::test(flavor = "multi_thread")]
async fn payment_shows_the_tokens_modes() {
    let d = D::new("lineage_bundle", "final").await;
    let (_, h) = d.payee();
    let slot = pin_slot("ragequitMode");
    let modes = get(&d.r.c, &d.r.token, &slot);
    let set = |creator: u64, association: u64| {
        let m = with_field(modes, "ragequitMode", creator);
        let m = with_field(m, "associationMode", association);
        put_word(&d.r.c, &d.r.token, &slot, &m);
    };
    let mut memo = vec![];
    for (creator, association) in [(0, 0), (1, 0), (0, 2)] {
        set(creator, association);
        let q = d.paying(42, d.request(&h, 3)).await;
        let p = d.r.api().zether_anon_deposit_public(q).await.unwrap();
        let v = p.t.extra["delivery"]["creatorMemo"].as_str().unwrap();
        memo.push(v.len() > 2);
        let creator = creator == 1;
        assert_eq!(line(&p, "payee.revocable").is_some(), creator);
        assert_eq!(line(&p, "payee.exit").is_some(), !creator);
        assert_eq!(line(&p, "payee.locked").is_some(), association == 2);
    }
    assert_eq!(memo, [false, true, false]);
}

/// ZAP-0077 "When an operation ends", a deposit: another build at its label, its counter passed with no record, and its last
/// block passed with neither each end it; the gateway's own word does not.
#[tokio::test(flavor = "multi_thread")]
async fn deposit_ends_on_the_chains_state_alone() {
    let at_nonce = |d: &D, n: u64| {
        let w = with_field([0; 32], "poolNonce[U]", n);
        put_word(&d.r.c, &d.r.token, &keyed("poolNonce[U]", &d.r.ua), &w);
        d.later();
    };
    let start = || async {
        let d = D::new("lineage_bundle", "final").await;
        let until = d.r.c.lock().unwrap().finalized + 5;
        let q = ZetherAnonDepositPublic {
            valid_until_block: until,
            ..d.public(1000)
        };
        let p = d.r.api().zether_anon_deposit_public(q).await.unwrap();
        let op = d.send(&p).await;
        (d, p, op)
    };
    let (d, p, op) = start().await;
    d.land(&p, Some(be(77)));
    assert!(matches!(d.state(&op).await, OpState::Consumed { .. }));
    let (d, _, op) = start().await;
    at_nonce(&d, 1);
    assert!(matches!(d.state(&op).await, OpState::Consumed { .. }));
    let (d, _, op) = start().await;
    d.later();
    d.later();
    assert!(matches!(d.state(&op).await, OpState::InFlight { .. }));
    d.later();
    assert!(matches!(d.state(&op).await, OpState::Expired { .. }));
}

/// The Zether account 0 of the seed holding `amount` of the pool's token at auditor mode `mode`.
pub(crate) fn zether_account(d: &D, amount: u64, mode: u8) {
    let set = crate::confidential::pool::open_set(&d.r.s, &d.r.seed).unwrap();
    let k = set
        .wallet
        .zether_key(
            super::super::COIN_EVM,
            0,
            scaas_ua::facade::zether::USE_CONF,
        )
        .unwrap();
    use zether_prover::state::ROOT;
    let (c, t) = (&d.r.c, d.r.token.to_ascii_lowercase());
    let point = |who: &str, s: &W, p: &[u8]| {
        put_word(c, who, s, &be(257));
        let at = scaas_ua::keccak256(s);
        for (i, x) in p.chunks(32).enumerate() {
            put_word(c, who, &add(&at, i as u64), &x.try_into().unwrap());
        }
    };
    let psid = zether_prover::curve::proof_system_id::<zether_prover::curve::Bls12381>();
    put_word(c, &t, &add(&ROOT, 6), &psid);
    put_word(c, &t, &add(&ROOT, 3), &be(5));
    let auditor = set
        .wallet
        .zether_key(
            super::super::COIN_EVM,
            1,
            scaas_ua::facade::zether::USE_CONF,
        )
        .unwrap();
    point(&t, &add(&ROOT, 5), &auditor.y());
    let row = |l: &str| {
        let x = zether_prover::state::LAYOUT.iter().find(|r| r.0 == l);
        *x.unwrap()
    };
    let m = row("auditorMode");
    let mut modes = get(c, &t, &add(&ROOT, m.1));
    modes[31 - m.3] = mode;
    put_word(c, &t, &add(&ROOT, m.1), &modes);
    let ct: Value = serde_json::from_str(
        &zether_prover::api::call(
            "encrypt",
            &json!({"curve": "bls12381", "Y": hx(&k.y()), "amount": amount}).to_string(),
        )
        .unwrap(),
    )
    .unwrap();
    let base = super::super::words::map_slot(&k.ua(), &add(&ROOT, 8));
    let b = |k: &str| unhex(ct[k].as_str().unwrap()).unwrap();
    point(&t, &base, &b("C"));
    point(&t, &add(&base, 1), &b("D"));
    put_word(c, &t, &add(&base, 4), &be(1));
    let ptr = [0x5e; 20];
    let code = [vec![0], k.y().to_vec()].concat();
    c.lock().unwrap().code.insert(hx(&ptr), hx(&code));
    let mut r = [0u8; 32];
    r[5..25].copy_from_slice(&ptr);
    r[30..].copy_from_slice(&[0x01, 0x41]);
    let reg = crate::confidential::pool_read::tests::REGISTRY;
    let rec = super::super::words::map_slot(&k.ua(), &be(0));
    put_word(c, reg, &rec, &r);
}

pub(crate) async fn hidden(d: &D, amount: u64) -> ZetherAnonDepositHidden {
    let c = d.r.api();
    let all = c.zether_anon_relayers("local".into(), d.r.token.clone());
    ZetherAnonDepositHidden {
        own_account: None,
        own_link: None,
        seed: d.r.seed.clone(),
        account: 0,
        chain: "local".into(),
        token: d.r.token.clone(),
        amount: amount.to_string(),
        payee: None,
        confirmed: None,
        valid_until_block: FAR,
        dummy: false,
        relayer: Some(all.await.unwrap().remove(0)),
        auditor: None,
        table_bits: Some(18),
        bound_bits: Some(20),
        second_auditor: None,
    }
}

/// ZAP-0077 "When an operation ends", ZAP-0056 (5): a look over more records than a run takes goes on to the end, so a deposit
/// behind that many of others is landed, and never consumed by its counter alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_look_past_a_run_of_records() {
    use crate::confidential::pool_read::RUN;
    let d = D::new("lineage_bundle", "final").await;
    let p = d.r.api().zether_anon_deposit_public(d.public(1000)).await;
    let p = p.unwrap();
    let op = d.send(&p).await;
    let (c, t) = (&d.r.c, d.r.token.to_ascii_lowercase());
    let len = pin_slot("depositLabels.length");
    let n = field_at(&get(c, &t, &len), "depositLabels.length");
    put_word(c, &t, &len, &be(n + 2 * RUN));
    d.later();
    assert!(matches!(d.state(&op).await, OpState::InFlight { .. }));
    d.land(&p, None);
    assert!(matches!(d.state(&op).await, OpState::Landed { .. }));
}

/// ZAP-0077's hidden-deposit row: the proof pays the confirmed gateway the token's fee, is posted there alone and lands.
/// `#door-fee-and-relayer` (1): a fee one above or below the gateway's, or another payee, builds nothing.
#[tokio::test(flavor = "multi_thread")]
async fn hidden_deposit_pays_the_confirmed_door() {
    super::super::pool_srs::load_for_tests();
    let d = D::new("lineage_bundle", "final").await;
    zether_account(&d, 1000, 1);
    let api = d.r.api();
    let good = hidden(&d, 100).await;
    let door = good.relayer.clone().unwrap();
    assert_eq!(door.fee, "5");
    for (what, fee, relayer) in [
        ("entry_fee_is_the_confirmed_doors: above", "6", None),
        ("entry_fee_is_the_confirmed_doors: below", "4", None),
        (
            "entry_relayer_is_the_confirmed_doors",
            "5",
            Some(format!("0x{}{}", "00".repeat(12), "22".repeat(20))),
        ),
    ] {
        let mut q = good.clone();
        q.relayer = Some(ZetherAnonRelayer {
            fee: fee.into(),
            relayer: relayer.unwrap_or(door.relayer.clone()),
            ..door.clone()
        });
        let e = api.zether_anon_deposit_hidden(q).await;
        assert_eq!(code(e), "Argument", "{what}");
    }
    state::fill(&d.r.s, &d.r.store, Some(10_000)).await;
    let full = api.zether_anon_deposit_hidden(good.clone()).await;
    assert_eq!(code(full), "StateFull", "no room for its row");
    state::fill(&d.r.s, &d.r.store, None).await;
    let p = api.zether_anon_deposit_hidden(good.clone()).await.unwrap();
    let t = &p.t.message["statement"]["transfer"];
    assert_eq!(t["beneficiaryUA"], json!(door.relayer));
    assert_eq!(line(&p, "fee").as_deref(), Some("5"));
    assert_eq!(line(&p, "auditor").as_deref(), Some("include"));
    assert_eq!(line(&p, "request.amount").as_deref(), Some("100"));
    // the review's quote asks nobody
    forget(&d.r.c);
    forget(&d.g);
    let q = d.r.s.op().quote(p.clone(), SubmitPath::Gateway).await;
    q.unwrap();
    assert_eq!((log(&d.r.c).len(), gateway_asked(&d.g)), (0, 0));
    let op = d.send(&p).await;
    assert_eq!(d.posts(), 1);
    d.land(&p, None);
    assert!(matches!(d.state(&op).await, OpState::Landed { .. }));
}

/// ZAP-0059 "The own account" (1) to (3): with no gateway a public deposit goes from the account its path names, on the confirmation that
/// names it, or on the review's alone where that account is the depositor; `Auto` takes no payer's.
#[tokio::test(flavor = "multi_thread")]
async fn own_account_sends_a_public_deposit() {
    let d = D::new("lineage_bundle", "final").await.alone(|_| ()).await;
    let sent = || d.r.c.lock().unwrap().sent.len();
    let api = d.r.api();
    let p = api.zether_anon_deposit_public(d.public(7)).await.unwrap();
    let op = d.r.s.op();
    let payer = Some(d.own(0).0);
    for path in [
        SubmitPath::Gateway,
        SubmitPath::Auto { payer: None },
        SubmitPath::Auto { payer },
    ] {
        let r = op.quote(p.clone(), path.clone()).await;
        assert_eq!(code(r), "SubmitPathNone", "{path:?}");
    }
    for link in [None, Some(1)] {
        let r = d.own_send(&p, 0, link).await;
        assert_eq!(code(r), "ConfirmationMissing", "{link:?}");
    }
    assert_eq!(sent(), 0);
    let id = d.own_send(&p, 0, Some(0)).await.unwrap();
    assert_eq!(sent(), 1);
    d.land(&p, None);
    assert!(matches!(d.state(&id).await, OpState::Landed { .. }));
    // the depositor's own account: the entry names it already
    let key = d.own(0).0;
    let native = || ZetherAnonDepositPublic {
        key: key.clone(),
        ..d.public(8)
    };
    let p = api.zether_anon_deposit_public(native()).await.unwrap();
    assert_eq!(code(d.own_send(&p, 1, None).await), "ConfirmationMissing");
    let r = d.own_send(&p, 0, Some(1)).await;
    assert_eq!(code(r), "ConfirmationMissing", "a wrong one is no none");
    let id = d.own_send(&p, 0, None).await.unwrap();
    // the same call again from another account, on its own confirmation
    let other = ZetherAnonDepositPublic {
        denomination: "9".into(),
        ..native()
    };
    let other = api.zether_anon_deposit_public(other).await.unwrap();
    let payer = d.own(1).0;
    let q = op.quote(other, SubmitPath::SelfRelay { payer }).await;
    let (q, before) = (q.unwrap(), sent());
    let r = op.resend(id.clone(), q.clone()).await;
    assert_eq!(code(r), "ConfirmationMissing");
    assert_eq!(sent(), before);
    let link = crate::op::ConfirmPayerLink { payer: d.own(1).1 };
    op.resend_linked(id.clone(), q, link, None).await.unwrap();
    let to = d.own(1).1.to_ascii_lowercase();
    crate::op::state::when(&d.r.s, &id, |r| {
        r.payer.as_ref() == Some(&to) && r.state == "sent"
    })
    .await;
    assert_eq!(sent(), before + 1);
    d.unasked();
}

/// ZAP-0059 "The own account" (1) to (3): a hidden deposit built for the account the person confirmed pays nobody, asks no gateway and
/// goes from there alone; unconfirmed nothing is read or proved.
#[tokio::test(flavor = "multi_thread")]
async fn own_account_sends_a_hidden_deposit() {
    super::super::pool_srs::load_for_tests();
    let d = D::new("lineage_bundle", "final").await;
    zether_account(&d, 1000, 1);
    let named = hidden(&d, 100).await;
    let d = d.alone(|_| ()).await;
    let api = d.r.api();
    let ask = |own: Option<u32>, link: Option<u32>| ZetherAnonDepositHidden {
        seed: d.r.seed.clone(),
        relayer: None,
        own_account: own.map(|i| d.own(i).1),
        own_link: link.map(|i| crate::op::ConfirmPayerLink { payer: d.own(i).1 }),
        ..named.clone()
    };
    let both = ZetherAnonDepositHidden {
        relayer: named.relayer.clone(),
        ..ask(Some(0), Some(0))
    };
    for (what, q, want) in [
        ("both named", both, "Argument"),
        ("unconfirmed", ask(Some(0), None), "ConfirmationMissing"),
        ("another", ask(Some(0), Some(1)), "ConfirmationMissing"),
        ("no account", ask(None, Some(0)), "Argument"),
    ] {
        forget(&d.r.c);
        let r = api.zether_anon_deposit_hidden(q).await;
        assert_eq!(code(r), want, "{what}");
        assert!(log(&d.r.c).is_empty(), "{what}: nothing read");
    }
    let r = api.zether_anon_deposit_hidden(ask(None, None)).await;
    assert_eq!(code(r), "SubmitPathNone", "no choice");
    let p = api.zether_anon_deposit_hidden(ask(Some(0), Some(0))).await;
    let p = p.unwrap();
    let t = &p.t.message["statement"]["transfer"];
    assert_eq!(t["beneficiaryUA"], json!(hex(&[0; 32])));
    assert_eq!(line(&p, "fee").as_deref(), Some("0"));
    assert_eq!(line(&p, "own-account"), Some(d.own(0).1));
    d.one_path(&p, 0).await;
    let id = d.own_send(&p, 0, None).await.unwrap();
    d.land(&p, None);
    assert!(matches!(d.state(&id).await, OpState::Landed { .. }));
    assert_eq!(d.r.c.lock().unwrap().sent.len(), 1);
    d.unasked();
}

/// CLI-SDK-0010, BCF-0003: a covered and an uncovered hidden deposit ask the node the same requests, and the facade's answer
/// is followed by none; CTR-ZTH-0042: an auditor choice the token's mode refuses is `Argument`.
#[tokio::test(flavor = "multi_thread")]
async fn hidden_deposit_requests_equal_for_every_outcome() {
    super::super::pool_srs::load_for_tests();
    let d = D::new("lineage_bundle", "final").await;
    zether_account(&d, 1000, 1);
    let api = d.r.api();
    let mut traces = vec![];
    let (few, many) = (hidden(&d, 100).await, hidden(&d, 5000).await);
    let omit = ZetherAnonDepositHidden {
        auditor: Some(ZetherAuditorChoice::Omit),
        ..few.clone()
    };
    for (q, ok) in [(few, true), (many, false), (omit, false)] {
        forget(&d.r.c);
        let r = api.zether_anon_deposit_hidden(q).await;
        assert_eq!(r.is_ok(), ok, "{:?}", r.map(|_| ()));
        let t: Vec<Value> = trace(&d.r.c);
        traces.push(t);
    }
    assert!(!traces[0].is_empty());
    assert_eq!(traces[0], traces[1]);
    assert_eq!(traces[0], traces[2]);
}

/// BCF-0005 at the SDK: a deposit previewed and never sent leaves the store as it was, no row and no sealed record; the same
/// payment submitted leaves both (the control).
#[tokio::test(flavor = "multi_thread")]
async fn cancelled_pool_preview_leaves_nothing() {
    super::super::pool_srs::load_for_tests();
    let d = D::new("lineage_bundle", "final").await;
    zether_account(&d, 1000, 1);
    let (_, h) = d.payee();
    let q = d.paying(42, d.request(&h, 3)).await;
    let of = hidden(&d, 100).await;
    let of = ZetherAnonDepositHidden {
        payee: q.payee.clone(),
        confirmed: q.confirmed.clone(),
        ..of
    };
    let api = d.r.api();
    let uas = [d.r.ua, w(&d.zether_scan().ua)];
    let was = held(&d, &uas).await;
    let a = api.zether_anon_deposit_public(q).await.unwrap();
    let b = api.zether_anon_deposit_hidden(of).await.unwrap();
    let op = d.r.s.op();
    op.quote(b.clone(), SubmitPath::Gateway).await.unwrap();
    op.end_preview();
    assert_eq!(held(&d, &uas).await, was);
    assert_eq!(was, (vec![None, None], 0));
    d.send(&a).await;
    d.send(&b).await;
    // the outgoing entry and the paid request of each, a write each
    assert_eq!(held(&d, &uas).await, (vec![Some(2), Some(2)], 2));
}

/// The writes of the pool's items of each UA, and the rows of `sdk.state`.
async fn held(d: &D, uas: &[W]) -> (Vec<Option<u64>>, usize) {
    let at = At::of(&d.r.s, "local", &d.r.token).unwrap();
    let set = crate::confidential::pool::open_set(&d.r.s, &d.r.seed).unwrap();
    let mut out = vec![];
    for ua in uas {
        let shelf = at.shelf(&d.r.seed, &set, *ua).unwrap();
        let kept = crate::confidential::pool_store::stored(&shelf).await;
        out.push(kept.unwrap().rev);
    }
    let rows = crate::op::state::rows(&d.r.s).await.unwrap();
    (out, rows.len())
}

/// OPL-0005 (3): a pool's hidden deposit debits the account, so it holds and is held as a debit is, by `sendCounter` in place of a
/// nonce: another deposit and an unshield, both ways. What nothing followed to its end, as an imported row, holds until the final
/// block has passed its counter or its nonce.
#[tokio::test(flavor = "multi_thread")]
async fn a_hidden_pool_deposit_holds_and_is_held() {
    super::super::pool_srs::load_for_tests();
    let d = D::new("lineage_bundle", "final").await;
    zether_account(&d, 1000, 1);
    d.r.c.lock().unwrap().timestamp = d.r.s.now();
    let api = d.r.api();
    let q = hidden(&d, 100).await;
    let deposit = || api.zether_anon_deposit_hidden(q.clone());
    let unshield = || {
        api.prepare_zether_unshield(crate::confidential::ZetherUnshield {
            seed: d.r.seed.clone(),
            account: 0,
            chain: "local".into(),
            token: d.r.token.clone(),
            batch: "0".into(),
            recipient: format!("0x{}{}", "00".repeat(12), &RECIPIENT[2..]),
            amount: "1".into(),
            valid_until_block: FAR,
            envelope: crate::wallet::Envelope {
                valid_until: d.r.c.lock().unwrap().timestamp + 60,
                mode: 0,
                relayer: None,
                fee: "0".into(),
                fee_recipient: None,
            },
            table_bits: Some(18),
            bound_bits: Some(20),
            second_auditor: None,
        })
    };
    assert_eq!(code(unshield().await), "Ok", "control");
    let op = d.send(&deposit().await.unwrap()).await;
    assert_eq!(code(unshield().await), "LaneCommitted");
    assert_eq!(code(deposit().await), "LaneCommitted");
    let mut row = crate::op::state::row(&d.r.s, &op).await.unwrap();
    row.state = "imported".into();
    crate::op::state::put(&d.r.s, &row).await.unwrap();
    assert_eq!(code(deposit().await), "LaneCommitted", "imported");
    // the counters' word of the account, `sendCounter` one further
    let ua = w(match &row.pool.as_ref().unwrap().ends {
        crate::op::row::Ends::Deposit { ua, .. } => ua,
        e => panic!("{e:?}"),
    });
    let root = add(&zether_prover::state::ROOT, 8);
    let at = add(&super::super::words::map_slot(&ua, &root), 4);
    let t = d.r.token.to_ascii_lowercase();
    let mut c = get(&d.r.c, &t, &at);
    c[7] += 1;
    put_word(&d.r.c, &t, &at, &c);
    assert_eq!(code(deposit().await), "Ok", "its counter passed");

    // the other way: a debit of the token in flight
    row.entry = "mtxUnshield".into();
    (row.from, row.batch, row.nonce) = (hx(&ua), "0".into(), "0".into());
    (row.pool, row.valid_until) = (None, u64::MAX);
    crate::op::state::put(&d.r.s, &row).await.unwrap();
    assert_eq!(code(deposit().await), "LaneCommitted");
    d.r.c.lock().unwrap().nonces.insert(t, 1);
    assert_eq!(code(deposit().await), "Ok", "its nonce passed");
}

// --- L6 Task 24: a group's deposit ---

/// The four kinds of a single group key, and a deposit of one: the SDK has no signer for any, said by a name of its own by
/// both calls, before any read.
#[tokio::test(flavor = "multi_thread")]
async fn group_key_kinds_are_refused_by_name() {
    let d = D::new("lineage_bundle", "final").await;
    let api = d.r.api();
    for kind in [0x0110u16, 0x0111, 0x0112, 0x0113] {
        let q = ZetherAnonDepositPublic {
            key: KeyRef::Ua {
                seed: d.r.seed.clone(),
                kind,
                account: 0,
                index: 0,
            },
            ..d.public(7)
        };
        forget(&d.r.c);
        let e = api.zether_anon_deposit_public(q.clone()).await;
        assert_eq!(code(e), "KindUnavailable", "{kind:#06x}");
        let e = api.zether_anon_deposit_propose(q, None, true, None).await;
        assert_eq!(code(e), "KindUnavailable", "{kind:#06x} proposed");
        assert!(log(&d.r.c).is_empty(), "{kind:#06x}: a read");
    }
}

#[cfg(feature = "account")]
pub(crate) mod group {
    use super::*;
    use crate::confidential::pool_custody::tests::public::{proposed, record, M};
    use crate::confidential::pool_custody::ZetherAnonCustodyAttestation;
    use crate::confidential::pool_store::ckpt_tests::{Fault, Faulty};
    use crate::op::MsigSlot;

    fn signs(s: &Sdk) -> u32 {
        s.signs.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// `q` with what its builder made and attested.
    pub(crate) fn over(
        q: &ZetherAnonDepositPublic,
        built: &ZetherAnonGroupDeposit,
        a: &ZetherAnonCustodyAttestation,
    ) -> ZetherAnonDepositPublic {
        ZetherAnonDepositPublic {
            group: Some(built.clone()),
            attestation: Some(a.clone()),
            ..q.clone()
        }
    }

    pub(crate) async fn sent(s: &Arc<Sdk>, p: &Arc<Prepared>) -> Result<String, SdkError> {
        let op = s.op();
        // the reference table has no row of an `msig` signer: the app's own figure
        let q = op.quote_with_gas(p.clone(), SubmitPath::Gateway, 3_000_000);
        let id = op.submit(p.clone(), q.await?).await?;
        crate::op::state::when(s, &id, |r| r.state == "sent").await;
        Ok(id)
    }

    /// ZAP-0053, ZAP-0077 "a group's deposit, proposed": two builds of one request differ, so the fields are handed over; two
    /// members on two devices prepare the same deposit from them and are shown who attested what; it is posted once, lands,
    /// the payee finds its note, and the builder, who never submitted it, resends the opening it had sealed.
    #[tokio::test(flavor = "multi_thread")]
    async fn msig_deposit_through_a_proposal() {
        let d = D::new("lineage_bundle", "final").await;
        let m = M::new(&d);
        let api = d.r.api();
        let (payee, h) = d.payee();
        let q = ZetherAnonDepositPublic {
            key: m.signer(vec![]),
            ..d.paying(42, d.request(&h, 3)).await
        };
        let other = proposed(&api, &q, None).await;
        let built = proposed(&api, &q, None).await;
        assert_ne!(built.salt, other.salt);
        assert_ne!(built.delivery, other.delivery);
        let a = m.attested(&d, Some(1), &record(&q, &built)).await;

        // the builder's device signs its slot, another's the second one and submits
        let (away, away_seed) = d.r.peer(|_| {}).await;
        let mine = ZetherAnonDepositPublic {
            key: m.signer(vec![m.slot(&d.r.seed, Some(1))]),
            ..over(&q, &built, &a)
        };
        let p = api.zether_anon_deposit_public(mine).await.unwrap();
        let member = d.r.s.op().member_sign(p.clone()).await.unwrap();
        let slots = vec![
            MsigSlot::Signed {
                index: m.at(Some(1)),
                member,
            },
            m.slot(&away_seed, None),
        ];
        let theirs = ZetherAnonDepositPublic {
            seed: away_seed.clone(),
            key: m.signer(slots),
            ..over(&q, &built, &a)
        };
        let second = away.confidential().zether_anon_deposit_public(theirs).await;
        let second = second.unwrap();
        assert_eq!(second.id(), p.id(), "one record for every signer");
        assert_eq!(second.t.message, p.t.message);
        assert_eq!(second.t.extra["delivery"], p.t.extra["delivery"]);
        for (n, v) in [
            ("custody.member", a.member.clone()),
            ("payee.recipient", hx(&payee)),
            ("custody.spends", "the payee".into()),
            ("denomination", "42".into()),
            ("label", built.label.clone()),
        ] {
            assert_eq!(line(&second, n), Some(v), "{n}");
        }
        assert!(line(&second, "custody.payee").is_some());
        let op = sent(&away, &second).await.expect("signed and posted");
        assert_eq!(d.posts(), 1);
        let body = d.g.lock().unwrap().bodies[0].clone();
        let v: Value = serde_json::from_str(&body).unwrap();
        let mut found = vec![];
        members(&v, &mut found);
        assert_eq!(found, [2], "two members sign: {body}");
        let at = d.land(&second, None);
        let state = away.op().state(op).await.unwrap();
        assert!(matches!(state, OpState::Landed { .. }), "{state:?}");
        let got = scan(&d.r.s, &d.scan_of(&payee)).await.unwrap().notes;
        assert!(got.iter().any(|n| n.root == at), "the payee's note");
        let own = d.scan_of(&m.ua);
        let n = scan(&d.r.s, &own).await.unwrap().notes;
        let n = n.iter().find(|n| n.root == at).expect("the outgoing one");
        assert_eq!(n.state, ZetherAnonNoteState::Outgoing);
        api.zether_anon_resend_opening(own, at).await.unwrap();
    }

    /// The length of every non-empty `members` list of a job.
    fn members(v: &Value, out: &mut Vec<usize>) {
        match v {
            Value::Object(o) => {
                if let Some(Value::Array(m)) = o.get("members") {
                    if !m.is_empty() {
                        out.push(m.len());
                    }
                }
                o.values().for_each(|x| members(x, out));
            }
            Value::Array(a) => a.iter().for_each(|x| members(x, out)),
            _ => {}
        }
    }

    /// The fields come back only once the outgoing record is sealed: a store that fails returns nothing, and the next build is
    /// another one.
    #[tokio::test(flavor = "multi_thread")]
    async fn proposal_returns_nothing_before_its_record_is_sealed() {
        let d = D::new("lineage_bundle", "final").await;
        let m = M::new(&d);
        let (_, h) = d.payee();
        let q = ZetherAnonDepositPublic {
            key: m.signer(vec![]),
            ..d.paying(42, d.request(&h, 3)).await
        };
        let f = Faulty::over(d.r.s.store.clone());
        let s = d.r.reopened_on(f.clone()).await;
        let api = s.confidential();
        f.arm(Fault::Entry(1));
        let e = api.zether_anon_deposit_propose(q.clone(), None, true, None);
        assert_eq!(code(e.await), "VaultIo");
        proposed(&api, &q, None).await;
    }

    /// Each word a proposal states is rebuilt by every signer: a changed leaf and a changed label are refused by name, another
    /// field under the attestation, all with nothing signed; so is a deposit the member set or the counter has left behind.
    #[tokio::test(flavor = "multi_thread")]
    async fn msig_deposit_refusals_sign_nothing() {
        let d = D::new("lineage_bundle", "final").await;
        let m = M::new(&d);
        let api = d.r.api();
        let slots = vec![m.slot(&d.r.seed, None), m.slot(&d.r.seed, Some(2))];
        let q = ZetherAnonDepositPublic {
            key: m.signer(slots),
            ..m.deposit(&d, 42)
        };
        let built = proposed(&api, &q, None).await;
        let a = m.attested(&d, Some(1), &record(&q, &built)).await;
        let good = over(&q, &built, &a);
        let before = signs(&d.r.s);
        let refused = async |what: &str, q: ZetherAnonDepositPublic, name: &str| {
            let e = api.zether_anon_deposit_public(q).await;
            assert_eq!(code(e), name, "{what}");
            assert_eq!((signs(&d.r.s), d.posts()), (before, 0), "{what}");
        };
        let with = |f: &dyn Fn(&mut ZetherAnonGroupDeposit)| {
            let mut b = built.clone();
            f(&mut b);
            over(&q, &b, &a)
        };
        let word = hx(&be(7));
        let leaf = with(&|b| b.leaf = word.clone());
        refused("another leaf", leaf, "LeafMismatch").await;
        let label = with(&|b| b.label = word.clone());
        refused("another label", label, "LeafMismatch").await;
        let salt = with(&|b| b.salt = format!("0x{}", "07".repeat(16)));
        refused("another salt", salt, "CustodyAttestationRefused").await;
        let until = ZetherAnonDepositPublic {
            valid_until_block: FAR + 1,
            ..good.clone()
        };
        refused("another last block", until, "CustodyAttestationRefused").await;
        let named = with(&|b| b.builder = Some("A".into()));
        refused("a builder named beside its attestation", named, "Argument").await;
        for (what, group, attestation) in [
            ("nothing built", None, Some(a.clone())),
            ("not attested", Some(built.clone()), None),
            ("neither", None, None),
        ] {
            let q = ZetherAnonDepositPublic {
                group,
                attestation,
                ..q.clone()
            };
            refused(what, q, "Argument").await;
        }
        let dummy = ZetherAnonDepositPublic {
            dummy: true,
            ..good.clone()
        };
        refused("a dummy record that is not there", dummy, "Argument").await;
        let single = ZetherAnonDepositPublic {
            key: d.public(1).key,
            ..good.clone()
        };
        refused("one key's deposit from a proposal", single, "Argument").await;

        // prepared, and the attesting member disabled before a slot signs
        let p = api.zether_anon_deposit_public(good.clone()).await.unwrap();
        m.now(&d, &m.first, 1, 0b111 & !(1 << m.at(Some(1))));
        assert_eq!(code(sent(&d.r.s, &p).await), "CustodyAttestationRefused");
        let one = ZetherAnonDepositPublic {
            key: m.signer(vec![m.slot(&d.r.seed, None)]),
            ..good.clone()
        };
        m.now(&d, &m.first, 0, 0b111);
        let single = api.zether_anon_deposit_public(one).await.unwrap();
        m.now(&d, &m.first, 1, 0b111 & !(1 << m.at(Some(1))));
        let e = d.r.s.op().member_sign(single).await;
        assert_eq!(code(e), "CustodyAttestationRefused");
        assert_eq!((signs(&d.r.s), d.posts()), (before, 0));
        m.now(&d, &m.first, 0, 0b111);
        let p = api.zether_anon_deposit_public(good.clone()).await.unwrap();
        sent(&d.r.s, &p).await.expect("the control");
        assert_eq!(d.posts(), 1);
        // the counter it was built at is used
        d.land(&p, None);
        let e = api.zether_anon_deposit_public(good).await;
        assert_eq!(code(e), "PreparedStale");
    }

    /// The member is told first that its seed alone holds the note: refused by name before any read until it was. A single key
    /// proposes nothing. The deposit for the `msig` itself is then its attesting member's to find and spend.
    #[tokio::test(flavor = "multi_thread")]
    async fn proposal_tells_its_builder_first() {
        let d = D::new("lineage_bundle", "final").await;
        let m = M::new(&d);
        let api = d.r.api();
        let q = m.deposit(&d, 42);
        forget(&d.r.c);
        let e = api.zether_anon_deposit_propose(q.clone(), None, false, None);
        assert_eq!(code(e.await), "ConfirmationMissing");
        assert!(log(&d.r.c).is_empty());
        let e = api.zether_anon_deposit_propose(d.public(42), None, true, None);
        assert_eq!(code(e.await), "Argument", "a single key");
        let b = Some("A".to_owned());
        let e = api.zether_anon_deposit_propose(q.clone(), b, true, None);
        assert_eq!(code(e.await), "Argument", "a builder on an msig");
        let built = proposed(&api, &q, None).await;
        let e = ZetherAnonDepositPublic {
            group: Some(built.clone()),
            ..q.clone()
        };
        let e = api.zether_anon_deposit_propose(e, None, true, None).await;
        assert_eq!(code(e), "Argument", "a proposal of a proposal");
        let a = m.attested(&d, None, &record(&q, &built)).await;
        let slots = vec![m.slot(&d.r.seed, None), m.slot(&d.r.seed, Some(1))];
        let q = ZetherAnonDepositPublic {
            key: m.signer(slots),
            ..over(&q, &built, &a)
        };
        let p = api.zether_anon_deposit_public(q).await.unwrap();
        assert_eq!(line(&p, "payee").as_deref(), Some("self"));
        assert!(line(&p, "custody.spends").unwrap().contains("attesting"));
        sent(&d.r.s, &p).await.unwrap();
        let at = d.land(&p, None);
        let n = scan(&d.r.s, &d.scan_of(&m.ua)).await.unwrap().notes;
        let n = n.iter().find(|n| n.root == at).expect("the own note");
        assert_eq!(n.state, ZetherAnonNoteState::Spendable);
    }

    /// The registered `bls12381-multi` group, 2 of the accounts 0 to 2 of the words: its UA, and an account's key in it.
    pub(crate) fn bls_group(d: &D) -> (W, impl Fn(&str, u32) -> KeyRef) {
        let set = crate::confidential::pool::open_set(&d.r.s, &d.r.seed).unwrap();
        let keys: Vec<[u8; 256]> = (0..3)
            .map(|a| set.wallet.ua_key(0x0121, a, 0).unwrap().key_data())
            .map(|k| k.try_into().unwrap())
            .collect();
        let (kd, _) = scaas_ua::bls_multi::build_key_data_unweighted(&keys, 2).unwrap();
        let ua = scaas_ua::derive_ua(0x0121, &kd, false).unwrap();
        register(&d.r.c, &ua, 0x0121);
        let member = move |seed: &str, account| KeyRef::BlsMulti {
            seed: seed.into(),
            account,
            index: 0,
            key_data: hx(&kd),
        };
        (ua, member)
    }

    /// ZAP-0053 on a `bls12381-multi` group: every participant is shown the custody terms and that the builder is only what the
    /// proposal says; the partials of two devices land it.
    #[tokio::test(flavor = "multi_thread")]
    async fn bls_multi_deposit_shows_its_terms() {
        let d = D::new("lineage_bundle", "final").await;
        let api = d.r.api();
        let (_, member) = bls_group(&d);
        let (_, h) = d.payee();
        let q = ZetherAnonDepositPublic {
            key: member(&d.r.seed, 0),
            ..d.paying(42, d.request(&h, 3)).await
        };
        let long = "x".repeat(65);
        for b in [
            None,
            Some(""),
            Some("a\nb"),
            Some("a\u{202e}b"),
            Some(&*long),
        ] {
            let e = api.zether_anon_deposit_propose(q.clone(), b.map(str::to_owned), true, None);
            assert_eq!(code(e.await), "Argument", "{b:?}");
        }
        let stranger = ZetherAnonDepositPublic {
            key: member(&d.r.seed, 5),
            ..q.clone()
        };
        let e = api.zether_anon_deposit_propose(stranger, Some("A".into()), true, None);
        assert_eq!(code(e.await), "Argument", "no participant");
        let built = proposed(&api, &q, Some("Alice")).await;
        let good = ZetherAnonDepositPublic {
            group: Some(built.clone()),
            ..q
        };
        let mut bad = good.clone();
        bad.group.as_mut().unwrap().leaf = hx(&be(7));
        assert_eq!(
            code(api.zether_anon_deposit_public(bad).await),
            "LeafMismatch"
        );
        let p = api.zether_anon_deposit_public(good.clone()).await.unwrap();
        assert!(line(&p, "group.terms").is_some() && line(&p, "group.payee").is_some());
        let shown = p.review().into_iter().find(|f| f.name == "group.builder");
        let shown = shown.unwrap().display;
        assert_eq!(shown, "Alice (named by the proposal, not verified)");
        assert_eq!(line(&p, "custody.member"), None, "no one is attested");
        let (away, away_seed) = d.r.peer(|_| {}).await;
        let theirs = ZetherAnonDepositPublic {
            seed: away_seed.clone(),
            key: member(&away_seed, 1),
            ..good
        };
        let second = away.confidential().zether_anon_deposit_public(theirs).await;
        let second = second.unwrap();
        assert_eq!(second.id(), p.id());
        let op = d.r.s.op();
        let mine = op.bls_multi_part(p.clone(), member(&d.r.seed, 0)).await;
        let theirs = away
            .op()
            .bls_multi_part(second, member(&away_seed, 1))
            .await;
        let signed = vec![mine.unwrap(), theirs.unwrap()];
        assert!(signed.iter().all(|x| op.bls_multi_part_ok(&p, x)));
        let quote = op.quote_with_gas(p.clone(), SubmitPath::Gateway, 3_000_000);
        let quote = quote.await.unwrap();
        let id = op.submit_bls_multi(p.clone(), quote, signed, false).await;
        let id = id.unwrap();
        crate::op::state::when(&d.r.s, &id, |r| r.state == "sent").await;
        assert_eq!(d.posts(), 1);
        d.land(&p, None);
        assert!(matches!(d.state(&id).await, OpState::Landed { .. }));
    }

    /// ZAP-0059 "The own account" (3): a `bls12381-multi` group's deposit from a member's own account asks the confirmation that names it,
    /// a call of its own; no other operation takes one.
    #[tokio::test(flavor = "multi_thread")]
    async fn own_account_sends_a_groups_deposit() {
        let d = D::new("lineage_bundle", "final").await.alone(|_| ()).await;
        let api = d.r.api();
        let (_, member) = bls_group(&d);
        let q = ZetherAnonDepositPublic {
            key: member(&d.r.seed, 0),
            ..d.public(42)
        };
        let built = proposed(&api, &q, Some("Alice")).await;
        let q = ZetherAnonDepositPublic {
            group: Some(built),
            ..q
        };
        let p = api.zether_anon_deposit_public(q).await.unwrap();
        let op = d.r.s.op();
        let mut parts = vec![];
        for i in [0, 1] {
            let part = op.bls_multi_part(p.clone(), member(&d.r.seed, i)).await;
            parts.push(part.unwrap());
        }
        let payer = d.own(0).0;
        let path = SubmitPath::SelfRelay { payer };
        let q = op.quote_with_gas(p.clone(), path, 3_000_000).await.unwrap();
        let r = op.submit_bls_multi(p.clone(), q.clone(), parts.clone(), false);
        assert_eq!(code(r.await), "ConfirmationMissing");
        let linked = |i| {
            let link = crate::op::ConfirmPayerLink { payer: d.own(i).1 };
            op.submit_bls_multi_linked(p.clone(), q.clone(), parts.clone(), false, link)
        };
        assert_eq!(code(linked(1).await), "ConfirmationMissing");
        assert!(d.r.c.lock().unwrap().sent.is_empty());
        let id = linked(0).await.unwrap();
        crate::op::state::when(&d.r.s, &id, |r| r.state == "sent").await;
        d.land(&p, None);
        assert!(matches!(d.state(&id).await, OpState::Landed { .. }));
        d.unasked();
    }
}
