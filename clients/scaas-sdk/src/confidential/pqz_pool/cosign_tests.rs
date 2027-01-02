// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L6 Task 20: an `msig` of two seeds as the depositor of a public and of a hidden deposit, as the ASP and in its own exit,
//! its members on two devices that share the chain and what one hands the other. Every signature is judged by the registry's rule, every
//! refusal stands beside what lands. UNAUDITED.
use super::super::super::cosign::Cosign;
use super::super::super::custody::*;
use super::super::super::door::FAMILY;
use super::super::super::hidden::PqzAnonDepositHidden;
use super::super::super::pages::El;
use super::super::super::ragequit::*;
use super::super::super::scan::{PqzAnonAspLists, PqzAnonNoteState};
use super::super::super::spend::{PqzAnonCarrier, PqzAnonPayout, PqzAnonWithdraw};
use super::super::super::world::{
    low, named, one, own_account, request, sdk_on, wallet, words_as, words_in, World, OTHER, OWNER,
    REG,
};
use super::*;
use crate::account::msig::tests::record_answers;
use crate::confidential::pool_custody::tests::public::{answers, registration};
use crate::confidential::pool_read::tests::fake_chain::executed_log;
use crate::confidential::pool_read::tests::{publish_in, read_json};
use crate::confidential::verdict::slot_of;
use crate::confidential::words::{add, map_slot};
use crate::confidential::{PqzAnonViewKey, PqzAnonViewScope};
use crate::op::MsigSlot;
use crate::vault::MemoryStore;
use crate::wallet::Envelope;
use scaas_ua::facade::pqz_backup::PURPOSE_PQZ_SHARE;
use scaas_ua::pqz3k::{GroupRecord, Reads as Agreed};
use scaas_ua::ua_portable::{check_authorization_current, MemberSig, MsigMember, MsigStructure};
use scaas_ua::wallet::{ContainerExpect, ExpectedSender, Recipient, UaKey};

/// The words of the wallet `D` opens.
const FIRST: &str = "bench hurt jump file august wise shallow faculty impulse spring exact slush thunder author capable act festival slice deposit sauce coconut afford frown better";
/// The payee of the shared rows of published requests, and their token (`payment_request_state_family2.json`).
const PUBLISHED: &str = "secp256k1/honest";

/// The `msig` 2 of 2 of the first keys of two seeds; `0` builds and attests, `1` cosigns.
struct G {
    kind: u16,
    ua: W,
    first: Vec<u8>,
    data: [(W, Vec<u8>); 2],
}

/// One device: its SDK and its member's seed there.
struct Dev {
    s: Arc<Sdk>,
    seed: String,
    who: usize,
}

fn own_key(words: &str, kind: u16) -> UaKey {
    wallet(words).ua_key(kind, 0, 0).unwrap()
}

impl G {
    fn new(words: [&str; 2], kind: u16) -> G {
        let data = words.map(|w| {
            let k = own_key(w, kind);
            (k.ua().unwrap(), k.key_data())
        });
        let first = G::structure(kind, &data, 2);
        G {
            kind,
            ua: scaas_ua::derive_ua(MSIG, &first, false).unwrap(),
            first,
            data,
        }
    }

    /// Every member of the weight at which the threshold takes them all, or at least one.
    fn structure(kind: u16, data: &[(W, Vec<u8>)], threshold: u16) -> Vec<u8> {
        let mut members: Vec<MsigMember> = data
            .iter()
            .map(|(id, _)| MsigMember {
                kind,
                id: *id,
                weight: threshold.div_ceil(data.len() as u16),
            })
            .collect();
        members.sort_by_key(|m| m.id);
        MsigStructure { threshold, members }.key_data()
    }

    /// The registry's answers: `now` its structure at `version`, with its members' keys.
    fn rows(&self, now: &[u8], version: u64) -> Vec<(String, String)> {
        let mut out = record_answers(&self.first, now, version, 0b11, 0b11);
        let of = |(id, k): &(W, Vec<u8>)| registration(id, self.kind, k);
        out.extend(self.data.iter().map(of));
        out
    }

    fn on(&self, p: &Pub, now: &[u8], version: u64) {
        answers(&p.d.r.c, self.rows(now, version));
        register(&p.d.r.c, &self.ua, MSIG);
    }

    fn seat(&self, who: usize) -> u16 {
        u16::from(self.data[who].0 > self.data[1 - who].0)
    }

    fn slot(&self, d: &Dev) -> MsigSlot {
        MsigSlot::Member {
            index: self.seat(d.who),
            key: self.own(d),
        }
    }

    fn own(&self, d: &Dev) -> KeyRef {
        KeyRef::Ua {
            seed: d.seed.clone(),
            kind: self.kind,
            account: 0,
            index: 0,
        }
    }

    fn signer(&self, slots: Vec<MsigSlot>) -> KeyRef {
        KeyRef::Msig {
            ua: hex(&self.ua),
            slots,
        }
    }

    /// `sig`, a `UASig`'s JSON, is one the registry takes of this `msig` for `digest` under `purpose`; its slots.
    fn takes(&self, r: (u64, &str, &str), sig: &Value, digest: &str, purpose: &str) -> Vec<u16> {
        let w = |s: &str| <W>::try_from(unhex(s).unwrap()).unwrap();
        let bytes = |v: &Value| unhex(v.as_str().unwrap()).unwrap();
        let slots: Vec<MemberSig> = (sig["members"].as_array().unwrap().iter())
            .map(|m| MemberSig {
                index: dec(&m["index"]).unwrap().to::<u16>(),
                members: vec![],
                sig: bytes(&m["sig"]),
            })
            .collect();
        let domain = scaas_ua::Domain {
            generation: 1,
            chain_id: r.0,
            registry: addr20(r.1).unwrap(),
            chain_uid: w(r.2),
        };
        let member = |id: W| {
            let k = self.data.iter().find(|(i, _)| *i == id);
            k.map(|(_, k)| (self.kind, k.clone()))
        };
        let got = check_authorization_current(
            &self.first,
            &self.ua,
            &match purpose {
                "pqz-pool" => scaas_ua::pqz_pool_purpose_tag(),
                p => scaas_ua::purpose_tag(p).unwrap(),
            },
            &w(digest),
            &bytes(&sig["signature"]),
            &slots,
            &domain,
            &member,
            &|_, _| None,
            Some(&|_, _| true),
        );
        assert_eq!(got, Ok(()), "the registry's rule");
        slots.iter().map(|s| s.index).collect()
    }

    /// The PQZ key of the `msig`, version 0, in the wallet of `d`, as its members rebuild it from a sealed backup.
    fn give(&self, d: &Dev, key: &scaas_ua::facade::pqz::PqzKey) {
        let set = open_set(&d.s, &d.seed).unwrap();
        let own = set.wallet.ua_key(self.kind, 0, 0).unwrap();
        let kem = own.kem_key(0).unwrap();
        let to = Recipient::ua(self.kind, &own.key_data(), 0, &kem.kem_pk()).unwrap();
        let b = key.seal_seed_backup(&own, &self.first, 0, Some(1), &[to]);
        let from = [own.ua().unwrap()];
        let e = ContainerExpect {
            purpose: PURPOSE_PQZ_SHARE,
            sender: ExpectedSender::Set(&from),
            recipient: kem.recipient(),
        };
        let hash = scaas_ua::key_hash_of(scaas_ua::PQZ_SCHEME, &key.pk());
        let r = GroupRecord {
            ua: self.ua,
            kind: MSIG,
            key_class: 1,
            chain_uid: [0xc5; 32],
            token: [0; 20],
            opening: false,
            version: 0,
            pqz_key_hash: hash.unwrap().unwrap(),
            open_kem_hash: [0; 32],
            proof_stored: true,
            current: 0,
            latest: 0,
            reads: Agreed {
                block: 90,
                finalized: true,
                strict_majority: true,
            },
        };
        let none = |_: W| None;
        let w = &set.wallet;
        let got = w.reconstruct_pqz_seed(&kem, &b.unwrap().shares, &e, &none, &|_| None, None, &r);
        got.unwrap();
    }
}

/// The entry's measured row with a populated delivery, which no table has.
fn delivering(c: &mut crate::ChainProfile) {
    c.gas.base.push(crate::GasBase {
        entry: "mtxPoolDepositHidden".into(),
        kind: "pqz".into(),
        variant: Some("op1=pqzl,U=0,delivery=populated,step=0,path=precompile".into()),
        fresh: true,
        gas: 29_000_000,
        regular: Some(5_600_000),
        per_item_also: None,
        per_byte: None,
        save: None,
        fee_extra: None,
        ua_extra: None,
        per_item: None,
    });
}

/// A pool whose token is the one of the shared published requests, the `msig` `g` on its registry, and its members' two devices.
async fn pool(e: &[&str], kind: u16) -> (Pub, G, [Dev; 2]) {
    let mut p = Pub::new(e).await;
    let rows = read_json("vectors/ua/payment_request_state_family2.json");
    let was = p.d.r.token.to_ascii_lowercase();
    let token = rows["token"].as_str().unwrap().to_ascii_lowercase();
    assert_eq!(rows["chainUid"].as_str().unwrap(), p.d.r.uid);
    {
        let mut c = p.d.r.c.lock().unwrap();
        c.timestamp = p.d.r.s.now();
        c.block_gas_limit = 200_000_000;
        let code = c.code[&was].clone();
        c.code.insert(token.clone(), code);
        let all = rows["rows"].as_array().unwrap().iter();
        let row = all.clone().find(|r| r["name"] == PUBLISHED).unwrap();
        let text = |v: &Value| v.as_str().unwrap().to_ascii_lowercase();
        for w in row["words"].as_array().unwrap() {
            c.storage
                .insert((REGISTRY.into(), text(&w[0])), text(&w[1]));
        }
        for a in row["code"].as_array().unwrap() {
            c.code.insert(text(&a[0]), text(&a[1]));
        }
    }
    p.d.r.token = token;
    pqz_token(&p.d.r.c, &p.d.r.token, 0);
    p.lists(e);
    p.serve(|v| v.config.associationMode = 0);
    answer(&p.d.r.c, &p.d.r.token, poolAssocStepCall::SELECTOR, &be(0));
    let g = G::new([FIRST, OWNER], kind);
    g.on(&p, &g.first, 0);
    let (s, seed) = p.d.r.peer(delivering).await;
    let a = Dev { s, seed, who: 0 };
    let (s, _) = p.d.r.peer(delivering).await;
    let seed = words_as(&s, "beside", OWNER).await;
    let b = Dev { s, seed, who: 1 };
    (p, g, [a, b])
}

/// The three payees of a deposit: the `msig` itself, an owner's request, a UA's published one.
async fn payees(p: &Pub, d: &Dev) -> Vec<(Option<AnonPayee>, Option<AnonPayeeTerms>)> {
    let rows = read_json("vectors/ua/payment_request_state_family2.json");
    let mut all = rows["rows"].as_array().unwrap().iter();
    let ua = all.find(|r| r["name"] == PUBLISHED).unwrap()["payee"].clone();
    let ua = serde_json::from_value(ua).unwrap();
    let token = addr20(&p.d.r.token).unwrap();
    let mut out = vec![(None, None)];
    for to in [p.payee(token).await, AnonPayee::Published { ua }] {
        let api = d.s.confidential();
        let t = api.pqz_anon_payee_terms("local".into(), p.d.r.token.clone(), to.clone());
        out.push((Some(to), Some(t.await.unwrap())));
    }
    out
}

/// A deposit of either form, as every device of the group names it: its seed and its slots its own.
#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
enum Ask {
    Public(PqzAnonDepositPublic),
    Hidden(PqzAnonDepositHidden),
}

impl Ask {
    fn record(&self) -> PqzAnonCustodyRecord {
        match self.clone() {
            Ask::Public(deposit) => PqzAnonCustodyRecord::DepositPublic { deposit },
            Ask::Hidden(deposit) => PqzAnonCustodyRecord::DepositHidden { deposit },
        }
    }
    fn attested(self, a: PqzAnonCustodyAttestation) -> Ask {
        let attestation = Some(a);
        match self {
            Ask::Public(q) => Ask::Public(PqzAnonDepositPublic { attestation, ..q }),
            Ask::Hidden(q) => Ask::Hidden(PqzAnonDepositHidden { attestation, ..q }),
        }
    }
    fn attestation(&self) -> PqzAnonCustodyAttestation {
        match self {
            Ask::Public(q) => q.attestation.clone().unwrap(),
            Ask::Hidden(q) => q.attestation.clone().unwrap(),
        }
    }
    fn to(self, (payee, confirmed): (Option<AnonPayee>, Option<AnonPayeeTerms>)) -> Ask {
        match self {
            Ask::Public(q) => Ask::Public(PqzAnonDepositPublic {
                payee,
                confirmed,
                ..q
            }),
            Ask::Hidden(q) => Ask::Hidden(PqzAnonDepositHidden {
                payee,
                confirmed,
                ..q
            }),
        }
    }
    /// On the device `d`, signed by these slots.
    fn on(self, g: &G, d: &Dev, slots: Vec<MsigSlot>) -> Ask {
        let (seed, key) = (d.seed.clone(), g.signer(slots));
        match self {
            Ask::Public(q) => Ask::Public(PqzAnonDepositPublic { seed, key, ..q }),
            Ask::Hidden(q) => Ask::Hidden(PqzAnonDepositHidden { seed, key, ..q }),
        }
    }
    async fn prepare(&self, d: &Dev) -> Result<Arc<Prepared>, SdkError> {
        let c = d.s.confidential();
        match self.clone() {
            Ask::Public(q) => c.pqz_anon_deposit_public(q).await,
            Ask::Hidden(q) => c.pqz_anon_deposit_hidden(q).await,
        }
    }
    /// What the wallet of `d` makes of it.
    async fn propose(
        &self,
        d: &Dev,
        told: bool,
        from: Option<Arc<PqzAnonViewKey>>,
    ) -> Result<Ask, SdkError> {
        let c = d.s.confidential();
        Ok(match self.clone() {
            Ask::Public(q) => {
                let made = c.pqz_anon_deposit_public_propose(q.clone(), told, from);
                let group = Some(made.await?);
                Ask::Public(PqzAnonDepositPublic { group, ..q })
            }
            Ask::Hidden(q) => {
                let made = c.pqz_anon_deposit_hidden_propose(q.clone(), told, from);
                let group = Some(made.await?);
                Ask::Hidden(PqzAnonDepositHidden { group, ..q })
            }
        })
    }
}

impl G {
    fn public(&self, p: &Pub, v: u64) -> Ask {
        Ask::Public(PqzAnonDepositPublic {
            key: self.signer(vec![]),
            ..p.deposit(v)
        })
    }

    fn hidden(&self, p: &Pub, d: &Dev, v: u64) -> Ask {
        Ask::Hidden(PqzAnonDepositHidden {
            seed: d.seed.clone(),
            key: self.signer(vec![]),
            key_version: 0,
            chain: "local".into(),
            token: p.d.r.token.clone(),
            amount: v.to_string(),
            payee: None,
            confirmed: None,
            batch: None,
            valid_until_block: FAR,
            envelope: Envelope {
                valid_until: p.d.r.s.now() + 3_600,
                mode: 0,
                relayer: None,
                fee: "0".into(),
                fee_recipient: None,
            },
            payer: None,
            own_steps: None,
            own_link: None,
            submitter: false,
            group: None,
            attestation: None,
            accept_token_key_exposure: None,
        })
    }

    /// `q` built and attested by the member of `d`: shown first, signed once that was confirmed.
    async fn built(&self, d: &Dev, q: Ask) -> Ask {
        let q = q.on(self, d, vec![]).propose(d, true, None).await.unwrap();
        let mut r = PqzAnonCustodyAttest {
            seed: d.seed.clone(),
            key: self.own(d),
            chain: "local".into(),
            token: token_of(&q),
            msig: hex(&self.ua),
            record: q.record(),
            confirmed: None,
        };
        let api = d.s.confidential();
        let shown = api.pqz_anon_custody_attest(r.clone(), None).await.unwrap();
        assert_eq!(shown.attestation, None, "nothing signed yet");
        r.confirmed = Some(shown.shown);
        let a = api.pqz_anon_custody_attest(r, None).await.unwrap();
        q.attested(a.attestation.expect("confirmed"))
    }

    /// The custody check of `q` on `d`.
    async fn checks(&self, d: &Dev, q: &Ask) -> Result<PqzAnonCustody, SdkError> {
        let r = PqzAnonCustodyCheck {
            seed: d.seed.clone(),
            chain: "local".into(),
            token: token_of(q),
            msig: hex(&self.ua),
            record: q.record(),
            attestation: q.attestation(),
            approve: false,
        };
        d.s.confidential().pqz_anon_custody_check(r, None).await
    }

    /// The slot of `d` signs `q` there, as the other devices take it.
    async fn signs(&self, d: &Dev, q: &Ask) -> Result<MsigSlot, SdkError> {
        let p = q.clone().on(self, d, vec![self.slot(d)]).prepare(d).await?;
        let member = d.s.op().member_sign(p).await?;
        Ok(MsigSlot::Signed {
            index: self.seat(d.who),
            member,
        })
    }
}

fn token_of(q: &Ask) -> String {
    match q {
        Ask::Public(q) => q.token.clone(),
        Ask::Hidden(q) => q.token.clone(),
    }
}

fn line_of(p: &Prepared, n: &str) -> String {
    let l = p.review().into_iter().find(|f| f.name == n);
    l.unwrap_or_else(|| panic!("no line {n}")).value
}

/// `p` posted to the gateway from `d`: the operation as it took it, and its row.
async fn posted(p: &Pub, d: &Dev, q: &Arc<Prepared>) -> Result<(Value, String), SdkError> {
    let (op, before) = (d.s.op(), p.d.posts());
    let quote = op.quote(q.clone(), SubmitPath::Gateway).await?;
    let id = op.submit(q.clone(), quote).await?;
    for _ in 0..3_000 {
        if p.d.posts() > before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let body = p.d.g.lock().unwrap().bodies.last().cloned().unwrap();
    let body: Value = serde_json::from_str(&body.to_string()).unwrap();
    let body = body
        .as_str()
        .map_or(body.clone(), |s| serde_json::from_str(s).unwrap());
    Ok((body["op"].clone(), id))
}

/// The registry of `p`, as [`G::takes`] names it.
fn domain_of(p: &Pub) -> (u64, &str, &str) {
    (CHAIN_ID, REGISTRY, &p.d.r.uid)
}

/// The PQZ account of the shared row `B:` under `ua` on `p`'s token; its key.
fn account(p: &Pub, ua: &W) -> scaas_ua::facade::pqz::PqzKey {
    let (c, token) = (&p.d.r.c, &p.d.r.token);
    let set = scaas_ua::facade::pqz::pqz_set().name;
    let rows = read_json(&format!("vectors/pqz/{set}/wallet_state.json"));
    let mut all = rows["rows"].as_array().unwrap().iter();
    let row = all.find(|r| r["name"].as_str().unwrap().starts_with("B:"));
    let q = &row.unwrap()["request"];
    let w = |v: &Value| <W>::try_from(unhex(v.as_str().unwrap()).unwrap()).unwrap();
    let put = crate::confidential::pool_read::tests::put;
    let version = be(q["keyVersion"].as_u64().unwrap());
    let psid = slot_of("psid").0;
    put(c, token, &psid, &w(&q["psid"]));
    // `psid` is the namespace's word 2, the accounts' mapping its word 8, the counters' its word 12
    let base = map_slot(&version, &map_slot(ua, &add(&psid, 6)));
    for (i, a) in (0..).zip(q["account"].as_array().unwrap()) {
        put(c, token, &add(&base, i), &w(a));
    }
    let counter = map_slot(ua, &add(&psid, 10));
    put(c, token, &counter, &w(&q["sendCounterWord"]));
    for e in q["pending"].as_array().unwrap() {
        let at = map_slot(&be(e["index"].as_u64().unwrap()), &add(&base, 4));
        put(c, token, &at, &w(&e["word"]));
    }
    for (i, a) in (0..).zip(q["accWords"].as_array().unwrap()) {
        put(c, token, &add(&base, 5 + i), &w(a));
    }
    let key = map_slot(&version, &map_slot(ua, &be(2)));
    put(c, REGISTRY, &key, &w(&q["keyRecord"]));
    put(c, REGISTRY, &map_slot(ua, &be(17)), &w(&q["keyVersions"]));
    for b in q["blobs"].as_array().unwrap() {
        let at = b["address"].as_str().unwrap().to_ascii_lowercase();
        let code = b["code"].as_str().unwrap().to_owned();
        c.lock().unwrap().code.insert(at, code);
    }
    let of: &'static scaas_ua::wallet::Wallet = Box::leak(Box::new(wallet(FIRST)));
    of.pqz_key(0, 1).unwrap()
}

/// PQP-0090, PQP-0112, PQP-0116: a public deposit of an `msig` for itself, for a request and for a UA alone. One member builds and attests;
/// the other's device checks that over its own reads, is shown who spends, recovers and takes back, and signs; the first adds its slot and
/// sends. What the gateway took is what was shown, and the registry takes its signature.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_anon_deposit_by_msig_lands_public() {
    let (p, g, [a, b]) = pool(&["mtxPoolDepositPublic"], KIND).await;
    for (n, to) in payees(&p, &a).await.into_iter().enumerate() {
        let paid = to.0.is_some();
        p.serve(|v| v.deposits.clear());
        let q = g.built(&a, g.public(&p, 1_000).to(to)).await;
        let c = g.checks(&b, &q).await.unwrap();
        assert_eq!(
            (c.role, c.member.as_deref()),
            (1, Some(&hex(&g.data[0].0)[..]))
        );
        let who = (c.spends, c.recovers, c.ragequits);
        let want = match paid {
            true => (PqzAnonCustodian::Payee, PqzAnonCustodian::Nobody),
            false => (PqzAnonCustodian::Member, PqzAnonCustodian::Group),
        };
        assert_eq!(who, (want.0, PqzAnonCustodian::Member, want.1), "{n}");

        let theirs = g.signs(&b, &q).await.unwrap();
        let both = q.on(&g, &a, vec![theirs, g.slot(&a)]);
        let x = both.prepare(&a).await.unwrap();
        assert_eq!(line_of(&x, "custody.member"), hex(&g.data[0].0));
        assert!(!line_of(&x, "custody.spends").is_empty());
        let (op, id) = posted(&p, &a, &x).await.unwrap();
        assert_eq!(op["entry"], "mtxPoolDepositPublic");
        assert_eq!(op["args"]["d"]["salt"], x.t.message["salt"]);
        let slots = g.takes(domain_of(&p), &op["args"]["poolAuth"], &x.id(), "pqz-pool");
        assert_eq!(slots, [0, 1]);
        p.lands(&x);
        p.d.later();
        let s = a.s.op().state(id).await.unwrap();
        assert!(matches!(s, OpState::Landed { .. }), "{n}: {s:?}");
    }
}

/// The same of a hidden one: the building member's wallet, given the group's PQZ key, proves; each slot signs the debit and the envelope,
/// a device that holds the key over the amount it recovers, one that does not over the building member's word, by name.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_anon_deposit_by_msig_lands_hidden() {
    let (p, g, [a, b]) = pool(&["mtxPoolDepositComplete"], KIND).await;
    let key = account(&p, &g.ua);
    let q = g.hidden(&p, &a, 100);
    let got = q.propose(&a, true, None).await;
    assert_eq!(code(got), "Argument", "a wallet without the group's key");
    g.give(&a, &key);
    for (n, to) in payees(&p, &a).await.into_iter().enumerate() {
        let q = g.built(&a, q.clone().to(to)).await;
        g.checks(&b, &q).await.unwrap();
        let there = q.clone().on(&g, &b, vec![g.slot(&b)]);
        let x = there.prepare(&b).await.unwrap();
        let holds = n == 2;
        let word = match holds {
            true => "checked on this device",
            false => "the building member's word",
        };
        assert!(line_of(&x, "amount").contains(word), "{n}");
        assert!(line_of(&x, "recovery").contains("vault or backup entry"));
        let theirs = g.signs(&b, &q).await.unwrap();
        let both = q.on(&g, &a, vec![g.slot(&a), theirs]);
        let x = both.prepare(&a).await.unwrap();
        let (op, id) = posted(&p, &a, &x).await.unwrap();
        assert_eq!(op["entry"], "mtxPoolDepositHidden");
        let args = &op["args"];
        let of = Cosign::of(&a.s, &x).await.unwrap().unwrap();
        let debit = hex(&of[1].td().digest().unwrap());
        for (sig, digest, purpose) in [
            (&op["auth"], x.id(), "metatx"),
            (&args["pqzAuth"], debit, "zether-auth"),
        ] {
            assert_eq!(g.takes(domain_of(&p), sig, &digest, purpose), [0, 1]);
        }
        assert_ne!(op["auth"], args["pqzAuth"]);
        {
            let mut c = p.d.r.c.lock().unwrap();
            let at = c.finalized;
            let log = executed_log(&p.d.r.token, &x.id(), at, false);
            c.logs.push(log);
        }
        p.serve(|v| v.nonce += 1);
        answer(&p.d.r.c, &p.d.r.token, poolAssocStepCall::SELECTOR, &be(0));
        let s = a.s.op().state(id).await.unwrap();
        assert!(matches!(s, OpState::Landed { .. }), "{n}: {s:?}");
        if n == 1 {
            g.give(&b, &key);
        }
    }
}

/// PQP-0112: a cosigner signs over the attestation it checked itself, with the payee it is shown. Another payee, another deposit's
/// attestation, a key that is no member's, a term changed since: `CustodyAttestationRefused` at the check and at the prepare alike,
/// nothing signed or sent, beside the deposit that is signed.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_anon_deposit_by_msig_cosigner_checks_first() {
    let (p, g, [a, b]) = pool(&["mtxPoolDepositPublic"], KIND).await;
    let [_, one, two] = <[_; 3]>::try_from(payees(&p, &a).await).ok().unwrap();
    let good = g.built(&a, g.public(&p, 1_000).to(one)).await;
    let next = g.built(&a, g.public(&p, 1_000).to(two.clone())).await;
    let told = |edit: &dyn Fn(&mut PqzAnonDepositPublic)| {
        let Ask::Public(mut q) = good.clone() else {
            panic!("a public one")
        };
        edit(&mut q);
        Ask::Public(q)
    };
    let of = |edit: &dyn Fn(&mut PqzAnonCustodyAttestation)| {
        told(&|q| edit(q.attestation.as_mut().unwrap()))
    };
    let mut cases = vec![
        ("another payee", good.clone().to(two)),
        (
            "another deposit's",
            good.clone().attested(next.attestation()),
        ),
        ("the other member's", of(&|a| a.member = hex(&g.data[1].0))),
        ("no member's", of(&|a| a.member = hex(&OTHER))),
        ("another role", of(&|a| a.role = 2)),
        ("another msig's", of(&|a| a.msig = hex(&OTHER))),
        ("another amount", told(&|q| q.denomination = "999".into())),
    ];
    cases.push((
        "another salt",
        told(&|q| q.group.as_mut().unwrap().salt = hex(&[7; 16])),
    ));
    for (what, q) in cases {
        let got = code(g.checks(&b, &q).await);
        assert_eq!(got, "CustodyAttestationRefused", "{what}: checked");
        let got = code(g.signs(&b, &q).await);
        assert_eq!(got, "CustodyAttestationRefused", "{what}: signed");
    }
    // without the attestation, or without what was built, there is nothing to sign over
    for q in [told(&|q| q.attestation = None), told(&|q| q.group = None)] {
        assert_eq!(code(g.signs(&b, &q).await), "Argument");
    }

    // the building member is told first, and a view key builds and attests nothing: no read is made for either
    let (q, view) = (g.public(&p, 1_000).on(&g, &a, vec![]), view(&p, &a).await);
    let asked = || p.d.r.c.lock().unwrap().requests.len();
    let before = asked();
    assert_eq!(
        code(q.propose(&a, false, None).await),
        "ConfirmationMissing"
    );
    let got = q.propose(&a, true, Some(view.clone())).await;
    assert_eq!(code(got), "AnonTierRefused");
    let r = PqzAnonCustodyAttest {
        seed: a.seed.clone(),
        key: g.own(&a),
        chain: "local".into(),
        token: p.d.r.token.clone(),
        msig: hex(&g.ua),
        record: good.record(),
        confirmed: None,
    };
    let c = a.s.confidential();
    let got = c.pqz_anon_custody_attest(r.clone(), Some(view)).await;
    assert_eq!((code(got), asked()), ("AnonTierRefused", before));
    // a seed that did not build it attests nothing
    let r = PqzAnonCustodyAttest {
        seed: b.seed.clone(),
        key: g.own(&b),
        ..r
    };
    let got = b.s.confidential().pqz_anon_custody_attest(r, None).await;
    assert_eq!(code(got), "CustodyAttestationRefused");

    // checked once more when the slot signs: the attesting member left the group since the prepare
    let x = good.clone().on(&g, &b, vec![g.slot(&b)]);
    let x = x.prepare(&b).await.unwrap();
    let alone = G::structure(KIND, &g.data[1..], 1);
    g.on(&p, &alone, 1);
    let got = code(b.s.op().member_sign(x.clone()).await);
    assert_eq!(got, "CustodyAttestationRefused", "no member any more");
    g.on(&p, &g.first, 0);
    assert_eq!(code(b.s.op().member_sign(x).await), "Ok", "the control");
    assert_eq!(p.d.posts(), 0);
    assert!(p.d.r.c.lock().unwrap().sent.is_empty());
}

/// A view key of the first wallet, whatever its tier: no proposal and no attestation is a view key's.
async fn view(p: &Pub, d: &Dev) -> Arc<PqzAnonViewKey> {
    let api = d.s.confidential();
    let scope = PqzAnonViewScope {
        seed: d.seed.clone(),
        ua: hex(&p.d.r.ua),
        chain: "local".into(),
        tier: crate::confidential::PqzAnonTier::Full,
        version: None,
    };
    let mut mine = AnonReceiveRequest {
        seed: d.seed.clone(),
        payer: None,
        ..p.d.r.req(1)
    };
    // the same UA, on this device
    if let KeyRef::Ua { seed, kind, .. } = &mut mine.key {
        seed.clone_from(&d.seed);
        *kind = KIND;
    }
    // its payment KEM version 1, in the registry's words and in its views: a key imports on a chain that lists one
    let (c, set) = (&p.d.r.c, open_set(&d.s, &d.seed).unwrap());
    let own = set.wallet.payment_kem_key(p.d.r.ua, FAMILY, 1);
    let own = own.unwrap().kem_pk_hash();
    publish_in(c, FAMILY.into(), &p.d.r.ua, &[(1, own)]);
    let says = |sel, out: &[u8]| answer(c, REGISTRY, sel, out);
    says(paymentKemCountCall::SELECTOR, &be(1));
    let list = paymentKemVersionsCall::abi_encode_returns(&vec![1]);
    says(paymentKemVersionsCall::SELECTOR, &list);
    let at = paymentKemAtReturn {
        kem: KemKey {
            scheme: 0,
            mlkemEk: Default::default(),
            x25519: Default::default(),
        },
        kemPkHash: own.into(),
        sig: vec![9; 65].into(),
    };
    let at = paymentKemAtCall::abi_encode_returns(&at);
    says(paymentKemAtCall::SELECTOR, &at);
    api.pqz_anon_dedications_confirm(mine, vec![])
        .await
        .unwrap();
    let e = api.pqz_anon_view_key_terms(scope.clone(), None);
    let check = e.await.unwrap().check;
    let b = api.pqz_anon_view_key_export(scope.clone(), None, check);
    let b = b.await.unwrap();
    api.pqz_anon_view_key_import(b, scope, true).await.unwrap()
}

/// ARCH-POS-0015, CTR-UA-0074: the structure changed after one member signed: the other's device refuses the pair by name before any
/// send, and with both slots over the new one it goes.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_anon_deposit_by_msig_structure_changed() {
    let (p, g, [a, b]) = pool(&["mtxPoolDepositPublic"], KIND).await;
    let q = g.built(&a, g.public(&p, 1_000)).await;
    let theirs = g.signs(&b, &q).await.unwrap();
    // both slots still, of twice the weight
    g.on(&p, &G::structure(KIND, &g.data, 3), 1);
    let both = |theirs| q.clone().on(&g, &a, vec![theirs, g.slot(&a)]);
    let x = both(theirs).prepare(&a).await.unwrap();
    assert_eq!(code(posted(&p, &a, &x).await), "PreparedStale");
    assert_eq!(p.d.posts(), 0, "nothing sent");
    let theirs = g.signs(&b, &q).await.unwrap();
    let x = both(theirs).prepare(&a).await.unwrap();
    assert_eq!(code(posted(&p, &a, &x).await), "Ok", "the control");

    // a group deposit of a nonce that moved can no longer land
    p.serve(|v| v.nonce += 1);
    assert_eq!(code(g.signs(&b, &q).await), "PreparedStale");
}

/// CTR-PQZ-0012: an `msig` whose members are no PQZ holders is refused by the token's own name, a native key as before, with nothing
/// built, signed or sent.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_anon_pool_signer_not_a_holder() {
    let e = ["mtxPoolDepositPublic", "mtxPoolPostAspRoot"];
    let (p, g, [a, _]) = pool(&e, 0x0108).await;
    let native = p.payer();
    let KeyRef::Native { network, index, .. } = native else {
        panic!("a native key")
    };
    let native = KeyRef::Native {
        seed: a.seed.clone(),
        network,
        index,
    };
    let member = g.own(&a);
    let group = g.signer(vec![g.slot(&a)]);
    p.serve(|v| {
        v.config.associationMode = NAMED_ASP;
        v.config.aspUA = g.ua.into();
    });
    let hidden = g.hidden(&p, &a, 100);
    for (what, key, want) in [
        ("an msig of P-256 keys", group, "UAPqzHolder"),
        ("a native key", native, "Argument"),
        ("a P-256 key", member, "Argument"),
    ] {
        let post = PqzAnonPostAspRoot {
            key: key.clone(),
            ..p.root(9)
        };
        let got = a.s.admin().pqz_anon_post_asp_root(post).await;
        assert_eq!(code(got), want, "{what}: a root");
        let Ask::Hidden(q) = hidden.clone() else {
            panic!("a hidden one")
        };
        let of_group = matches!(key, KeyRef::Msig { .. });
        let public = PqzAnonDepositPublic {
            seed: a.seed.clone(),
            key: key.clone(),
            ..p.deposit(1_000)
        };
        for q in [
            Ask::Public(public),
            Ask::Hidden(PqzAnonDepositHidden { key, ..q }),
        ] {
            assert_eq!(code(q.prepare(&a).await), want, "{what}: a deposit");
            let made = code(q.propose(&a, true, None).await);
            // no group, nothing to propose
            assert_eq!(made, if of_group { want } else { "Argument" }, "{what}");
        }
    }
    assert_eq!((p.d.posts(), a.s.signs.load(SeqCst)), (0, 0));
}

/// PQP-0038, PQP-0114: an `msig` that is the pool's ASP posts a root, each member shown the token, the root and the sequence; a withdraw of
/// a note its list names proves against the root that was posted.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_anon_asp_root_by_msig_lands() {
    let mut w = World::payee(false).await;
    w.node.s.lock().unwrap().association = NAMED_ASP;
    w.sim.paid(400, false, (1, 5));
    w.land();
    let label = w.sim.hist.hash().label(0);
    let label: Vec<u8> = label.iter().flat_map(|x| x.to_be_bytes()).collect();
    let list = [&0u32.to_be_bytes()[..], &label].concat();
    let of = super::super::super::world::token_words();
    let root = super::super::super::asp::parse(&of, &list, u64::MAX).unwrap();

    let (p, g, [a, b]) = pool(&["mtxPoolPostAspRoot"], KIND).await;
    p.serve(|v| {
        v.config.associationMode = NAMED_ASP;
        v.config.aspUA = g.ua.into();
    });
    let ask = |slots| PqzAnonPostAspRoot {
        key: g.signer(slots),
        root: hex(root.root.as_slice()),
        ..p.root(9)
    };
    let shows = |x: &Prepared| {
        assert_eq!(line_of(x, "sequence"), "1");
        assert_eq!(line_of(x, "contract"), p.d.r.token);
        let all: String = x.review().into_iter().map(|f| f.value).collect();
        for w in root.root.as_slice().chunks(32) {
            assert!(all.contains(&U256::from_be_slice(w).to_string()), "{all}");
        }
    };
    let x =
        b.s.admin()
            .pqz_anon_post_asp_root(ask(vec![g.slot(&b)]))
            .await;
    let x = x.unwrap();
    shows(&x);
    let theirs = MsigSlot::Signed {
        index: g.seat(1),
        member: b.s.op().member_sign(x).await.unwrap(),
    };
    let admin = a.s.admin();
    let x = admin.pqz_anon_post_asp_root(ask(vec![theirs, g.slot(&a)]));
    let x = x.await.unwrap();
    shows(&x);
    let (op, id) = posted(&p, &a, &x).await.unwrap();
    assert_eq!(op["entry"], "mtxPoolPostAspRoot");
    let slots = g.takes(domain_of(&p), &op["args"]["auth"], &x.id(), "pqz-pool");
    assert_eq!(slots, [0, 1]);
    p.serve(|v| {
        v.asp.push(root.root.to_vec());
        v.nonce += 1;
    });
    p.d.later();
    let s = a.s.op().state(id).await.unwrap();
    assert!(matches!(s, OpState::Landed { .. }), "{s:?}");

    // the pool of the note's owner holds what was posted
    let word = |k: &str| dec(&x.t.message["root"][k]).unwrap().to_be_bytes::<32>();
    let landed = El::from_slice(&[word("w0"), word("w1")].concat());
    w.node.s.lock().unwrap().asp.push(landed);
    let lists = vec![hex(&list)];
    let limit = 1 << 20;
    w.r.asp = Some(PqzAnonAspLists { limit, lists });
    let notes = w.scan().await;
    assert_eq!(one(&notes).state, PqzAnonNoteState::Spendable);
    w.r.asp = None;
    let (note, position) = named(one(&notes));
    let r = PqzAnonWithdraw {
        scan: w.r.clone(),
        note,
        position,
        payout: PqzAnonPayout::Public {
            recipient: hex(&OTHER),
        },
        amount: "300".into(),
        by: PqzAnonCarrier::Own {
            account: hex(&[0xaa; 20]),
            linked: true,
            fee_b: None,
            fee_l: None,
        },
        payee: None,
        confirmed: None,
        change: None,
        valid_blocks: 100,
        second_auditor: None,
    };
    let x = w.sdk.confidential().pqz_anon_withdraw(r).await.unwrap();
    assert_eq!(x.entry(), "mtxPoolWithdraw");
    assert_eq!(w.sdk.proofs.load(SeqCst), 1);
}

/// `g` on the registry of the scripted pool `w`.
fn joins(g: &G, c: &super::super::super::world::fake_chain::Fake) {
    let mut c = c.lock().unwrap();
    let rows = g.rows(&g.first, 0).into_iter();
    c.answers
        .extend(rows.map(|(call, out)| (low(REG), call, out)));
    let mut kind = [0; 32];
    kind[30..].copy_from_slice(&MSIG.to_be_bytes());
    let at = hex(&map_slot(&g.ua, &be(0)));
    c.storage.insert((low(REG), at), hex(&kind));
}

/// The signature of `p` on `d`, as `submit` puts it among the arguments.
async fn auth_of(d: &Dev, p: &Arc<Prepared>) -> Result<Value, SdkError> {
    let (_, args) = crate::op::submit::signature(&d.s, p).await?;
    Ok(args["poolAuth"].clone())
}

/// PQP-0030, PQP-0114: an `msig` takes back what it deposited, on the device whose seed built it: both slots are shown the row and sign, the
/// registry takes the pair.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_anon_ragequit_by_msig_lands() {
    let g = G::new([OWNER, FIRST], KIND);
    let of = Box::leak(Box::new(wallet(OWNER)));
    let mut w = World::new(false, (OWNER, g.ua)).await;
    w.sim.me = of.pqz_pool_spend(g.ua).unwrap();
    w.sim.full = w.sim.me.full_view().unwrap();
    w.depositors.0 = g.ua;
    joins(&g, &w.node.c);
    w.sim.public(400);
    w.land();
    let note = one(&w.scan().await).id;
    let a = Dev {
        s: w.sdk.clone(),
        seed: w.r.seed.clone(),
        who: 0,
    };
    let b = Dev {
        s: w.sdk.clone(),
        seed: words_as(&w.sdk, "beside", FIRST).await,
        who: 1,
    };
    let own = own_account(&w.sdk, &w.r.seed);
    let ask = |slots| PqzAnonRagequit {
        scan: w.r.clone(),
        key: g.signer(slots),
        note,
        value: "400".into(),
        hidden: false,
        valid_blocks: 100,
        own_account: own.0.clone(),
        own_link: own.1.clone(),
    };
    let c = w.sdk.confidential();
    let x = c.pqz_anon_ragequit(ask(vec![g.slot(&a), g.slot(&b)]));
    let x = x.await.unwrap();
    assert_eq!(x.entry(), "mtxPoolRagequit");
    assert_eq!(x.t.message["op"]["depositor"], hex(&g.ua));
    assert!(line_of(&x, "reveals").contains("the withdraw that made a change note"));
    let sig = auth_of(&a, &x).await.unwrap();
    let uid = hex(&super::super::super::world::token().chain_uid);
    let slots = g.takes((CHAIN_ID, &low(REG), &uid), &sig, &x.id(), "pqz-pool");
    assert_eq!(slots, [0, 1]);
}

/// PQP-0116: the owner of a note an `msig` deposited proves its exit; each member's device checks the handoff by its own reads, is shown the
/// row and signs its slot, and the pair is one the registry takes. A structure changed between the two is refused by name.
#[tokio::test(flavor = "multi_thread")]
async fn pqz_anon_ragequit_sign_by_msig() {
    let g = G::new([OWNER, FIRST], KIND);
    let mut owner = World::payee(false).await;
    owner.depositors.0 = g.ua;
    owner.sim.paid(400, false, (1, 5));
    owner.land();
    let note = one(&owner.scan().await).id;
    let r = PqzAnonRagequitProve {
        scan: owner.r.clone(),
        note,
        confirmed: PqzAnonRagequitTerms {
            depositor: hex(&g.ua),
            value: "400".into(),
        },
        valid_blocks: 100,
    };
    let c = owner.sdk.confidential();
    let h = c.pqz_anon_ragequit_prove(r).await.unwrap();
    joins(&g, &owner.node.c);
    let device = async |words: &str, who: usize| {
        let s = sdk_on(MemoryStore::new(), &[&owner.node.url]).await;
        let seed = words_in(&s, words).await;
        Dev { s, seed, who }
    };
    let (a, b) = (device(OWNER, 0).await, device(FIRST, 1).await);
    let ask = async |d: &Dev, slots: Vec<MsigSlot>, value: &str| {
        let own = own_account(&d.s, &d.seed);
        let r = PqzAnonRagequitSign {
            scan: request(&d.seed, g.ua),
            key: g.signer(slots),
            handoff: h.clone(),
            value: value.into(),
            own_account: own.0.clone(),
            own_link: own.1.clone(),
        };
        d.s.confidential().pqz_anon_ragequit_sign(r).await
    };
    let got = ask(&b, vec![g.slot(&b)], "399").await;
    assert_eq!(code(got), "HandoffMismatch", "another value shown");
    let x = ask(&b, vec![g.slot(&b)], "400").await.unwrap();
    assert!(line_of(&x, "reveals").contains("earlier steps may be inferred"));
    let member = b.s.op().member_sign(x).await.unwrap();
    let theirs = MsigSlot::Signed {
        index: g.seat(1),
        member,
    };
    let x = ask(&a, vec![theirs, g.slot(&a)], "400").await.unwrap();
    let sig = auth_of(&a, &x).await.unwrap();
    let uid = hex(&super::super::super::world::token().chain_uid);
    let slots = g.takes((CHAIN_ID, &low(REG), &uid), &sig, &x.id(), "pqz-pool");
    assert_eq!(slots, [0, 1]);
    let now = G::structure(KIND, &g.data, 1);
    for (call, out) in g.rows(&now, 1) {
        let mut c = owner.node.c.lock().unwrap();
        c.answers.retain(|(_, k, _)| *k != call);
        c.answers.push((low(REG), call, out));
    }
    assert_eq!(code(auth_of(&a, &x).await), "PreparedStale");
}
