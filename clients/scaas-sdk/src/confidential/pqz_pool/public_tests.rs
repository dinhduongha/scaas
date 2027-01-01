// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Tasks 26 and 29: the public deposit and the ASP's root as rows of the one machine, over the fake chain and
//! gateway of the Zether pool's own tests, its token a PQZ one. Every refusal beside its control. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]
use super::super::pages::abi::*;
use super::super::receive::issue;
use super::super::receive::tests::{answer, pqz_token};
use super::super::written;
use super::*;
use crate::confidential::pool_deposit::tests::D;
use crate::confidential::pool_read::tests::fake_chain::CHAIN_ID;
use crate::confidential::pool_read::tests::{register, REGISTRY};
use crate::confidential::pool_receive::tests::code;
use crate::confidential::receive::AnonReceiveRequest;
use crate::confidential::words::be;
use crate::events::Basis;
use crate::op::{state, ConfirmPayerLink, OpState, SubmitPath};
use alloy::sol_types::SolCall;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::Mutex;

const FAR: u64 = 1 << 40;
const KIND: u16 = 0x0131;

/// What the pool's views answer.
#[derive(Default)]
struct Views {
    config: PqzPoolConfig,
    nonce: u64,
    deposits: Vec<PqzPoolDepositRecord>,
    asp: Vec<Vec<u8>>,
}

struct Pub {
    d: D,
    v: Mutex<Views>,
}

fn el(b: &[u8]) -> PqzPoolDigest {
    PqzPoolDigest {
        w0: U256::from_be_slice(&b[..32]),
        w1: U256::from_be_slice(&b[32..]),
    }
}

/// A pool element of the small word `n`.
fn root(n: u8) -> Vec<u8> {
    [&be(n.into())[..], &[0; 32]].concat()
}

impl Pub {
    /// The wallet, its token a PQZ one with a pool under `NAMED_ASP` whose ASP the wallet's UA is, and one gateway that lists `e`.
    async fn new(e: &[&str]) -> Pub {
        let mut d = D::over("lineage_bundle", "final", 1).await;
        // the depositor and the ASP: a holder of CTR-PQZ-0012, the one kind of key the token takes a pool signature of
        let set = open_set(&d.r.s, &d.r.seed).unwrap();
        d.r.ua = set.wallet.ua_key(KIND, 0, 0).unwrap().ua().unwrap();
        register(&d.r.c, &d.r.ua, KIND);
        pqz_token(&d.r.c, &d.r.token, 0);
        // the chain has the precompile of the kind: its verify row is the reference table's
        let word = |a: u8| [&[0; 12][..], &[a; 20]].concat();
        let says = |to: &str, call: &[u8], a| {
            let sel = scaas_ua::keccak256(call)[..4].try_into().unwrap();
            answer(&d.r.c, to, sel, &word(a));
        };
        says(REGISTRY, b"verifierOf(uint16)", 0x5e);
        says(&hex(&[0x5e; 20]), b"PRECOMPILE()", 0x12);
        let p = Pub {
            v: Mutex::new(Views {
                config: PqzPoolConfig {
                    associationMode: NAMED_ASP,
                    aspUA: d.r.ua.into(),
                    ..Default::default()
                },
                nonce: 7,
                ..Default::default()
            }),
            d,
        };
        p.lists(e);
        p.serve(|_| ());
        p
    }

    fn lists(&self, e: &[&str]) {
        let r = &self.d.r;
        let pool = json!({"token": r.token, "design": "pqz", "relayers": [], "fee_min": {},
            "release_margin_blocks": 0, "fee0_entries": e});
        self.d.g.lock().unwrap().gw_info = json!({"api": 1, "chains": [{"chain": CHAIN_ID,
            "chain_key": "evm:31337", "chain_uid": r.uid, "family": "evm", "routes": ["ops"], "pool_tokens": [pool]}]});
    }

    /// `f` on the pool's state, served from here on.
    fn serve(&self, f: impl FnOnce(&mut Views)) {
        let mut v = self.v.lock().unwrap();
        f(&mut v);
        let say = |sel: [u8; 4], out: &[u8]| answer(&self.d.r.c, &self.d.r.token, sel, out);
        say(
            poolConfigCall::SELECTOR,
            &poolConfigCall::abi_encode_returns(&v.config),
        );
        say(poolAssocStepCall::SELECTOR, &be(1));
        say(poolNextIndexCall::SELECTOR, &be(0));
        say(poolReservedLeavesCall::SELECTOR, &be(0));
        let n = v.deposits.len() as u64;
        say(poolDepositCountCall::SELECTOR, &be(n));
        say(
            poolDepositsCall::SELECTOR,
            &poolDepositsCall::abi_encode_returns(&v.deposits),
        );
        say(
            poolSpendsCall::SELECTOR,
            &poolSpendsCall::abi_encode_returns(&poolSpendsReturn {
                spends: vec![],
                spendCount: 0,
            }),
        );
        say(
            poolLeavesCall::SELECTOR,
            &poolLeavesCall::abi_encode_returns(&vec![el(&root(1))]),
        );
        let mut asp = poolAspRootsReturn {
            roots: std::array::from_fn(|_| Default::default()),
            aspSeq: v.asp.len() as u64,
        };
        for (i, r) in v.asp.iter().enumerate() {
            asp.roots[i % 30] = el(r);
        }
        say(
            poolAspRootsCall::SELECTOR,
            &poolAspRootsCall::abi_encode_returns(&asp),
        );
        let assoc = poolAssocRootsReturn {
            roots: std::array::from_fn(|_| Default::default()),
            rootCount: 1,
            assocEpoch: 0,
        };
        say(
            poolAssocRootsCall::SELECTOR,
            &poolAssocRootsCall::abi_encode_returns(&assoc),
        );
        let nonce = &scaas_ua::keccak256(b"mtxNonce(bytes32,uint256)")[..4];
        say(nonce.try_into().unwrap(), &be(v.nonce));
    }

    /// The key of the wallet's UA.
    fn key(&self) -> KeyRef {
        KeyRef::Ua {
            seed: self.d.r.seed.clone(),
            kind: KIND,
            account: 0,
            index: 0,
        }
    }

    fn root(&self, n: u8) -> PqzAnonPostAspRoot {
        PqzAnonPostAspRoot {
            key: self.key(),
            chain: "local".into(),
            token: self.d.r.token.clone(),
            root: hex(&root(n)),
            batch: None,
            valid_until_block: FAR,
        }
    }

    fn deposit(&self, v: u64) -> PqzAnonDepositPublic {
        PqzAnonDepositPublic {
            seed: self.d.r.seed.clone(),
            key: self.key(),
            chain: "local".into(),
            token: self.d.r.token.clone(),
            denomination: v.to_string(),
            payee: None,
            confirmed: None,
            batch: None,
            valid_until_block: FAR,
            group: None,
            attestation: None,
        }
    }

    fn payer(&self) -> KeyRef {
        let r: AnonReceiveRequest = self.d.r.req(1);
        r.payer.unwrap()
    }

    /// The confirmation of [`Pub::payer`].
    fn link(&self) -> ConfirmPayerLink {
        let payer = crate::op::quote::payer_address(&self.d.r.s, &self.payer()).unwrap();
        ConfirmPayerLink {
            payer: payer.to_string(),
        }
    }

    async fn submits(&self, p: &Arc<Prepared>, path: SubmitPath) -> Result<String, SdkError> {
        self.submits_on(p, path, None).await
    }

    async fn submits_on(
        &self,
        p: &Arc<Prepared>,
        path: SubmitPath,
        link: Option<ConfirmPayerLink>,
    ) -> Result<String, SdkError> {
        let op = self.d.r.s.op();
        let q = op.quote(p.clone(), path).await?;
        let id = match link {
            Some(l) => op.submit_linked(p.clone(), q, l).await?,
            None => op.submit(p.clone(), q).await?,
        };
        for _ in 0..200 {
            if state::row(&self.d.r.s, &id).await?.state != "signed" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        Ok(id)
    }

    async fn ends(&self, op: &str) -> (OpState, Option<String>) {
        self.d.later();
        let s = self.d.r.s.op().state(op.to_owned()).await.unwrap();
        (s, state::row(&self.d.r.s, op).await.unwrap().refusal)
    }

    /// `p`'s deposit as the contract writes it.
    fn lands(&self, p: &Arc<Prepared>) {
        let m = &p.t.message;
        let w = |v: &Value| <W>::try_from(unhex(v.as_str().unwrap()).unwrap()).unwrap();
        let word = |k: &str| dec(&m["precommitment"][k]).unwrap().to_be_bytes::<32>();
        let c = [word("w0"), word("w1")].concat();
        let salt: [u8; 16] = unhex(m["salt"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let v = dec(&m["denomination"]).unwrap().to::<u64>();
        let (of, to) = (w(&m["depositor"]), el(&c));
        self.serve(|s| {
            let leaf = s.deposits.len() as u32;
            let record = written::public_deposit(of, to, salt, v, leaf);
            s.deposits.push(record);
            s.nonce += 1;
        });
    }

    /// Another owner's request, its terms the ones to confirm.
    async fn payee(&self, token: [u8; 20]) -> AnonPayee {
        let r = &self.d.r;
        let set = open_set(&r.s, &r.seed).unwrap();
        let ua = set.wallet.ua_key(0x0101, 1, 0).unwrap().ua().unwrap();
        let h = Handle::Spend(set.wallet.pqz_pool_spend(ua).unwrap());
        let at = At::of(&r.s, "local", &r.token).unwrap();
        let mut t = at.terms(BlockChoice::Latest).await.unwrap().token;
        t.pool.1 = token;
        let hash = set
            .wallet
            .payment_kem_key(ua, super::super::door::FAMILY, 1);
        let t = super::super::pages::Issuance {
            token: t,
            own: None,
        };
        let request = issue(&h, &t, (1, 3), &hash.unwrap().kem_pk_hash()).unwrap();
        AnonPayee::Request {
            request: request.to_string(),
        }
    }
}

/// PQP-0038, PQP-0114: signed at the submit over the token and the root shown, posted to the gateway that lists the entry under
/// the digest signed; landed by its root at a sequence of its own, never by a root that was there.
#[tokio::test(flavor = "multi_thread")]
async fn asp_root_posted() {
    let p = Pub::new(&["mtxPoolPostAspRoot"]).await;
    let (r, api) = (&p.d.r, p.d.r.s.admin());
    let own = p.root(9);
    p.serve(|v| v.config.aspUA = [3; 32].into());
    let got = api.pqz_anon_post_asp_root(own.clone()).await;
    assert_eq!(code(got), "Argument", "another UA's pool");
    p.serve(|v| {
        v.config.aspUA = r.ua.into();
        v.config.associationMode = 1;
    });
    let got = api.pqz_anon_post_asp_root(own.clone()).await;
    assert_eq!(code(got), "Argument", "a pool with no ASP");
    p.serve(|v| {
        v.config.associationMode = NAMED_ASP;
        v.asp = vec![root(8)];
    });
    let short = PqzAnonPostAspRoot {
        root: hex(&be(9)),
        ..own.clone()
    };
    assert_eq!(code(api.pqz_anon_post_asp_root(short).await), "Argument");

    // a UA of a kind the token takes no pool signature of, the pool's own ASP: refused with nothing signed
    let classical = PqzAnonPostAspRoot {
        key: r.req(1).key,
        ..own.clone()
    };
    let ua = open_set(&r.s, &r.seed).unwrap().wallet.ua_key(0x0101, 0, 0);
    p.serve(|v| v.config.aspUA = ua.unwrap().ua().unwrap().into());
    let got = api.pqz_anon_post_asp_root(classical).await;
    assert_eq!(code(got), "Argument", "a kind with no pool signature");
    p.serve(|v| v.config.aspUA = r.ua.into());

    let a = api.pqz_anon_post_asp_root(own.clone()).await.unwrap();
    let shown = |n: &str| a.review().into_iter().find(|f| f.name == n).unwrap().value;
    assert_eq!(
        (shown("sequence"), shown("nonce")),
        ("2".into(), "7".into())
    );
    assert_eq!(shown("contract"), r.token.to_ascii_lowercase());
    assert_eq!(r.s.signs.load(SeqCst), 0, "signed at the submit");
    let op = p.submits(&a, SubmitPath::Gateway).await.unwrap();
    assert_eq!((p.d.posts(), r.s.signs.load(SeqCst)), (1, 1));
    let body = p.d.g.lock().unwrap().bodies[0].to_string();
    assert!(body.contains(&a.id()) && body.contains("mtxPoolPostAspRoot"));
    // the UA nonce is held: another root on it is not built, nor a transfer
    let other = api.pqz_anon_post_asp_root(p.root(10)).await;
    assert_eq!(code(other), "LaneCommitted");

    let (s, _) = p.ends(&op).await;
    assert!(matches!(s, OpState::InFlight { .. }), "{s:?}");
    p.serve(|v| {
        v.asp.push(root(9));
        v.nonce += 1;
    });
    let (s, _) = p.ends(&op).await;
    assert!(matches!(s, OpState::Landed { .. }), "{s:?}");

    // the same root again while it is in the ring, its nonce then used by another call of the ASP's
    let b = api.pqz_anon_post_asp_root(own).await.unwrap();
    let op = p.submits(&b, SubmitPath::Gateway).await.unwrap();
    p.serve(|v| v.nonce += 1);
    let (s, why) = p.ends(&op).await;
    let basis = Basis::OneEndpoint;
    assert_eq!(s, OpState::Consumed { basis });
    assert_eq!(why.unwrap(), "root in the window by an earlier post");
}

/// PQP-0116 "The paths of the signed direct entries": a gateway that lists the entry, or the payer named; none: nothing leaves.
#[tokio::test(flavor = "multi_thread")]
async fn a_signed_direct_entry_has_three_paths_or_none() {
    let p = Pub::new(&["mtxPoolPostAspRoot"]).await;
    let (r, api) = (&p.d.r, p.d.r.api());
    let a = api.pqz_anon_deposit_public(p.deposit(1_000)).await.unwrap();
    let auto = |payer| SubmitPath::Auto { payer };
    // a payer named is no choice of it
    for path in [SubmitPath::Gateway, auto(None), auto(Some(p.payer()))] {
        assert_eq!(code(p.submits(&a, path).await), "SubmitPathNone");
    }
    let own = || SubmitPath::SelfRelay { payer: p.payer() };
    let other = ConfirmPayerLink {
        payer: hex(&[0xab; 20]),
    };
    let signs = r.s.signs.load(SeqCst);
    for link in [None, Some(other)] {
        let got = p.submits_on(&a, own(), link).await;
        assert_eq!(code(got), "ConfirmationMissing");
    }
    assert_eq!(r.s.signs.load(SeqCst), signs, "asked before a signature");
    assert_eq!((p.d.posts(), r.c.lock().unwrap().sent.len()), (0, 0));
    let op = p.submits_on(&a, own(), Some(p.link())).await.unwrap();
    assert_eq!((p.d.posts(), r.sent(1).await.len()), (0, 1));
    let row = state::row(&r.s, &op).await.unwrap().pqz_pool.unwrap();
    assert_eq!(
        (row.class, row.path),
        (Class::PublicDeposit, Path::SelfRelay)
    );
    p.lands(&a);
    let (s, _) = p.ends(&op).await;
    assert!(matches!(s, OpState::Landed { .. }), "{s:?}");
    // a gateway that lists it is taken before the payer
    p.lists(&["mtxPoolDepositPublic"]);
    let b = api.pqz_anon_deposit_public(p.deposit(1_000)).await.unwrap();
    p.submits(&b, auto(Some(p.payer()))).await.unwrap();
    assert_eq!((p.d.posts(), r.sent(1).await.len()), (1, 1));
}

/// PQP-0024: a deposit for another owner under the terms confirmed; what it needs later is sealed at the submit and in clear
/// nowhere; the row ends by the record with its own salt and commitment.
#[tokio::test(flavor = "multi_thread")]
async fn public_deposit_for_another_owner() {
    let p = Pub::new(&["mtxPoolDepositPublic"]).await;
    let (r, api) = (&p.d.r, p.d.r.api());
    let token = addr20(&r.token.to_ascii_lowercase()).unwrap();
    let to = p.payee(token).await;
    let of = |payee: AnonPayee| api.pqz_anon_payee_terms("local".into(), r.token.clone(), payee);
    let confirmed = of(to.clone()).await.unwrap();
    assert_eq!((confirmed.k, confirmed.kem_version), (3, 1));
    let paying = PqzAnonDepositPublic {
        payee: Some(to.clone()),
        confirmed: Some(confirmed.clone()),
        ..p.deposit(1_000)
    };
    let foreign = p.payee([0x12; 20]).await;
    assert_eq!(code(of(foreign.clone()).await), "AnonRequestForeign");
    let mut other = confirmed.clone();
    other.k = 4;
    let refused = [
        (Some(foreign), Some(confirmed.clone()), "AnonRequestForeign"),
        (Some(to.clone()), Some(other), "Argument"),
        (Some(to), None, "Argument"),
        (None, Some(confirmed), "Argument"),
    ];
    for (payee, confirmed, want) in refused {
        let q = PqzAnonDepositPublic {
            payee,
            confirmed,
            ..paying.clone()
        };
        assert_eq!(code(api.pqz_anon_deposit_public(q).await), want);
    }
    assert_eq!(r.s.signs.load(SeqCst), 0);

    let a = api.pqz_anon_deposit_public(paying).await.unwrap();
    let names: Vec<String> = a.review().into_iter().map(|f| f.name).collect();
    for n in ["payee.recipient", "payee.exit", "payee.locked"] {
        assert!(names.iter().any(|x| x == n), "{n}");
    }
    let before = r.store.items().len();
    let op = p.submits(&a, SubmitPath::Gateway).await.unwrap();
    assert!(r.store.items().len() > before);
    // the row shows what the chain will; who is paid and at which address is in no item in clear
    let (_, kept) = a.t.pqz_keep.get().unwrap().of.as_ref().unwrap();
    for of in [&kept.request["aK"], &kept.request["recipient"]] {
        let of = of.as_str().unwrap().trim_start_matches("0x");
        for (k, b) in r.store.items().iter() {
            let text = String::from_utf8_lossy(b).to_lowercase();
            assert!(!text.contains(of) && !k.contains(of), "{k}");
        }
    }
    let set = open_set(&r.s, &r.seed).unwrap();
    let h = Handle::Spend(set.wallet.pqz_pool_spend(r.ua).unwrap());
    let shelf_scope = &a.t.pqz_keep.get().unwrap().scope;
    let shelf = Shelf::<Pqz>::of(&r.s, &r.seed, &set, shelf_scope).unwrap();
    let name = record(Kind::Outgoing, kept.commitment.trim_start_matches("0x"));
    let sealed = crate::confidential::pool_shelf::get(&shelf, &name)
        .await
        .unwrap();
    let back: Outgoing = super::super::records::open(
        &h,
        Kind::Outgoing,
        &record_scope(shelf_scope),
        &sealed.expect("the outgoing record is kept"),
    )
    .unwrap();
    assert_eq!(&back, kept);

    // another deposit took the nonce: consumed; then its own record beside it: landed
    p.serve(|v| v.nonce += 1);
    let row = state::row(&r.s, &op).await.unwrap();
    let (s, why) = p.ends(&op).await;
    assert!(matches!(s, OpState::Consumed { .. }), "{s:?}");
    assert_eq!(why.unwrap(), "the nonce went to another operation");
    state::force(&r.s, &row).await.unwrap();
    p.lands(&a);
    let (s, _) = p.ends(&op).await;
    assert!(matches!(s, OpState::Landed { .. }), "{s:?}");
}

/// A public deposit has no proof, so on an `OFFCHAIN` token it asks no verdict: with no signer of the token's verifier configured it is
/// prepared, posted and landed as on a `PRECOMPILE` one, with no request kept on its row.
#[tokio::test(flavor = "multi_thread")]
async fn a_public_deposit_on_an_offchain_token_asks_no_verdict() {
    use crate::confidential::pqz::{field, ns};
    use crate::confidential::verdict::slot_of;
    let p = Pub::new(&["mtxPoolDepositPublic"]).await;
    let r = &p.d.r;
    let mut slot0 = [0u8; 32];
    for label in ["pqzVerifyMode", "pqzOwnKey"] {
        slot0[31 - slot_of(label).1] = 1;
        assert_eq!(field(&slot0, label), 1);
    }
    let token = r.token.clone();
    crate::confidential::pool_read::tests::put(&r.c, &token, &ns("disclosureMode"), &slot0);
    let at = At::of(&r.s, "local", &r.token).unwrap();
    assert!(at.terms(BlockChoice::Latest).await.unwrap().offchain);
    assert!(r.s.lean("local").is_none(), "no signer has a path");
    let q = p.deposit(1_000);
    let a = r.api().pqz_anon_deposit_public(q).await.unwrap();
    let op = p.submits(&a, SubmitPath::Gateway).await.unwrap();
    assert_eq!(p.d.posts(), 1);
    assert!(state::row(&r.s, &op).await.unwrap().verdict.is_none());
    p.lands(&a);
    let (s, _) = p.ends(&op).await;
    assert!(matches!(s, OpState::Landed { .. }), "{s:?}");
}

/// A row past its block bound with nothing of it on the chain is expired; no pool entry is dropped or cancelled.
#[tokio::test(flavor = "multi_thread")]
async fn a_direct_entry_expires_by_its_block() {
    let p = Pub::new(&["mtxPoolDepositPublic"]).await;
    let r = &p.d.r;
    let until = {
        let mut c = r.c.lock().unwrap();
        c.head = c.finalized;
        c.head + 3
    };
    let q = PqzAnonDepositPublic {
        valid_until_block: until,
        ..p.deposit(1_000)
    };
    let a = r.api().pqz_anon_deposit_public(q).await.unwrap();
    let op = p.submits(&a, SubmitPath::Gateway).await.unwrap();
    let dropped = r.s.op().drop_unsent(op.clone()).await;
    assert_eq!(code(dropped), "Argument");
    let (s, _) = p.ends(&op).await;
    assert!(matches!(s, OpState::InFlight { .. }), "{s:?}");
    let (s, _) = p.ends(&op).await;
    assert!(matches!(s, OpState::Expired { .. }), "{s:?}");
}

/// What an exclusion's tests need of `p`: a chain with a router, its association tree, its request.
#[cfg(feature = "admin")]
mod excluded {
    use super::super::super::door::free;
    use super::*;
    use crate::admin::pqz_anon::PqzAnonExclude;
    use crate::wallet::ops::Envelope;
    use scaas_ua::facade::pqz_pool::PqzPoolHandles;

    const ROUTER: &str = "0x5ca00000000000000000000000000000000000a7";

    /// An SDK of the same wallet whose chain profile names a router.
    pub async fn issuer(p: &Pub) -> (Arc<Sdk>, String) {
        let r = &p.d.r;
        let router = ("SCaaS GovernanceRouter".into(), r.uid.clone());
        r.c.lock().unwrap().domains.insert(ROUTER.into(), router);
        r.c.lock().unwrap().timestamp = r.s.now();
        r.peer(|c| c.router = Some(ROUTER.into())).await
    }

    /// The pool under `CHAIN_DERIVED`, a public deposit a flag (whether it is excluded): the path of the deposit 1.
    pub async fn holds(p: &Pub, flags: &[bool]) -> Value {
        let r = &p.d.r;
        let at = At::of(&r.s, "local", &r.token).unwrap();
        let token = at.terms(BlockChoice::Latest).await.unwrap().token;
        let page: Vec<Value> = (flags.iter())
            .map(|x| json!({"public": true, "excluded": x}))
            .collect();
        let body = json!({"token": token.json(), "step": 1, "pages": [page], "completions": [],
            "follow": {"index": 1}});
        let t = free("poolAssociationTree", &body, &PqzPoolHandles::default()).unwrap();
        let root = unhex(t["root"].as_str().unwrap()).unwrap();
        p.serve(|v| {
            v.config.associationMode = 1;
            v.deposits = (flags.iter())
                .zip(0..)
                .map(|(x, leaf)| PqzPoolDepositRecord {
                    excluded: *x,
                    ..written::public_deposit([0x99; 32], Default::default(), [1; 16], 1, leaf)
                })
                .collect();
        });
        let mut roots = poolAssocRootsReturn {
            roots: std::array::from_fn(|_| Default::default()),
            rootCount: 1,
            assocEpoch: 0,
        };
        roots.roots[0] = el(&root);
        let out = poolAssocRootsCall::abi_encode_returns(&roots);
        answer(&r.c, &r.token, poolAssocRootsCall::SELECTOR, &out);
        t["path"]["siblings"].clone()
    }

    pub fn asks(p: &Pub, key: KeyRef, no: u64) -> PqzAnonExclude {
        let r = &p.d.r;
        PqzAnonExclude {
            key,
            chain: "local".into(),
            token: r.token.clone(),
            deposit_no: no,
            reference: hex(&[0xc5; 32]),
            batch: "7".into(),
            envelope: Envelope {
                valid_until: r.c.lock().unwrap().timestamp + 600,
                mode: 0,
                relayer: None,
                fee: "0".into(),
                fee_recipient: None,
            },
        }
    }
}

/// PQP-0037, CTR-GOV-0034: the router's entry names the caller's `ref` and the deposit's own path, checked against the newest
/// association root; a deposit since makes it stale at the quote, with nothing signed; the same call again has the new path.
#[cfg(feature = "admin")]
#[tokio::test(flavor = "multi_thread")]
async fn exclusion_direct_and_through_the_router() {
    use crate::admin::exclusion::AnonExclusion;
    use crate::admin::pqz_anon::PqzAnonExclude;
    let p = Pub::new(&[]).await;
    let r = &p.d.r;
    let (s, seed) = excluded::issuer(&p).await;
    let holds = |flags: &'static [bool]| excluded::holds(&p, flags);
    let asks = |key, no| excluded::asks(&p, key, no);
    let own = |seed: &str| match r.req(1).key {
        KeyRef::Ua { kind, .. } => KeyRef::Ua {
            seed: seed.into(),
            kind,
            account: 0,
            index: 0,
        },
        k => k,
    };
    let joined = |v: &Value| {
        // the message's canonical form is the decimal one
        let word = |w: &Value| dec(w).unwrap().to_be_bytes::<32>();
        let one = |d: &Value| [word(&d["w0"]), word(&d["w1"])];
        let l = v.as_array().unwrap().iter();
        l.map(|d| json!(hex(&one(d).concat()))).collect::<Value>()
    };

    // the router's entries go by a payer
    let payer = || SubmitPath::SelfRelay {
        payer: KeyRef::Native {
            seed: seed.clone(),
            network: "evm".into(),
            index: 0,
        },
    };

    let first = holds(&[false, false, true]).await;
    let api = s.admin();
    let got = api.pqz_anon_exclude(asks(own(&seed), 1)).await.unwrap();
    let AnonExclusion::Router(a) = got else {
        panic!("a UA has no transaction")
    };
    assert_eq!(joined(&a.t.message["path"]), first);
    assert_eq!(a.t.message["ref"], json!(hex(&[0xc5; 32])));
    let lines = a.review();
    let effect = lines.iter().find(|f| f.name == "effect").unwrap();
    for t in [
        "permanent",
        "in flight",
        "only bars the deposit's later insertion",
    ] {
        assert!(effect.value.contains(t), "{}", effect.value);
    }
    s.op().quote(a.clone(), payer()).await.unwrap();

    let second = holds(&[false, false, true, false]).await;
    assert_ne!(first, second);
    let got = s.op().quote(a, payer()).await;
    assert_eq!(code(got), "PreparedStale");
    let got = api.pqz_anon_exclude(asks(own(&seed), 1)).await.unwrap();
    let AnonExclusion::Router(b) = got else {
        panic!("a UA has no transaction")
    };
    assert_eq!(joined(&b.t.message["path"]), second);
    let q = s.op().quote(b.clone(), payer()).await.unwrap();
    s.op().submit(b, q).await.unwrap();

    // the holder's own transaction: the same call by its fields
    let q = asks(p.payer(), 1);
    let got = r.s.admin().pqz_anon_exclude(q.clone()).await.unwrap();
    let AnonExclusion::Direct { review, quote } = got else {
        panic!("a native holder's is its own")
    };
    let shows = |n: &str, v: &str| review.iter().any(|f| f.name == n && f.value == v);
    assert!(shows("depositNo", "1") && shows("ref", &q.reference));
    let data = unhex(&quote.data).unwrap();
    let call = poolExcludeCall::abi_decode(&data).unwrap();
    assert_eq!((call.depositNo, call.path.len()), (1, 32));
    assert_eq!(hex(call.chainUid.as_slice()), r.uid);
    // step 2 keeps every node: no path is taken
    answer(&r.c, &r.token, poolAssocStepCall::SELECTOR, &be(2));
    let got = r.s.admin().pqz_anon_exclude(q.clone()).await.unwrap();
    let AnonExclusion::Direct { quote, .. } = got else {
        panic!("a native holder's is its own")
    };
    let call = poolExcludeCall::abi_decode(&unhex(&quote.data).unwrap()).unwrap();
    assert!(call.path.is_empty());

    let refused = |q| {
        let api = r.s.admin();
        async move { code(api.pqz_anon_exclude(q).await) }
    };
    answer(&r.c, &r.token, poolAssocStepCall::SELECTOR, &be(1));
    assert_eq!(refused(asks(own(&r.seed), 1)).await, "SubmitPathNone");
    for no in [2, 4] {
        assert_eq!(refused(asks(p.payer(), no)).await, "Argument");
    }
    let zero = PqzAnonExclude {
        reference: hex(&[0; 32]),
        ..q.clone()
    };
    assert_eq!(refused(zero).await, "Argument");
    // deposits that are not the root's own: no path of them is given
    p.serve(|v| v.deposits[0].excluded = true);
    assert_ne!(refused(q.clone()).await, "Ok");
    p.serve(|v| v.deposits[0].excluded = false);
    p.serve(|v| v.config.associationMode = NAMED_ASP);
    assert_eq!(refused(q).await, "Argument");
}

/// CTR-GOV-0038, PQP-0037: an `msig` holds `FREEZE` as a single key may. Its exclusion, `from` its UA, is signed by its members on
/// one device or by one of them on another, and sent: the entry's own fields, and signatures the registry's rule takes. A slot
/// signed for another exclusion is refused by name; a deposit since the prepare makes a member's signature as stale as the
/// submission.
#[cfg(all(feature = "admin", feature = "account"))]
#[tokio::test(flavor = "multi_thread")]
async fn exclusion_by_an_msig_holder() {
    use crate::admin::exclusion::AnonExclusion;
    use crate::admin::pqz_anon::PqzAnonExclude;
    use crate::admin::zether_anon::tests::{submitted, Holder};
    use crate::op::MsigSlot;

    let p = Pub::new(&[]).await;
    let (s, seed) = excluded::issuer(&p).await;
    let (away, away_seed) = excluded::issuer(&p).await;
    let h = Holder::new(&p.d);
    excluded::holds(&p, &[false, false, true]).await;
    let of = async |s: &Arc<Sdk>, slots: Vec<MsigSlot>, case: u8| {
        let q = PqzAnonExclude {
            reference: hex(&[case; 32]),
            ..excluded::asks(&p, h.signer(slots), 1)
        };
        match s.admin().pqz_anon_exclude(q).await.unwrap() {
            AnonExclusion::Router(a) => a,
            AnonExclusion::Direct { .. } => panic!("a UA has no transaction"),
        }
    };
    let signed = async |i: u16, case: u8| {
        let a = of(&away, vec![h.slot(&away_seed, i)], case).await;
        let member = away.op().member_sign(a).await.unwrap();
        MsigSlot::Signed { index: i, member }
    };
    let sets = [
        vec![h.slot(&seed, 2), h.slot(&seed, 0)],
        vec![signed(0, 2).await, h.slot(&seed, 2)],
    ];
    for (n, slots) in sets.into_iter().enumerate() {
        let a = of(&s, slots, n as u8 + 1).await;
        assert_eq!(a.t.message["from"], json!(hex(&h.ua)));
        let op = submitted(&s, &seed, &a).await.expect("signed and sent");
        state::when(&s, &op, |r| r.state == "sent").await;
        assert_eq!(h.sent(&p.d, n, &a), [0, 2], "in index order");
    }

    let a = of(&s, vec![signed(0, 8).await, h.slot(&seed, 2)], 9).await;
    let got = code(submitted(&s, &seed, &a).await);
    assert_eq!(got, "PreparedStale", "another exclusion's");
    let a = of(&away, vec![h.slot(&away_seed, 0)], 9).await;
    let got = code(away.op().member_sign(a.clone()).await);
    assert_eq!(got, "Ok", "the control");
    excluded::holds(&p, &[false, false, true, false]).await;
    let got = code(away.op().member_sign(a).await);
    assert_eq!(got, "PreparedStale", "a deposit since");
    assert_eq!(p.d.r.c.lock().unwrap().sent.len(), 2, "nothing more sent");
}

/// Spec §10 "Deposit availability": step 2 at its bound against the chain's two limits, and on an `OFFCHAIN` token against the
/// verdict of its verifier, which nobody can be asked for until the configuration names a path to a signer.
#[tokio::test(flavor = "multi_thread")]
async fn availability_names_what_does_not_fit() {
    use super::super::ask::Lean;
    use super::super::verifier::{Direct, Paths};
    use crate::confidential::pool_read::tests::{get, put as put_word};
    use crate::confidential::verdict::slot_of;
    use crate::confidential::PqzAnonAvailability;
    use scaas_rpc::{Class, Endpoint, NodeList, Policy};
    use std::collections::BTreeMap;

    let p = Pub::new(&[]).await;
    let r = &p.d.r;
    let is = |s: &Arc<Sdk>| {
        let api = s.confidential();
        let t = r.token.clone();
        async move { api.pqz_anon_availability("local".into(), t).await }
    };
    let yes = PqzAnonAvailability {
        available: true,
        entry: None,
        quorum: None,
        unreached: false,
    };
    assert_eq!(is(&r.s).await.unwrap(), yes);
    // a lower cap of the chain's, then a lower block
    let no = PqzAnonAvailability {
        available: false,
        entry: Some("mtxPoolDepositComplete".into()),
        ..yes.clone()
    };
    let (low, _) = r.peer(|c| c.tx_gas_cap = Some(12_000_000)).await;
    assert_eq!(is(&low).await.unwrap(), no);
    let limit = std::mem::replace(&mut r.c.lock().unwrap().block_gas_limit, 12_000_000);
    assert_eq!(is(&r.s).await.unwrap(), no);
    r.c.lock().unwrap().block_gas_limit = limit;
    // no row of the chain's prices it: no answer, never "available"
    let (bare, _) = r.peer(|c| c.gas_opt_in = vec![]).await;
    assert_eq!(code(is(&bare).await), "GasUnquoted");

    // an `OFFCHAIN` step 2 is measured without an association step alone
    answer(&r.c, &r.token, poolAssocStepCall::SELECTOR, &be(0));
    let (at, b, _) = slot_of("pqzVerifyMode");
    let mut w = get(&r.c, &r.token, &at);
    w[31 - b] = 1;
    put_word(&r.c, &r.token, &at, &w);
    let mut eoa = [0; 32];
    eoa[12..].fill(0x44);
    put_word(&r.c, &r.token, &slot_of("pqzVerifierUA").0, &eoa);
    let unreached = PqzAnonAvailability {
        unreached: true,
        ..no.clone()
    };
    assert_eq!(is(&r.s).await.unwrap(), unreached);
    let e = Endpoint::new("http://127.0.0.1:9", Class::Named, None, None).unwrap();
    let l = NodeList::new(vec![e], Policy::Failover, 5_000, 5_000, 10_000).unwrap();
    let direct = Direct {
        names: vec!["v".into()],
        client: scaas_rpc::verify::VerifyClient::new(l).unwrap(),
    };
    let paths = Paths {
        endpoints: BTreeMap::from([(eoa, direct)]),
        ..Paths::default()
    };
    let lean = Arc::new(Lean {
        paths,
        ..Lean::default()
    });
    r.s.lean.lock().unwrap().insert("local".into(), lean);
    // a verdict it could have, and of each class a depositor's key this build holds: the shared one and the token's own with the
    // opening, the token's own without it
    for (k, on) in [("pqzOpening", 1), ("pqzOwnKey", 1), ("pqzOpening", 0)] {
        let (at, b, _) = slot_of(k);
        let mut w = get(&r.c, &r.token, &at);
        w[31 - b] = on;
        put_word(&r.c, &r.token, &at, &w);
        assert_eq!(is(&r.s).await.unwrap(), yes, "{k} {on}");
    }
    // a token without a pool, and a node that does not answer
    answer(&r.c, &r.token, poolOnCall::SELECTOR, &be(0));
    assert_eq!(code(is(&r.s).await), "Argument");
    let (gone, _) = r.peer(|c| c.rpc[0].url = "http://127.0.0.1:9".into()).await;
    assert_eq!(code(is(&gone).await), "AnonDepositUnavailable", "unread");
}

/// CLI-SDK-0009: a row a gateway took, sent again by a payer, takes its own figure, whatever other operation the quote was made for.
#[tokio::test(flavor = "multi_thread")]
async fn a_row_sent_by_its_payer_takes_its_own_figure() {
    let p = Pub::new(&["mtxPoolDepositPublic", "mtxPoolPostAspRoot"]).await;
    let (r, api) = (&p.d.r, p.d.r.api());
    let a = api.pqz_anon_deposit_public(p.deposit(1_000)).await.unwrap();
    let path = SubmitPath::SelfRelay { payer: p.payer() };
    let own = r.s.op().quote(a.clone(), path).await.unwrap();
    let second = crate::op::KeyRef::Native {
        seed: r.seed.clone(),
        network: "evm".into(),
        index: 1,
    };
    let path = SubmitPath::SelfRelay {
        payer: second.clone(),
    };
    let q = r.s.op().quote(a.clone(), path).await.unwrap();
    let op = p.submits(&a, SubmitPath::Gateway).await.unwrap();
    let mut other = own.clone();
    other.gas_limit = own.gas_limit / 10;
    (other.gas, other.regular_gas) = (Some(other.gas_limit), other.gas_limit);
    // PQP-0093 "The own account", `resend` (d): a gateway's row goes to the own account on its confirmation alone
    let unasked = r.s.op().resend(op.clone(), other.clone()).await;
    assert_eq!(code(unasked), "ConfirmationMissing");
    assert_eq!(state::row(&r.s, &op).await.unwrap().path, "gateway");
    assert_eq!(r.c.lock().unwrap().sent.len(), 0);
    let api = r.s.op();
    api.resend_linked(op.clone(), other.clone(), p.link(), None)
        .await
        .unwrap();
    let row = state::row(&r.s, &op).await.unwrap();
    assert_eq!(row.path, "self");
    assert!(
        row.gas_limit >= Some(own.gas_limit),
        "{:?} of {}",
        row.gas_limit,
        own.gas_limit
    );
    // the account that sent asks nothing more; a second one is told apart from it
    api.resend(op.clone(), other.clone()).await.unwrap();
    let first = Some(p.link().payer.to_ascii_lowercase());
    let got = api.resend(op.clone(), q.clone()).await;
    assert_eq!(code(got), "ConfirmationMissing", "a second own account");
    let wrong = api.resend_linked(op.clone(), q.clone(), p.link(), None);
    assert_eq!(code(wrong.await), "ConfirmationMissing");
    assert_eq!(state::row(&r.s, &op).await.unwrap().payer, first);
    let payer = crate::op::quote::payer_address(&r.s, &second).unwrap();
    let link = ConfirmPayerLink {
        payer: payer.to_string(),
    };
    let to = Some(link.payer.to_ascii_lowercase());
    api.resend_linked(op.clone(), q, link, None).await.unwrap();
    assert_eq!(state::row(&r.s, &op).await.unwrap().payer, to);
}

/// PQP-0093 "The own account": its send is CLI-SDK-0009's self-relay, so an account that runs another's code and a fee above the
/// caps are refused by name, zero sends; each beside the same quote once the chain is as it was.
#[tokio::test(flavor = "multi_thread")]
async fn an_own_account_is_refused_as_any_self_relay() {
    let p = Pub::new(&[]).await;
    let (r, api) = (&p.d.r, p.d.r.api());
    let a = api.pqz_anon_deposit_public(p.deposit(1_000)).await.unwrap();
    let own = SubmitPath::SelfRelay { payer: p.payer() };
    let quote = async || code(r.s.op().quote(a.clone(), own.clone()).await);
    assert_eq!(quote().await, "Ok");
    let who = p.link().payer.to_ascii_lowercase();
    let designator = format!("0xef0100{}", "33".repeat(20));
    r.c.lock().unwrap().code.insert(who.clone(), designator);
    assert_eq!(quote().await, "PayerDelegated");
    r.c.lock().unwrap().code.remove(&who);
    assert_eq!(quote().await, "Ok");
    // the SDK's own cap is 10^12 wei per gas
    let fee = std::mem::replace(&mut r.c.lock().unwrap().base_fee, 1_000_000_000_001);
    assert_eq!(quote().await, "FeeAboveCap");
    r.c.lock().unwrap().base_fee = fee;
    assert_eq!(quote().await, "Ok");
    assert!(r.c.lock().unwrap().sent.is_empty());
}

/// PQP-0093 "What every own-account review says": a withdrawal's side names the deposit this wallet's own rows hold as sent by the
/// account, a deposit's the withdrawal; no node is asked for it, and another account's or another pool's row is not named.
#[tokio::test(flavor = "multi_thread")]
async fn an_own_account_review_names_the_other_side_from_the_rows_alone() {
    use crate::op::pool_door::tied;
    let p = Pub::new(&[]).await;
    let (r, api) = (&p.d.r, p.d.r.api());
    let a = api.pqz_anon_deposit_public(p.deposit(1_000)).await.unwrap();
    let path = SubmitPath::SelfRelay { payer: p.payer() };
    let op = p.submits_on(&a, path, Some(p.link())).await.unwrap();
    let who: Address = p.link().payer.parse().unwrap();
    let token = addr20(&r.token.to_ascii_lowercase()).unwrap();
    r.c.lock().unwrap().requests.clear();
    let of = async |kind, token: &[u8; 20], entry, who| {
        let t = tied(&r.s, (kind, "local", token, entry), who).await;
        t.unwrap().into_iter().map(|f| f.value).collect::<Vec<_>>()
    };
    let named = of("pqz", &token, "mtxPoolWithdraw", Some(who)).await;
    assert_eq!(named.len(), 1);
    assert!(named[0].contains(&op), "{named:?}");
    let any = of("pqz", &token, "mtxPoolRagequit", None).await;
    assert_eq!(any.len(), 1, "a path not chosen yet: any own account's");
    for (what, kind, token, entry, who) in [
        (
            "another account",
            "pqz",
            token,
            "mtxPoolWithdraw",
            Address::ZERO,
        ),
        ("another token", "pqz", [9; 20], "mtxPoolWithdraw", who),
        (
            "the other design's pool",
            "zether",
            token,
            "mtxPoolWithdraw",
            who,
        ),
        (
            "a deposit names no deposit",
            "pqz",
            token,
            "mtxPoolDepositPublic",
            who,
        ),
    ] {
        let got = of(kind, &token, entry, Some(who)).await;
        assert!(got.is_empty(), "{what}: {got:?}");
    }
    assert!(r.c.lock().unwrap().requests.is_empty(), "no node asked");
}

/// PQP-0116, OPL-0003 (a): once the head is at its last block no entry of the pool is signed or posted, whatever its class.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_sent_past_its_last_block() {
    let p = Pub::new(&["mtxPoolDepositPublic", "mtxPoolPostAspRoot"]).await;
    let (r, api) = (&p.d.r, p.d.r.api());
    let a = api.pqz_anon_deposit_public(p.deposit(1_000)).await.unwrap();
    let b = r.s.admin().pqz_anon_post_asp_root(p.root(9)).await.unwrap();
    let head = |n| {
        let mut c = r.c.lock().unwrap();
        (c.head, c.finalized) = (n, n);
    };
    let signs = r.s.signs.load(SeqCst);
    for n in [FAR + 1, FAR] {
        head(n);
        for x in [&a, &b] {
            let got = p.submits(x, SubmitPath::Gateway).await;
            assert_eq!(code(got), "PreparedStale", "{} at {n}", x.entry());
        }
    }
    assert_eq!((p.d.posts(), r.s.signs.load(SeqCst)), (0, signs));
    head(FAR - 1);
    assert_eq!(code(p.submits(&a, SubmitPath::Gateway).await), "Ok");
}

/// CLI-SDK-0033: the signature over a public deposit is made at its prepare and leaves at the submit alone: no question of the
/// review's quote about the L1 fee holds it, on any chain that has one.
#[tokio::test(flavor = "multi_thread")]
async fn no_deposit_signature_leaves_before_the_submit() {
    use crate::L1Fee::{InEstimate, Linea, OpStack};
    let p = Pub::new(&[]).await;
    let word = |n: u64| format!("{n:064x}");
    let answer = [
        (
            "0x420000000000000000000000000000000000000f",
            "getL1Fee(bytes)",
            word(7_000),
        ),
        (
            "0x00000000000000000000000000000000000000c8",
            "gasEstimateL1Component(address,bool,bytes)",
            [word(7_000), word(1), word(1)].concat(),
        ),
    ];
    for (to, call, a) in answer {
        let sel = hex(&scaas_ua::keccak256(call.as_bytes())[..4]);
        let row = (to.into(), sel, format!("0x{a}"));
        p.d.r.c.lock().unwrap().answers.push(row);
    }
    for model in [OpStack, InEstimate, Linea] {
        let what = format!("{model:?}");
        let (s, seed) = p.d.r.peer(|c| c.l1_fee = Some(model)).await;
        let mut q = p.deposit(1_000);
        q.seed.clone_from(&seed);
        q.key = KeyRef::Ua {
            seed: seed.clone(),
            kind: KIND,
            account: 0,
            index: 0,
        };
        let a = s.confidential().pqz_anon_deposit_public(q).await.unwrap();
        let payer = KeyRef::Native {
            seed,
            network: "evm".into(),
            index: 0,
        };
        p.d.r.c.lock().unwrap().requests.clear();
        let path = SubmitPath::SelfRelay { payer };
        let quote = s.op().quote(a.clone(), path).await;
        let asked = p.d.r.c.lock().unwrap().requests.concat();
        let (_, args) = crate::op::submit::signature(&s, &a).await.unwrap();
        let sig = args["poolAuth"]["signature"].as_str().unwrap();
        assert!(sig.len() > 6_000, "the control: ML-DSA-65's");
        assert!(!asked.contains(&sig[2..200]), "{what}: {:?}", code(quote));
        assert!(asked.contains(&hex(&a.t.entry_contract())[2..]) || what == "Linea");
    }
}

#[cfg(feature = "account")]
#[path = "cosign_tests.rs"]
mod cosign;
