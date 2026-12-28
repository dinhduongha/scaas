// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L6 Task 28 over the audit's scripted pool, whose linked withdraw is this wallet's own and its auditor the same UA: the
//! call that proves a landed link again, its item read by the auditor's import. UNAUDITED.
use super::super::super::door::{Restricted, Tier};
use super::super::super::link_again::{found, PqzAnonLinkAgain, PqzAnonLinkReview};
use super::super::super::scan::spend_handle;
use super::*;
use std::sync::atomic::Ordering::SeqCst;

const SHARED: Option<Address> = Some(Address::ZERO);

impl Linked {
    /// The spend's nullifier.
    fn nullifier(&self) -> String {
        let n = &self.built.op["nullifier"];
        let w = |k: &str| n[k].as_str().unwrap()[2..].to_owned();
        format!("0x{}{}", w("w0"), w("w1"))
    }
    /// The wallet restored from its seed, nothing kept.
    async fn restored(&self) -> (Arc<Sdk>, PqzAnonScanRequest) {
        wallet_of(self, OWNER).await
    }
}

async fn wallet_of(l: &Linked, words: &str) -> (Arc<Sdk>, PqzAnonScanRequest) {
    let sdk = sdk_on(MemoryStore::new(), &[&l.w.node.url]).await;
    let seed = words_in(&sdk, words).await;
    let r = PqzAnonScanRequest {
        seed,
        ..l.w.r.clone()
    };
    (sdk, r)
}
fn proofs(sdk: &Sdk) -> u32 {
    sdk.proofs.load(SeqCst)
}
fn ready(a: PqzAnonLinkAgain) -> Arc<PqzAnonLinkReview> {
    match a {
        PqzAnonLinkAgain::Ready { review } => review,
        a => panic!("{a:?}"),
    }
}
/// The one item of an export.
fn item(b: &[u8]) -> Evidence {
    let mut all = super::super::import(b).unwrap();
    assert_eq!(all.len(), 1);
    all.pop().unwrap()
}

/// PFS-0030: after a restore, one call and its review give an item the auditor's reader verifies and reads as a replacement; a second
/// proof is another one over the ciphertext that landed, and nothing is proved before the review.
#[tokio::test(flavor = "multi_thread")]
async fn a_landed_link_is_proved_again_after_a_restore() {
    for scope in [SHARED, Some(TOKEN)] {
        let l = Linked::new(scope).await;
        l.pruned();
        let (sdk, r) = l.restored().await;
        let c = sdk.confidential();
        let review = ready(c.pqz_anon_link_proof(r, l.nullifier()).await.unwrap());
        assert_eq!(proofs(&sdk), 0, "a declined review proves nothing");
        let fields = review.fields();
        let of = |n: &str| fields.iter().find(|f| f.name == n).unwrap().value.clone();
        assert_eq!(of("auditor"), hex(&l.w.depositors.0));
        assert!(of("reveals").contains("tied"));
        traced(&l.w.node);
        let (a, b) = (review.prove().await.unwrap(), review.prove().await.unwrap());
        assert_eq!(traced(&l.w.node), Vec::<Value>::new());
        assert_eq!(proofs(&sdk), 2);
        let (x, y) = (item(&a), item(&b));
        assert_ne!(x.proof, y.proof);
        assert_ne!(x.proof, hex(&l.built.proof));
        assert_eq!((x.nullifier_key, &x.at), (l.nf_key, &None));
        // the ciphertext that landed, and a sender and a last block no landing can have
        assert_eq!(x.op, y.op);
        assert_eq!(x.op["linkHash"], l.built.op["linkHash"]);
        assert_eq!(x.op["relayer"], hex(&[0; 20]));
        assert_eq!(x.op["feeRecipient"], hex(&[0; 32]));
        assert_eq!(x.op["validUntilBlock"].to_string().trim_matches('"'), "0");
        let (auditor, mut q) = l.fresh().await;
        q.accept_token_key_exposure = scope == Some(TOKEN);
        let read = auditor.confidential().pqz_anon_audit_import(q, a).await;
        assert!(read.unwrap().spends[0].link == l.as_read(true), "{scope:?}");
    }
}

/// After the auditor's rotation, and another auditor's epoch, the item is for the key version the record names.
#[tokio::test(flavor = "multi_thread")]
async fn a_landed_link_is_proved_again_for_the_recorded_key() {
    let mut l = Linked::new(SHARED).await;
    l.w.audited_next(OTHER);
    l.w.keyed(VERSION + 1);
    l.w.land();
    let (sdk, r) = l.restored().await;
    let c = sdk.confidential();
    let a = c.pqz_anon_link_proof(r, l.nullifier());
    let review = ready(a.await.unwrap());
    let version = review.fields().into_iter().find(|f| f.name == "keyVersion");
    assert_eq!(version.unwrap().value, VERSION.to_string());
    let x = item(&review.prove().await.unwrap());
    assert_eq!(x.op["linkHash"], l.built.op["linkHash"]);
}

/// The call asks what a scan asks, whichever own nullifier it names, and for no other record.
#[tokio::test(flavor = "multi_thread")]
async fn a_link_proved_again_asks_what_a_scan_asks() {
    let mut l = Linked::new(SHARED).await;
    // a wallet's drop revokes its keys
    let of = wallet(OWNER);
    let me = of.pqz_pool_spend(l.w.depositors.0).unwrap();
    let n = l.w.sim.public(500);
    let other: Vec<u8> =
        l.w.sim
            .nf(&me, &n)
            .iter()
            .flat_map(|w| w.to_be_bytes())
            .collect();
    l.w.sim
        .spend_with(&me, &n, 100, How::Public, Change::Kept, [0x5b; 16], None);
    l.w.land();
    let mut asked = vec![];
    for nf in [None, Some(l.nullifier()), Some(hex(&other))] {
        let (sdk, r) = l.restored().await;
        traced(&l.w.node);
        let c = sdk.confidential();
        match nf {
            None => _ = c.pqz_anon_scan(r).await.unwrap(),
            Some(nf) if nf == hex(&other) => {
                assert_eq!(code(c.pqz_anon_link_proof(r, nf).await), "Argument")
            }
            Some(nf) => _ = ready(c.pqz_anon_link_proof(r, nf).await.unwrap()),
        }
        asked.push(traced(&l.w.node));
    }
    assert!(!asked[0].is_empty());
    assert_eq!(asked[0], asked[1]);
    assert_eq!(asked[1], asked[2]);
}

/// PQP-0116's row: each refusal by its name, nothing proved.
#[tokio::test(flavor = "multi_thread")]
async fn a_link_not_to_be_proved_again_is_refused() {
    let refused = async |l: &Linked, words: &str, nf: String| {
        let (sdk, r) = wallet_of(l, words).await;
        let got = sdk.confidential().pqz_anon_link_proof(r, nf).await;
        assert_eq!(proofs(&sdk), 0);
        code(got)
    };
    // the chain verified the proof: no reader takes one
    let l = Linked::new(None).await;
    assert_eq!(refused(&l, OWNER, l.nullifier()).await, "Argument");
    let mut l = Linked::new(SHARED).await;
    // another wallet's spend, and one of nobody's
    assert_eq!(refused(&l, PAYEE, l.nullifier()).await, "Argument");
    let none = hex(&[0x11; 64]);
    assert_eq!(refused(&l, OWNER, none).await, "Argument");
    // a view handle
    let h = spend_handle(&l.w.sdk, &l.w.r).unwrap();
    let mut on = On::of(&l.w.sdk, &l.w.r, &h, Tier::Spend).unwrap();
    on.who.tier = Tier::Full;
    let e = found(&on, &l.w.r, &l.nullifier()).await;
    assert_eq!(code(e), "AnonTierRefused");
    assert_eq!(
        code(Tier::Full.may(Restricted::LinkProof)),
        "AnonTierRefused"
    );
    drop(on);
    // a link owed
    {
        let mut s = l.w.node.s.lock().unwrap();
        let r = s.links.get_mut(&l.nf_key).unwrap();
        (r.linked, r.blob, r.keyVersion) = (false, Address::ZERO, 0);
    }
    l.w.spends.retain(|(_, event)| *event != 4);
    l.w.land();
    assert_eq!(refused(&l, OWNER, l.nullifier()).await, "Argument");
}

/// The seed and state do not give a note whose opening came off chain: `Argument`, its number never searched for.
#[tokio::test(flavor = "multi_thread")]
async fn a_link_of_a_note_the_scan_does_not_hold_is_refused() {
    let mut l = Linked::new(SHARED).await;
    // a payment to the payee, withdrawn by it: its link landed with the words of the other one's
    let of = wallet(PAYEE);
    let payee = of.pqz_pool_spend(PAYEE_UA).unwrap();
    let n = l.w.sim.paid(70, false, (1, 5));
    let nf = l.w.sim.nf(&payee, &n);
    l.w.sim
        .spend_with(&payee, &n, 10, How::Public, Change::Kept, [0x5c; 16], None);
    let (key, link) = {
        let mut s = l.w.node.s.lock().unwrap();
        s.kems = vec![(1, payee.payment_kem_key(1).unwrap().kem_pk_hash())];
        (key_of(&nf), s.links[&l.nf_key].clone())
    };
    l.w.linked(key, link);
    let nf = hex(&nf.iter().flat_map(|w| w.to_be_bytes()).collect::<Vec<u8>>());
    for (garbled, want) in [(false, "ok"), (true, "Argument")] {
        if garbled {
            l.w.garbled(0);
        }
        l.w.land();
        let (sdk, mut r) = wallet_of(&l, PAYEE).await;
        (r.ua, r.signer) = (hex(&PAYEE_UA), None);
        let got = sdk.confidential().pqz_anon_link_proof(r, nf.clone()).await;
        assert_eq!((code(got), proofs(&sdk)), (want, 0));
    }
}

/// What a node makes up shows in `scaas-ua`, which then proves nothing: another key for the recorded version, another ciphertext.
#[tokio::test(flavor = "multi_thread")]
async fn a_link_that_is_not_the_records_is_not_given_out() {
    let l = Linked::new(SHARED).await;
    let other = wallet(PAYEE).pqz_key_version(0, 0, VERSION).unwrap().pk();
    for (at, code_) in [
        (KEY_PTR, [&[0u8][..], &other].concat()),
        (LINK_PTR, {
            let mut c = [&[0u8][..], &l.built.u, &l.built.v].concat();
            *c.last_mut().unwrap() ^= 1;
            c
        }),
    ] {
        let was = {
            let mut c = l.w.node.c.lock().unwrap();
            c.code.insert(low(at), hex(&code_)).unwrap()
        };
        let (sdk, r) = l.restored().await;
        let c = sdk.confidential();
        let review = c.pqz_anon_link_proof(r, l.nullifier()).await.unwrap();
        assert_eq!(code(ready(review).prove().await), "Argument", "{at}");
        l.w.node.c.lock().unwrap().code.insert(low(at), was);
    }
    // the scan is given no key at the recorded version: it waits, and the node is asked what a scan of it asks
    let was = {
        let mut c = l.w.node.c.lock().unwrap();
        c.code.insert(low(KEY_PTR), "0x".into()).unwrap()
    };
    let (sdk, r) = l.restored().await;
    traced(&l.w.node);
    sdk.confidential().pqz_anon_scan(r).await.unwrap();
    let scanned = traced(&l.w.node);
    let (sdk, r) = l.restored().await;
    traced(&l.w.node);
    let c = sdk.confidential();
    let got = c.pqz_anon_link_proof(r, l.nullifier()).await.unwrap();
    assert!(matches!(got, PqzAnonLinkAgain::Waits), "{got:?}");
    assert_eq!((proofs(&sdk), scanned), (0, traced(&l.w.node)));
    l.w.node.c.lock().unwrap().code.insert(low(KEY_PTR), was);
    let (sdk, r) = l.restored().await;
    let c = sdk.confidential();
    let a = c.pqz_anon_link_proof(r, l.nullifier());
    ready(a.await.unwrap()).prove().await.unwrap();
}
