// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `pqz_anon_payout_auth` and the party of a payout's verifier request over one real public payout: proved by `scaas-ua` on the scripted
//! pool, the token an `OFFCHAIN` one from then on. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::super::handoff::tests::{changed, epoch, forged, told, used};
use super::super::spend::tests::{proven, withdraw};
use super::super::spend::{PqzAnonCarrier, PqzAnonPayout};
use super::super::world::*;
use super::*;
use crate::op::quote::payer_address;
use crate::op::tests::committed::{configure, Shelf};
use scaas_ua::facade::pqz_pool::{pqz_request_id, verify_request_typed_data, PqzPoolVerifyClass};
use std::sync::atomic::Ordering::SeqCst;

const KIND: u16 = 0x0131;
const VERIFIER: W = {
    let mut w = [0x33; 32];
    let mut i = 0;
    while i < 12 {
        w[i] = 0;
        i += 1;
    }
    w
};

/// A payout of the payee's note to the UA of its own key 0, bound to its native account 0 as the relayer.
struct Paid {
    w: World,
    h: PqzAnonPayoutHandoff,
    to: W,
    from: [u8; 20],
}

fn key(w: &World, index: u32) -> (W, KeyRef) {
    let k = wallet(PAYEE).ua_key(KIND, 0, index).unwrap();
    let r = KeyRef::Ua {
        seed: w.r.seed.clone(),
        kind: KIND,
        account: 0,
        index,
    };
    (k.ua().unwrap(), r)
}

/// The scan request of the UA of key `index`, as its holder's.
fn holder(w: &World, index: u32) -> PqzAnonScanRequest {
    let (ua, k) = key(w, index);
    PqzAnonScanRequest {
        ua: hex(&ua),
        signer: Some(k),
        ..w.r.clone()
    }
}

async fn paid() -> Paid {
    let mut w = World::payee(false).await;
    w.sim.paid(400, false, (1, 5));
    w.land();
    let note = named(one(&w.scan().await));
    let (to, _) = key(&w, 0);
    let from = payer_address(&w.sdk, &native(&w.r.seed, 0)).unwrap();
    let from = from.into_array();
    let mut r = withdraw(&w, note, 300);
    r.payout = PqzAnonPayout::Public {
        recipient: hex(&to),
    };
    r.by = PqzAnonCarrier::Own {
        account: hex(&from),
        linked: true,
        fee_b: None,
        fee_l: None,
    };
    let built = proven(&w, r).await;
    w.verified(Some(VERIFIER));
    let (side, _) = read(&w.sdk, "local", &w.r.token).await.unwrap();
    let args = json!({"w": built["op"]});
    let of = |k: &str| built[k].as_str().unwrap().to_owned();
    let hash = |k: &str| hex(&scaas_ua::keccak256(&unhex(&of(k)).unwrap()));
    let h = PqzAnonPayoutHandoff {
        entry: "mtxPoolWithdraw".into(),
        statement: of("stmt"),
        proof: of("proof"),
        statement_hash: hash("stmt"),
        proof_hash: hash("proof"),
        valid_until_block: last_block(&args).unwrap(),
        args: args.to_string(),
        verifier: hex(&side.ua),
        pqz_verifier_epoch: side.epoch,
        signers: vec![PqzAnonAskedSigner {
            ua: hex(&side.ua),
            request_max_secs: 600,
            valid_max_secs: 900,
        }],
        verdict_valid_until: None,
        origin: "job 7".into(),
    };
    Paid { w, h, to, from }
}

impl Paid {
    async fn auth(
        &self,
        r: PqzAnonScanRequest,
        h: &PqzAnonPayoutHandoff,
    ) -> Result<PqzAnonRequestAuth, SdkError> {
        let c = self.w.sdk.confidential();
        match c.pqz_anon_payout_review(r.clone(), h.clone()).await {
            Ok(shown) => c.pqz_anon_payout_auth(r, h.clone(), shown).await,
            Err(e) => {
                let same = c.pqz_anon_payout_auth(r.clone(), h.clone(), forged(&self.w, h));
                assert_eq!(code(same.await), e.code(), "the signing's own name");
                // with no review to refuse, by the handoff alone
                let own = recipients(&self.w.sdk, &r, h, Act::Sign(None)).await;
                assert_eq!(code(own), e.code(), "the signing's own check");
                Err(e)
            }
        }
    }
    fn at(&self) -> (&str, [u8; 20]) {
        ("local", TOKEN.into_array())
    }
    /// The id of `h`'s request with the fields of `a`, asked for `subject`, and the digest its signer signs.
    fn asked(&self, h: &PqzAnonPayoutHandoff, a: &PqzAnonRequestAuth, subject: &W) -> (W, W) {
        let (id, td) = self.typed(h, a, subject);
        (id, td.digest().unwrap())
    }
    /// The same id, and the struct signed.
    fn typed(
        &self,
        h: &PqzAnonPayoutHandoff,
        a: &PqzAnonRequestAuth,
        subject: &W,
    ) -> (W, scaas_ua::wallet::TypedData) {
        let args: Value = serde_json::from_str(&h.args).unwrap();
        let q = json!({"v": 1, "chainId": fake_chain::CHAIN_ID, "token": hex(TOKEN.as_slice()), "verifier": a.verifier,
            "pqzVerifierEpoch": a.pqz_verifier_epoch, "op": {"entry": h.entry, "args": args}, "statement": h.statement,
            "proof": h.proof, "verdictValidUntil": a.verdict_valid_until.to_string(),
            "expiresAt": a.expires_at.to_string(), "subject": hex(subject)});
        let domain = scaas_ua::facade::pqz_pool::PqzPoolDomain {
            contract: TOKEN.into_array(),
            chain_id: fake_chain::CHAIN_ID,
            chain_uid: token().chain_uid,
        };
        let id = pqz_request_id(&q).unwrap();
        let td = verify_request_typed_data(&domain, PqzPoolVerifyClass::NoteOut, &id, &q);
        (id, td.unwrap())
    }
    /// Whether `a` is the recipient's signature over `h`'s request with `a`'s own fields.
    fn signs(&self, h: &PqzAnonPayoutHandoff, a: &PqzAnonRequestAuth) -> bool {
        let tag = scaas_ua::pqz_verify_request_purpose_tag();
        let m = scaas_ua::ua_message(KIND, &tag, &self.asked(h, a, &self.to).1).unwrap();
        let k = wallet(PAYEE).ua_key(KIND, 0, 0).unwrap().key_data();
        let sig: Value = serde_json::from_str(&a.request_sig).unwrap();
        let sig = unhex(sig["signature"].as_str().unwrap()).unwrap();
        scaas_ua::verify::verify(KIND, &k, &m, &sig, false, false)
    }
}

fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.err().map_or("ok", |e| e.code())
}

/// VS-0003: the relayer signs where it is the caller's own account, else the recipient, by its key where the caller holds it; the
/// note's owner is no party.
#[tokio::test(flavor = "multi_thread")]
async fn the_party_is_the_relayer_or_the_recipient() {
    let w = World::payee(false).await;
    let (relayer, (to, _), r) = ([0xaa; 20], key(&w, 0), holder(&w, 0));
    let sender = Ok((pad(&relayer), By::Sender));
    let of = |own, relayer: &[u8; 20], to: &W, r| party(own, relayer, to, r).map_err(|e| e.code());
    assert_eq!(of(true, &relayer, &to, &r), sender);
    assert_eq!(of(false, &relayer, &to, &r), Ok((to, By::Key(r.clone()))));
    assert_eq!(of(true, &[0; 20], &to, &r), Ok((to, By::Key(r.clone()))));
    assert_eq!(of(false, &relayer, &OTHER, &r), Ok((OTHER, By::Handed)));
    // no key of its own here: another install of the recipient's signs
    let bare = PqzAnonScanRequest {
        signer: None,
        ..r.clone()
    };
    assert_eq!(of(false, &relayer, &to, &bare), Ok((to, By::Handed)));
}

/// PQP-0104, VS-0006: a party signs over the statement it rebuilt and the proof it verified, anyone else before the proof is looked at
/// is refused; a renewal is another request over the same proof, its verdict's time kept.
#[tokio::test(flavor = "multi_thread")]
async fn a_payout_is_signed_by_a_party_of_it_alone() {
    let p = paid().await;
    let (h, me) = (&p.h, holder(&p.w, 0));
    let a = p.auth(me.clone(), h).await.unwrap();
    assert!(p.signs(h, &a), "{a:?}");
    assert_eq!(
        (a.verifier.as_str(), a.origin.as_str()),
        (hex(&VERIFIER).as_str(), "job 7")
    );
    let head = p.w.node.c.lock().unwrap().timestamp;
    assert!(a.expires_at > head && a.expires_at <= head + 600);
    assert!(a.verdict_valid_until > a.expires_at && a.verdict_valid_until <= head + 900);

    // the relayer's own account
    let payer = native(&p.w.r.seed, 0);
    let from = pad(&p.from);
    let of = async |s: W, k: KeyRef| signed(&p.w.sdk, p.at(), h, (&s, &By::Sender), Some(&k)).await;
    let b = of(from, payer.clone()).await.unwrap().unwrap();
    let (_, line) = read(&p.w.sdk, "local", &p.w.r.token).await.unwrap();
    let d = line.domain(None, fake_chain::CHAIN_ID, token().chain_uid);
    let tag = scaas_ua::pqz_verify_request_purpose_tag();
    let m = scaas_ua::ua_auth_digest(&d, &from, &tag, &p.asked(h, &b, &from).1);
    let sig: Value = serde_json::from_str(&b.request_sig).unwrap();
    let sig = unhex(sig["signature"].as_str().unwrap()).unwrap();
    assert!(scaas_ua::verify::native_ecdsa(&p.from, &m, &sig));
    // its key for another's name signs nothing
    assert_ne!(code(of(p.to, payer).await), "ok");

    // neither party, with a proof that is none: told by the party first, the proof never looked at
    let junk = PqzAnonPayoutHandoff {
        proof: "0x01".into(),
        proof_hash: hex(&scaas_ua::keccak256(&[1])),
        ..h.clone()
    };
    assert_eq!(
        code(p.auth(holder(&p.w, 1), &junk).await),
        "HandoffMismatch"
    );
    assert_eq!(code(p.auth(holder(&p.w, 1), h).await), "HandoffMismatch");
    assert_eq!(code(p.auth(me.clone(), &junk).await), "ProofNotValid");
    // the note's owner is the payee's UA here
    assert_eq!(
        code(p.auth(p.w.r.clone(), h).await),
        "Argument",
        "without a key"
    );

    // a renewal two minutes on
    p.w.node.c.lock().unwrap().timestamp += 120;
    let again = PqzAnonPayoutHandoff {
        verdict_valid_until: Some(a.verdict_valid_until),
        ..h.clone()
    };
    let c = p.auth(me, &again).await.unwrap();
    assert!(p.signs(h, &c), "over the same statement and proof");
    assert_eq!(c.verdict_valid_until, a.verdict_valid_until);
    assert_ne!(p.asked(h, &c, &p.to).0, p.asked(h, &a, &p.to).0);
    assert_eq!(p.w.sdk.proofs.load(SeqCst), 1, "no proof made again");
}

/// PQP-0172: the terms of a payout handed to its recipient are those of the request it then signs, with who posts it; anything else than the
/// answer given back is refused with no use of the key, and neither call decapsulates.
// on one thread, whose signatures and decapsulations are counted
#[tokio::test(flavor = "current_thread")]
async fn a_handed_payout_is_shown_before_it_is_signed() {
    let p = paid().await;
    let me = holder(&p.w, 0);
    let shelf = Shelf::over(p.w.store.clone(), None);
    configure(&p.w.sdk, &shelf);
    let mut h = p.h.clone();
    h.statement_hash = format!("0x{}", h.statement_hash[2..].to_uppercase());
    let (none, kept) = (used(), p.w.mem.items().clone());
    let r = recipients(&p.w.sdk, &me, &h, Act::Show).await;
    let r = r.unwrap().shown().unwrap();
    assert_eq!(used(), none, "the review used a key");
    assert_eq!(*p.w.mem.items(), kept, "the review wrote");

    // the control: what was shown is what is signed, with the times shown
    let sign = async |h: &PqzAnonPayoutHandoff, r: &PqzAnonRequestReview| {
        let act = Act::Sign(Some(r));
        recipients(&p.w.sdk, &me, h, act).await?.signed()
    };
    let a = sign(&h, &r).await.unwrap();
    assert_eq!(used(), (none.0 + 1, none.1), "one signature");
    assert!(p.signs(&h, &a));
    let times = (r.expires_at, r.verdict_valid_until);
    assert_eq!(
        (a.expires_at, a.verdict_valid_until),
        times,
        "the times shown"
    );
    let terms = told(&r, &p.typed(&h, &a, &p.to).1);
    let args: Value = serde_json::from_str(&h.args).unwrap();
    let own = json!({"class": "poolNoteOut", "entry": h.entry, "chainId": fake_chain::CHAIN_ID, "token": hex(TOKEN.as_slice()),
        "args": args, "relayer": hex(&pad(&p.from)), "recipient": hex(&p.to), "validUntilBlock": h.valid_until_block,
        "linksRecipient": true});
    for (k, v) in own.as_object().unwrap() {
        assert_eq!(terms[k], *v, "{k}");
    }
    let parties = json!({"relayer": hex(&pad(&p.from)), "recipient": hex(&p.to)});
    let asked = json!({"subject": hex(&p.to)});
    let line = super::super::learns::line(&h.entry, &parties, &asked, false).unwrap();
    let said = r.learns.strip_prefix(&line).unwrap();
    assert!(line.contains("it links the recipient to the withdraw before it lands"));
    assert!(
        said.contains("Whoever handed you this request sends it"),
        "{said}"
    );

    // one change at a time between the two calls
    let one = used();
    for (k, other) in changed(&h) {
        assert_eq!(
            code(sign(&other, &r).await),
            "HandoffMismatch",
            "signed over another {k}"
        );
    }
    for (k, other) in changed(&r) {
        let e = code(sign(&h, &other).await);
        let times = k == "expires_at" || k == "verdict_valid_until";
        assert!(
            e == "HandoffMismatch" || times && e == "VerdictRefused",
            "signed over another review's {k}: {e}"
        );
    }
    let by = async |who: &PqzAnonScanRequest| {
        code(recipients(&p.w.sdk, who, &h, Act::Sign(Some(&r))).await)
    };
    assert_eq!(by(&holder(&p.w, 1)).await, "HandoffMismatch", "another UA");
    let mut other = me.clone();
    other.signer = holder(&p.w, 1).signer;
    assert_eq!(by(&other).await, "Argument", "another key");
    let mut other = me.clone();
    other.token = format!("0x{}", "13".repeat(20));
    assert_ne!(by(&other).await, "ok", "another token");
    epoch(&p.w, h.pqz_verifier_epoch as u8 + 1);
    assert_eq!(
        code(sign(&h, &r).await),
        "HandoffMismatch",
        "the verifier moved"
    );
    epoch(&p.w, h.pqz_verifier_epoch as u8);
    let was = p.w.node.c.lock().unwrap().timestamp;
    p.w.node.c.lock().unwrap().timestamp = r.expires_at;
    assert_eq!(
        code(sign(&h, &r).await),
        "VerdictRefused",
        "signed with times never shown"
    );
    p.w.node.c.lock().unwrap().timestamp = was;
    assert_eq!(used(), one, "a refusal used a key");
    assert_eq!(by(&me).await, "ok", "the control again");
    assert!(
        shelf.put.lock().unwrap().is_empty(),
        "the verifier was asked"
    );
    // its public calls, the second over what the first answered alone
    assert!(p.signs(&h, &p.auth(me.clone(), &h).await.unwrap()));
    let c = p.w.sdk.confidential();
    let e = c.pqz_anon_payout_auth(me.clone(), h.clone(), forged(&p.w, &h));
    assert_eq!(
        code(e.await),
        "HandoffMismatch",
        "signed with no review shown"
    );
}

/// PQP-0172 point 5: a handed step B carries a ciphertext for its recipient, and neither its review nor its signing decapsulates.
// on one thread, whose signatures and decapsulations are counted
#[tokio::test(flavor = "current_thread")]
async fn a_handed_step_b_is_signed_with_no_decapsulation() {
    use super::super::owed::{PqzAnonOwed, PqzAnonOwedBy};
    use crate::op::{pool_door::ConfirmPayerLink, SubmitPath};
    let mut w = World::payee(false).await;
    w.keyed(1);
    let note = w.sim.paid(1_000, false, (1, 5));
    w.land();
    w.scan().await;
    w.sim.theirs(&note, 300);
    let me = holder(&w, 0);
    w.to = key(&w, 0).0;
    w.land();
    let nf = one(&w.scan().await).spends[0].nullifier.clone();
    w.offchain(VERIFIER);
    w.over_at(&[], every_shape(&[])).await;
    configure(
        &w.sdk,
        &Shelf::over(w.store.clone(), Some(token().pool_psid)),
    );
    w.later();
    w.scan().await;
    let c = w.sdk.confidential();
    let by = PqzAnonOwedBy::Anyone {
        linked: true,
        fee_recipient: Some(hex(&[0x7e; 32])),
    };
    let owed = c.pqz_anon_withdraw_owed(w.r.clone(), nf, by, 100).await;
    let PqzAnonOwed::Ready { prepared: p } = owed.unwrap() else {
        panic!("not ready")
    };
    let (op, payer) = (w.sdk.op(), native(&w.r.seed, 0));
    let from = payer_address(&w.sdk, &payer).unwrap();
    let q = op.quote(p.clone(), SubmitPath::SelfRelay { payer }).await;
    let link = ConfirmPayerLink {
        payer: from.to_string(),
    };
    let id = op.submit_linked(p, q.unwrap(), link).await.unwrap();
    let h = c.pqz_anon_payout_handoff(id).await.unwrap();
    assert_eq!(h.entry, "mtxPoolWithdrawStepB");
    assert!(h.args.contains("\"u\""), "its ciphertext: {}", h.args);
    let none = used();
    let r = recipients(&w.sdk, &me, &h, Act::Show).await.unwrap();
    let r = r.shown().unwrap();
    assert_eq!(used(), none, "the review used a key");
    let a = recipients(&w.sdk, &me, &h, Act::Sign(Some(&r))).await;
    a.unwrap().signed().unwrap();
    assert_eq!(used(), (none.0 + 1, none.1), "one signature");
}

/// PQP-0143 point 4: a handoff that names another thing than the chain and this statement hold gets no signature.
#[tokio::test(flavor = "multi_thread")]
async fn a_payout_handoff_naming_another_thing_is_refused() {
    let p = paid().await;
    let me = holder(&p.w, 0);
    p.auth(me.clone(), &p.h).await.unwrap();
    let of = |edit: &dyn Fn(&mut PqzAnonPayoutHandoff)| {
        let mut h = p.h.clone();
        edit(&mut h);
        h
    };
    let args = |k: &str, v: Value| {
        let mut a: Value = serde_json::from_str(&p.h.args).unwrap();
        a["w"][k] = v;
        a.to_string()
    };
    let flip = |s: &str| {
        let mut b = unhex(s).unwrap();
        let last = b.len() - 1;
        b[last] ^= 1;
        hex(&b)
    };
    let mismatch = "HandoffMismatch";
    for (what, h, want) in [
        (
            "another last block",
            of(&|h| {
                h.args = args("validUntilBlock", json!("7"));
                h.valid_until_block = 7;
            }),
            mismatch,
        ),
        (
            "a last block that is not the struct's",
            of(&|h| h.valid_until_block += 1),
            mismatch,
        ),
        (
            "another amount",
            of(&|h| h.args = args("amount", json!("299"))),
            mismatch,
        ),
        (
            "a statement's hash",
            of(&|h| h.statement_hash = flip(&h.statement_hash)),
            mismatch,
        ),
        (
            "a proof's hash",
            of(&|h| h.proof_hash = flip(&h.proof_hash)),
            mismatch,
        ),
        (
            "another verifier",
            of(&|h| h.verifier = flip(&h.verifier)),
            mismatch,
        ),
        (
            "another epoch",
            of(&|h| h.pqz_verifier_epoch += 1),
            mismatch,
        ),
        ("no arguments", of(&|h| h.args = "{}".into()), mismatch),
        ("no JSON", of(&|h| h.args = "w".into()), mismatch),
        (
            "a taxed payout",
            of(&|h| h.entry = "mtxPoolPayWithTax".into()),
            mismatch,
        ),
        (
            "a deposit",
            of(&|h| h.entry = "mtxPoolDepositComplete".into()),
            "Argument",
        ),
        (
            "limits with no time",
            of(&|h| h.signers[0].valid_max_secs = 0),
            "VerdictRefused",
        ),
    ] {
        assert_eq!(code(p.auth(me.clone(), &h).await), want, "{what}");
    }
}
