// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `pqz_anon_payout_auth` and the party of a payout's verifier request over one real public payout: proved by `scaas-ua` on the scripted
//! pool, the token an `OFFCHAIN` one from then on. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::super::spend::tests::{proven, withdraw};
use super::super::spend::{PqzAnonCarrier, PqzAnonPayout};
use super::super::world::*;
use super::*;
use crate::op::quote::payer_address;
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
        c.pqz_anon_payout_auth(r, h.clone()).await
    }
    fn at(&self) -> (&str, [u8; 20]) {
        ("local", TOKEN.into_array())
    }
    /// The id of `h`'s request with the fields of `a`, asked for `subject`, and the digest its signer signs.
    fn asked(&self, h: &PqzAnonPayoutHandoff, a: &PqzAnonRequestAuth, subject: &W) -> (W, W) {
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
        (id, td.unwrap().digest().unwrap())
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
            of(&|h| h.args = args("validUntilBlock", json!("7"))),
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
            "Argument",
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
