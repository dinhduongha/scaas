// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `pqz_anon_request_auth` and the read of an own step 1 over one real hidden self-deposit: proved by `scaas-ua`, its credit laid out
//! here as the contract writes it, served by the fake node of the scan's tests. UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]
use super::super::deposit::STEP_TWO;
use super::super::scan::{PqzAnonAmount, PqzAnonNoteState};
use super::super::verifier::Proofs;
use super::super::world::*;
use super::*;
use crate::confidential::verdict::slot_of;
use crate::op::tests::committed::{configure, Shelf};
use alloy::primitives::{B256, U256};
use scaas_ua::facade::pqz::{AcceptTokenKeyExposure, Mode, PqzHolderKey, Verification};
use scaas_ua::facade::pqz_ffi::{opening::pack, stmt as st};
use scaas_ua::facade::pqz_pool::{
    deposit_lines, pqz_key_hash, pqz_request_id, verify_request_typed_data, Elem,
    PqzPoolCompleteArgs, PqzPoolDepositComplete, PqzPoolDomain, PqzPoolModes, PqzPoolStep1Args,
    PqzPoolStep1Shown, PqzPoolStep1Terms, PqzPoolVerifyClass,
};
use scaas_ua::wallet::pqz_pool_typed_data;
use std::sync::OnceLock;

type W = [u8; 32];

const KIND: u16 = 0x0131;
const AMOUNT: u64 = 1_234_567;
pub(in crate::confidential::pqz_pool) const UNTIL: u64 = 950;
pub(in crate::confidential::pqz_pool) const VERIFIER: W = {
    let mut w = [0x33; 32];
    let mut i = 0;
    while i < 12 {
        w[i] = 0;
        i += 1;
    }
    w
};

/// A hidden self-deposit of the owner's key and its step 2, for the number 0.
pub(in crate::confidential::pqz_pool) struct Real {
    ua: W,
    pk: Vec<u8>,
    commitment: Elem,
    salt: [u8; 16],
    blob: Vec<u8>,
    pub(in crate::confidential::pqz_pool) done: PqzPoolDepositComplete,
    /// the statement of the same step 2 with a later last block
    later: Vec<u8>,
}

fn chain_id() -> u64 {
    fake_chain::CHAIN_ID
}
fn uid() -> W {
    token().chain_uid
}
fn be(n: u64) -> W {
    U256::from(n).to_be_bytes()
}

pub(in crate::confidential::pqz_pool) fn real() -> &'static Real {
    real_of(false)
}

/// [`real`], and with `own_key` on an `OFFCHAIN` token of its own key, under the depositor's key of that token.
pub(in crate::confidential::pqz_pool) fn real_of(own_key: bool) -> &'static Real {
    static R: [OnceLock<Real>; 2] = [const { OnceLock::new() }; 2];
    R[usize::from(own_key)].get_or_init(|| {
        let w = wallet(OWNER);
        let ua = w.ua_key(KIND, 0, 0).unwrap().ua().unwrap();
        let of = (uid(), TOKEN.into_array());
        let scoped = w.pqz_token_key_without_opening(0, 0, &of.0, &of.1, 0);
        let (registry, scoped) = (w.pqz_key(0, 0).unwrap(), scoped.unwrap());
        let key: PqzHolderKey<'_> = match own_key {
            true => (&scoped).into(),
            false => (&registry).into(),
        };
        let accept = AcceptTokenKeyExposure {
            chain_uid: of.0,
            token: of.1,
        };
        let modes_of = |mut v: Value| {
            if own_key {
                (v["pqzVerifyMode"], v["pqzOwnKey"]) = (1.into(), 1.into());
            }
            v
        };
        let (t, h) = (token(), w.pqz_pool_spend(ua).unwrap());
        let domain = PqzPoolDomain {
            contract: TOKEN.into_array(),
            chain_id: chain_id(),
            chain_uid: uid(),
        };
        let modes = PqzPoolModes {
            creator: false,
            named_asp: false,
            reads_agreed: true,
        };
        let terms = PqzPoolStep1Terms {
            pool: domain,
            registry: REG.into_array(),
            depositor: ua,
            amount: AMOUNT,
            fee: 7,
            beneficiary: [0xbe; 32],
            shield_in: 0,
            auditor: false,
            mode: Mode::Bundle,
            verification: match own_key {
                true => Verification::Offchain { verifier_fee: 7 },
                false => Verification::Precompile,
            },
            envelope: [0; 32],
            valid_until_block: 900,
        };
        let vault = Some((0, pqz_key_hash(&key.pk()).unwrap()));
        let shown = PqzPoolStep1Shown {
            terms,
            payee: None,
            lines: deposit_lines(modes, false, true, false, vault, None, None),
        };
        // an account of one trivial credit, never rolled over
        let (mut slot0, mut credit, mut versions) = ([0u8; 32], [0u8; 32], [0u8; 32]);
        slot0[31] = 1;
        credit[12..20].copy_from_slice(&5_000_000u64.to_be_bytes());
        credit[31] = 1;
        versions[15] = 1;
        let code = [&[0u8][..], &key.pk()].concat();
        let mut record = [0u8; 32];
        record[11] = 1;
        record[12..].copy_from_slice(KEY_PTR.as_slice());
        let zero = hex(&[0; 32]);
        let account = json!({"chainUid": hex(&uid()), "token": hex(TOKEN.as_slice()), "ua": hex(&ua), "block": 5,
            "psid": hex(&st::PQZL_ID), "account": [hex(&slot0), zero, zero, zero],
            "pending": [{"index": 0, "word": hex(&credit)}], "accWords": [], "sendCounterWord": zero, "keyVersion": 0,
            "keyVersions": hex(&versions), "blobs": [{"address": hex(KEY_PTR.as_slice()), "code": hex(&code)}],
            "keyRecord": hex(&record)});
        let account = modes_of(account);
        let a = PqzPoolStep1Args {
            token: &t,
            modes,
            key,
            accept: own_key.then_some(&accept),
            account: &account,
            terms,
            auditor_key: None,
            auditor: None,
            payee: None,
        };
        let d = h.prove_and_sign_hidden_deposit(&a, &shown, None).unwrap();

        // `PqzCore._settleTransfer`'s op blob: `salt ‖ P(u) ‖ P(v_t) ‖ toUA ‖ P(v_f) ‖ ownTag ‖ kv ‖ origin ‖ u8(1)`
        let st::Stmt::Debit(x) = st::parse(1, &d.stmt).unwrap() else {
            panic!("a debit")
        };
        let blob = [
            &[0u8][..],
            &x.header[st::H_SALT][16..],
            &pack(x.u),
            &pack(x.v_t.unwrap()),
            &x.header[st::H_TO],
            &pack(x.v_f),
            &d.own_tag,
            &0u64.to_be_bytes(),
            &ua,
            &0u64.to_be_bytes(),
            &[1],
            &[1],
        ]
        .concat();
        let mut ptr = [0u8; 32];
        ptr[12..].copy_from_slice(blob_ptr(0).as_slice());
        let entry = json!({"chainId": chain_id(), "chainUid": hex(&uid()), "token": hex(TOKEN.as_slice()),
            "entryRef": hex(&entry_ref(&ua, 0)), "fromUA": hex(&ua), "sendCounter": 0, "entryPtr": hex(&ptr), "block": 5,
            "psid": hex(&st::PQZL_ID), "keyRecord": hex(&record),
            "blobs": [{"address": hex(blob_ptr(0).as_slice()), "code": hex(&blob)},
                {"address": hex(KEY_PTR.as_slice()), "code": hex(&code)}]});
        let entry = modes_of(entry);
        let done = h
            .prove_deposit_complete(&PqzPoolCompleteArgs {
                token: &t,
                domain: &domain,
                creator: false,
                key,
                deposit_no: 0,
                commitment: &d.commitment,
                creator_memo: None,
                credit: &entry,
                valid_until_block: UNTIL,
            })
            .unwrap();
        // the header holds the struct's hash alone
        let later = {
            let ctx = |op: &Value| {
                let td = pqz_pool_typed_data("PqzPoolNoteIn", &t.token, 0, &t.chain_uid, op);
                td.unwrap().struct_hash().unwrap()
            };
            let mut op = done.note_in.clone();
            let from = ctx(&op);
            op["validUntilBlock"] = (UNTIL + 1).into();
            let mut s = done.stmt.clone();
            let at = s.windows(32).position(|w| w == from).unwrap();
            s[at..at + 32].copy_from_slice(&ctx(&op));
            s
        };
        Real {
            ua,
            pk: key.pk(),
            commitment: d.commitment,
            salt: d.salt,
            blob,
            done,
            later,
        }
    })
}

/// The owner's wallet over a pool that holds [`real`]'s step 1, on a token whose verifier is a native key at epoch 7.
pub(in crate::confidential::pqz_pool) async fn world() -> World {
    world_of(false).await
}

/// [`world`] over [`real_of`].
pub(in crate::confidential::pqz_pool) async fn world_of(own_key: bool) -> World {
    let r = real_of(own_key);
    let mut w = World::new(false, (OWNER, r.ua)).await;
    w.r.signer = Some(KeyRef::Ua {
        seed: w.r.seed.clone(),
        kind: KIND,
        account: 0,
        index: 0,
    });
    let of = (entry_ref(&r.ua, 0), 0, 0);
    let sunk = super::super::written::hidden_deposit(r.ua, digest(&r.commitment), r.salt, of);
    w.node.s.lock().unwrap().deposits = vec![sunk];
    {
        let mut c = w.node.c.lock().unwrap();
        c.code
            .insert(low(KEY_PTR), hex(&[&[0u8][..], &r.pk].concat()));
        c.code.insert(low(blob_ptr(0)), hex(&r.blob));
        let mut epoch = be(0);
        let (_, b, _) = slot_of("pqzVerifierEpoch");
        epoch[31 - b] = 7;
        for (label, v) in [
            ("psid", st::PQZL_ID),
            ("pqzVerifierUA", VERIFIER),
            ("pqzVerifierEpoch", epoch),
        ] {
            c.storage
                .insert((low(TOKEN), hex(&slot_of(label).0)), hex(&v));
        }
    }
    if own_key {
        w.offchain(VERIFIER);
    }
    w.later();
    w
}

fn handoff() -> PqzAnonHandoff {
    let r = real();
    let leaf: Vec<u8> = r.done.leaf.iter().flat_map(|w| w.to_be_bytes()).collect();
    PqzAnonHandoff {
        deposit_no: 0,
        leaf: hex(&leaf),
        valid_until_block: UNTIL,
        statement: hex(&r.done.stmt),
        proof: hex(&r.done.proof),
        statement_hash: hex(&scaas_ua::keccak256(&r.done.stmt)),
        proof_hash: hex(&scaas_ua::keccak256(&r.done.proof)),
        verifier: hex(&VERIFIER),
        pqz_verifier_epoch: 7,
        signers: vec![PqzAnonAskedSigner {
            ua: hex(&VERIFIER),
            request_max_secs: 600,
            valid_max_secs: 900,
        }],
        verdict_valid_until: None,
        origin: "job 41".into(),
    }
}
fn with_proof(proof: &[u8]) -> PqzAnonHandoff {
    PqzAnonHandoff {
        proof: hex(proof),
        proof_hash: hex(&scaas_ua::keccak256(proof)),
        ..handoff()
    }
}
fn with_statement(s: &[u8]) -> PqzAnonHandoff {
    PqzAnonHandoff {
        statement: hex(s),
        statement_hash: hex(&scaas_ua::keccak256(s)),
        ..handoff()
    }
}

/// A review of `h` that nobody was shown, whose times stand at `w`'s head: what the signing itself says of a handoff is told by it.
pub(in crate::confidential::pqz_pool) fn forged(
    w: &World,
    h: &impl serde::Serialize,
) -> PqzAnonRequestReview {
    let head = w.node.c.lock().unwrap().timestamp;
    PqzAnonRequestReview {
        terms: "{}".into(),
        learns: String::new(),
        expires_at: head + 200,
        verdict_valid_until: (head / 60 + 10) * 60,
        handoff_hash: Act::Show.handed(h).unwrap(),
    }
}

/// `v` with each of its fields changed alone, and the field's name.
pub(in crate::confidential::pqz_pool) fn changed<T>(v: &T) -> Vec<(String, T)>
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    let all = serde_json::to_value(v).unwrap();
    let other = |k: &str, x: &Value| match x {
        Value::String(s) if s.ends_with('0') => json!(format!("{}1", &s[..s.len() - 1])),
        Value::String(s) => json!(format!("{}0", &s[..s.len() - 1])),
        Value::Number(n) if k == "verdict_valid_until" => json!(n.as_u64().unwrap() - 60),
        Value::Number(n) => json!(n.as_u64().unwrap().checked_sub(1).unwrap_or(1)),
        Value::Array(_) => json!([]),
        Value::Null => json!(1_800_000_000),
        x => panic!("{k}: {x}"),
    };
    let one = |(k, x): (&String, &Value)| {
        let mut e = all.clone();
        e[k] = other(k, x);
        (k.clone(), serde_json::from_value(e).unwrap())
    };
    all.as_object().unwrap().iter().map(one).collect()
}

/// What this thread's keys did: their signatures and their decapsulations.
pub(in crate::confidential::pqz_pool) fn used() -> (u64, usize) {
    use scaas_ua::wallet::{vectors_decapsulations, vectors_ua_signatures};
    (vectors_ua_signatures(), vectors_decapsulations())
}

/// PQP-0172 point 2: `r`'s terms are those of the request whose signed struct is `signed`, each of its fields under its own name.
pub(in crate::confidential::pqz_pool) fn told(
    r: &PqzAnonRequestReview,
    signed: &scaas_ua::wallet::TypedData,
) -> Value {
    let terms: Value = serde_json::from_str(&r.terms).unwrap();
    let signed = signed.to_value();
    let fields = signed["message"].as_object().unwrap();
    assert_eq!(signed["primaryType"], "PqzVerifyRequest");
    assert!(fields.len() > 7, "{signed}");
    let said = |v: &Value| v.as_str().map_or(v.to_string(), str::to_owned);
    for (k, v) in fields {
        assert_eq!(
            said(&terms[k]),
            said(v),
            "a signed field that is not shown: {k}"
        );
    }
    terms
}

/// The epoch of the token's verifier as the chain gives it from now on.
pub(in crate::confidential::pqz_pool) fn epoch(w: &World, n: u8) {
    let (slot, b, _) = slot_of("pqzVerifierEpoch");
    let mut word = be(0);
    word[31 - b] = n;
    let mut c = w.node.c.lock().unwrap();
    c.storage.insert((low(TOKEN), hex(&slot)), hex(&word));
}

fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.map_or_else(|e| e.code(), |_| "Ok")
}

impl World {
    async fn auth(&self, h: &PqzAnonHandoff) -> Result<PqzAnonRequestAuth, SdkError> {
        let (c, r) = (self.sdk.confidential(), self.r.clone());
        match c.pqz_anon_request_review(r.clone(), h.clone()).await {
            Ok(shown) => c.pqz_anon_request_auth(r, h.clone(), shown).await,
            Err(e) => {
                let forged = forged(self, h);
                let same = c.pqz_anon_request_auth(r, h.clone(), forged).await;
                assert_eq!(same.unwrap_err().code(), e.code(), "the signing's own name");
                // with no review to refuse, by the handoff alone
                let own = async {
                    let k = spend_handle(&self.sdk, &self.r)?;
                    let on = On::of(&self.sdk, &self.r, &k, Tier::Spend)?;
                    request_auth(&on, h, Act::Sign(None)).await?.signed()
                };
                let own = own.await.unwrap_err();
                assert_eq!(own.code(), e.code(), "the signing's own check");
                Err(e)
            }
        }
    }
    async fn refused(&self, what: &str, h: &PqzAnonHandoff, e: &str) {
        assert_eq!(self.auth(h).await.unwrap_err().code(), e, "{what}");
    }
}

/// The request of `h` with `a`'s own five fields.
fn asked(a: &PqzAnonRequestAuth, h: &PqzAnonHandoff) -> Value {
    let r = real();
    json!({"v": 1, "chainId": chain_id(), "token": hex(TOKEN.as_slice()), "verifier": a.verifier,
        "pqzVerifierEpoch": a.pqz_verifier_epoch,
        "op": {"entry": "mtxPoolDepositComplete", "args": {"n": r.done.note_in}},
        "statement": h.statement, "proof": h.proof, "verdictValidUntil": a.verdict_valid_until.to_string(),
        "expiresAt": a.expires_at.to_string(), "subject": hex(&r.ua)})
}

/// Whether `a` is the depositor's signature over the request of `h` with `a`'s own five fields.
fn signs(a: &PqzAnonRequestAuth, h: &PqzAnonHandoff) -> bool {
    signed_by_depositor(&asked(a, h), &serde_json::from_str(&a.request_sig).unwrap())
}

/// The struct the depositor signs of the request `q` of its step 2.
fn typed(q: &Value) -> scaas_ua::wallet::TypedData {
    let domain = PqzPoolDomain {
        contract: TOKEN.into_array(),
        chain_id: chain_id(),
        chain_uid: uid(),
    };
    let id = pqz_request_id(q).unwrap();
    verify_request_typed_data(&domain, PqzPoolVerifyClass::NoteIn, &id, q).unwrap()
}

/// Whether `sig` is the depositor's over the request `q` of its step 2.
pub(in crate::confidential::pqz_pool) fn signed_by_depositor(q: &Value, sig: &Value) -> bool {
    let digest = typed(q).digest().unwrap();
    let tag = scaas_ua::pqz_verify_request_purpose_tag();
    let m = scaas_ua::ua_message(KIND, &tag, &digest).unwrap();
    let k = wallet(OWNER).ua_key(KIND, 0, 0).unwrap().key_data();
    let sig = unhex(sig["signature"].as_str().unwrap()).unwrap();
    scaas_ua::verify::verify(KIND, &k, &m, &sig, false, false)
}

/// PQP-0091: the amount of an own hidden deposit is read from its step 1 by the depositor's PQZ key, and is unknown without it.
#[tokio::test(flavor = "multi_thread")]
async fn an_own_hidden_amount_is_read_from_its_step_one() {
    let mut w = world().await;
    let n = one(&w.scan().await).clone();
    let amount = PqzAnonAmount::Value {
        amount: AMOUNT.to_string(),
    };
    assert_eq!((n.value, n.state), (amount, PqzAnonNoteState::Pending));
    w.r.signer = None;
    let n = one(&w.notes().await).clone();
    assert_eq!(
        (n.value, n.state),
        (PqzAnonAmount::Unknown, PqzAnonNoteState::Pending)
    );
}

/// The control of every refusal: the job's five fields, signed by the depositor over the handed statement and proof, its times
/// within the signer's limits.
#[tokio::test(flavor = "multi_thread")]
async fn a_matching_handoff_is_signed() {
    let w = world().await;
    // a wallet that has not scanned the pool holds no deposit
    w.refused("before a scan", &handoff(), "HandoffMismatch")
        .await;
    w.scan().await;
    let (_, head) = {
        let (_, _, pool) = evm(&w.sdk, "local").unwrap();
        crate::op::head(&pool).await.unwrap()
    };
    let a = w.auth(&handoff()).await.unwrap();
    assert!(signs(&a, &handoff()), "{a:?}");
    assert_eq!(
        (a.verifier.as_str(), a.pqz_verifier_epoch, a.origin.as_str()),
        (hex(&VERIFIER).as_str(), 7, "job 41")
    );
    assert!(a.expires_at > head && a.expires_at <= head + 600);
    assert!(a.verdict_valid_until > a.expires_at && a.verdict_valid_until <= head + 900);
    // the fields signed are the fields returned
    let other = PqzAnonRequestAuth {
        expires_at: a.expires_at + 60,
        ..a
    };
    assert!(!signs(&other, &handoff()));
}

/// PQP-0104: a handoff that names another deposit, leaf, statement, hash, verifier or epoch gets no signature.
#[tokio::test(flavor = "multi_thread")]
async fn handoff_naming_another_thing_refused() {
    let w = world().await;
    w.scan().await;
    let h = handoff();
    assert_eq!(format!("{h:?}"), "PqzAnonHandoff");
    w.auth(&h).await.unwrap();
    let of = |edit: &dyn Fn(&mut PqzAnonHandoff)| {
        let mut h = handoff();
        edit(&mut h);
        h
    };
    let flip = |s: &str| {
        let mut b = unhex(s).unwrap();
        let last = b.len() - 1;
        b[last] ^= 1;
        hex(&b)
    };
    for (what, h) in [
        ("another deposit", of(&|h| h.deposit_no = 1)),
        ("another leaf", of(&|h| h.leaf = flip(&h.leaf))),
        ("a short leaf", of(&|h| h.leaf = "0x00".into())),
        ("another last block", of(&|h| h.valid_until_block += 1)),
        ("another statement", with_statement(&real().later)),
        (
            "another statement hash",
            of(&|h| h.statement_hash = flip(&h.statement_hash)),
        ),
        (
            "another proof hash",
            of(&|h| h.proof_hash = flip(&h.proof_hash)),
        ),
        ("another verifier", of(&|h| h.verifier = flip(&h.verifier))),
        ("another epoch", of(&|h| h.pqz_verifier_epoch = 6)),
        ("no hex", of(&|h| h.statement = "0xzz".into())),
    ] {
        w.refused(what, &h, "HandoffMismatch").await;
    }
    // completed on chain since: the deposit no longer waits for a step 2
    w.node.s.lock().unwrap().deposits[0].depositor = B256::repeat_byte(9);
    let sdk = sdk_on(crate::vault::MemoryStore::new(), &[&w.node.url]).await;
    let seed = words_in(&sdk, OWNER).await;
    let mut r = w.r.clone();
    r.seed.clone_from(&seed);
    r.signer = Some(KeyRef::Ua {
        seed,
        kind: KIND,
        account: 0,
        index: 0,
    });
    sdk.confidential().pqz_anon_scan(r.clone()).await.unwrap();
    let e = sdk.confidential().pqz_anon_request_review(r, h).await;
    assert_eq!(
        e.unwrap_err().code(),
        "HandoffMismatch",
        "another's deposit"
    );
}

/// PQP-0104: the proof is held to its relation's bound, then verified; its outcome is kept by what was checked.
#[tokio::test(flavor = "multi_thread")]
async fn a_handed_proof_that_fails_gets_no_signature_and_is_checked_once() {
    let w = world().await;
    w.scan().await;
    let proof = &real().done.proof;
    let mut junk = proof.clone();
    let at = junk.len() / 2;
    junk[at] ^= 1;
    w.refused("changed", &with_proof(&junk), "ProofNotValid")
        .await;
    w.refused("empty", &with_proof(&[]), "ProofNotValid").await;
    let max = max_proof(Entry::DepositComplete, &Modes::default()).unwrap();
    // its length first, before the bytes are read or hashed; at the bound its hash is what fails
    for (n, want) in [(max + 1, "ProofNotValid"), (max, "HandoffMismatch")] {
        let long = PqzAnonHandoff {
            proof_hash: handoff().proof_hash,
            ..with_proof(&vec![1; n])
        };
        w.refused("too long", &long, want).await;
    }
    // the same step 2 with another last block: its own statement, so the proof is verified over it and fails
    let later = PqzAnonHandoff {
        valid_until_block: UNTIL + 1,
        ..with_statement(&real().later)
    };
    w.refused("another statement of the deposit", &later, "ProofNotValid")
        .await;
    // the good one is not touched by any of it
    assert!(signs(&w.auth(&handoff()).await.unwrap(), &handoff()));

    // what was found is what a second handoff gets: a kept failure of the good proof refuses it unverified
    let failed = |p: &mut Proofs| {
        let r = real();
        let psid = token().pool_psid;
        let max = Some(usize::MAX);
        _ = p.check((&psid, NOTE_IN), &r.done.stmt, &r.done.proof, max, |_| {
            Err::<(), _>(SdkError::ProofNotValid)
        });
    };
    *w.sdk.handed.lock().unwrap() = Proofs::default();
    failed(&mut w.sdk.handed.lock().unwrap());
    w.refused("kept as failed", &handoff(), "ProofNotValid")
        .await;
}

/// PQP-0172: the terms of a step 2 handed to its depositor are those of the request it then signs, with who posts it; anything else than the
/// answer given back is refused with no use of the key, and neither call decapsulates.
// on one thread, whose signatures and decapsulations are counted
#[tokio::test(flavor = "current_thread")]
async fn a_handed_step_two_is_shown_before_it_is_signed() {
    let w = world().await;
    w.scan().await;
    let shelf = Shelf::over(w.store.clone(), None);
    configure(&w.sdk, &shelf);
    let act = async |h: &PqzAnonHandoff, act: Act<'_>| {
        let k = spend_handle(&w.sdk, &w.r)?;
        request_auth(&On::of(&w.sdk, &w.r, &k, Tier::Spend)?, h, act).await
    };
    let mut h = handoff();
    h.statement_hash = format!("0x{}", h.statement_hash[2..].to_uppercase());
    let (none, kept) = (used(), w.mem.items().clone());
    let r = act(&h, Act::Show).await.unwrap().shown().unwrap();
    assert_eq!(used(), none, "the review used a key");
    assert_eq!(*w.mem.items(), kept, "the review wrote");

    // the control: what was shown is what is signed, with the times shown
    let sign = async |h: &PqzAnonHandoff, r: &PqzAnonRequestReview| {
        act(h, Act::Sign(Some(r))).await?.signed()
    };
    let a = sign(&h, &r).await.unwrap();
    assert_eq!(used(), (none.0 + 1, none.1), "one signature");
    assert!(signs(&a, &h));
    let times = (r.expires_at, r.verdict_valid_until);
    assert_eq!(
        (a.expires_at, a.verdict_valid_until),
        times,
        "the times shown"
    );
    let terms = told(&r, &typed(&asked(&a, &h)));
    let own = json!({"class": "poolNoteIn", "entry": "mtxPoolDepositComplete", "chainId": chain_id(),
        "token": hex(TOKEN.as_slice()), "validUntilBlock": UNTIL, "linksRecipient": false});
    for (k, v) in own.as_object().unwrap() {
        assert_eq!(terms[k], *v, "{k}");
    }
    assert_eq!(terms["args"]["n"]["depositNo"], json!(h.deposit_no));
    let leaf = &terms["args"]["n"]["leaf"];
    let leaf = [&leaf["w0"], &leaf["w1"]].map(|w| w.as_str().unwrap()[2..].to_owned());
    assert_eq!(leaf.concat(), h.leaf[2..]);
    let line = super::super::learns::line(STEP_TWO, &Value::Null, &Value::Null, false).unwrap();
    let said = r.learns.strip_prefix(&line).unwrap();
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
    let mut case = h.clone();
    case.proof_hash = case.proof_hash.replace(['a', 'b', 'c'], "A");
    assert_eq!(code(sign(&case, &r).await), "HandoffMismatch");
    for (k, other) in changed(&r) {
        let e = code(sign(&h, &other).await);
        let times = k == "expires_at" || k == "verdict_valid_until";
        assert!(
            e == "HandoffMismatch" || times && e == "VerdictRefused",
            "signed over another review's {k}: {e}"
        );
    }
    let public = async |r: PqzAnonScanRequest, shown: &PqzAnonRequestReview| {
        let c = w.sdk.confidential();
        c.pqz_anon_request_auth(r, h.clone(), shown.clone()).await
    };
    let mut elsewhere = w.r.clone();
    elsewhere.token = format!("0x{}", "13".repeat(20));
    assert_ne!(code(public(elsewhere, &r).await), "Ok", "another token");
    epoch(&w, 8);
    assert_eq!(
        code(sign(&h, &r).await),
        "HandoffMismatch",
        "the verifier moved"
    );
    epoch(&w, 7);
    let was = w.node.c.lock().unwrap().timestamp;
    w.node.c.lock().unwrap().timestamp = r.expires_at;
    assert_eq!(
        code(sign(&h, &r).await),
        "VerdictRefused",
        "signed with times never shown"
    );
    w.node.c.lock().unwrap().timestamp = was;
    assert_eq!(used(), one, "a refusal used a key");
    assert!(sign(&h, &r).await.is_ok(), "the control again");
    assert!(
        shelf.put.lock().unwrap().is_empty(),
        "the verifier was asked"
    );

    let e = public(w.r.clone(), &forged(&w, &h)).await;
    assert_eq!(code(e), "HandoffMismatch", "signed with no review shown");

    // the recorder of decapsulations counts
    let own = wallet(OWNER);
    let k = own.ua_key(KIND, 0, 0).unwrap().kem_key(0).unwrap();
    let (ct, eph, _) = scaas_ua::wallet::kem_encaps(&k.kem_pk()).unwrap();
    k.decaps(&ct, &eph).unwrap();
    assert_eq!(used().1, one.1 + 1);
}

/// PQP-0172 point 3: the times shown are signed while they stand at the signer's own head, and no others are picked for them.
#[test]
fn the_times_shown_stand_or_are_refused() {
    let head = 1_800_000_000;
    let signer = |asks, valid| {
        vec![PqzAnonAskedSigner {
            ua: hex(&VERIFIER),
            request_max_secs: asks,
            valid_max_secs: valid,
        }]
    };
    let of = |(expires_at, verdict_valid_until), signers: &[_], head| {
        let r = PqzAnonRequestReview {
            terms: String::new(),
            learns: String::new(),
            expires_at,
            verdict_valid_until,
            handoff_hash: String::new(),
        };
        let t = Act::Sign(Some(&r)).times(signers, None, head, 60);
        t.map(|t| (t.expires_at, t.valid_until))
            .map_err(|e| e.code())
    };
    let (shown, wide) = ((head + 300, head + 600), signer(600, 900));
    let no = Err("VerdictRefused");
    assert_eq!(of(shown, &wide, head), Ok(shown), "the times shown");
    assert_eq!(of(shown, &wide, head + 299), Ok(shown), "the times shown");
    assert_eq!(of(shown, &wide, head + 300), no, "the times shown are past");
    let late = (head + 590, head + 600);
    assert_eq!(of(late, &wide, head + 480), Ok(late));
    assert_eq!(of(late, &wide, head + 481), no, "inside the margin");
    assert_eq!(of(shown, &signer(299, 900), head), no, "a request's limit");
    assert_eq!(of(shown, &signer(600, 599), head), no, "a verdict's limit");
    assert_eq!(of((head + 300, head + 601), &wide, head), no, "no minute");
}

/// PQP-0104: a proof that held is not verified again, whatever is sent again: every later renewal of it is signed by a wallet whose
/// verifier can no longer run, and every other check is still made; another proof, or one never verified, is not signed over.
#[tokio::test(flavor = "current_thread")]
async fn a_handed_proof_that_holds_is_verified_once() {
    use scaas_ua::facade::pqz_pool::{vectors_pqz_pool_verifier as fault, PqzPoolVerifierFault};
    let w = world().await;
    w.scan().await;
    let h = handoff();
    // on this thread, whose verifications the fault is of
    let ask = async |h: &PqzAnonHandoff| {
        let k = spend_handle(&w.sdk, &w.r)?;
        let on = On::of(&w.sdk, &w.r, &k, Tier::Spend)?;
        request_auth(&on, h, Act::Sign(None)).await?.signed()
    };
    let refused = async |what: &str, h: &PqzAnonHandoff, e: &str| {
        assert_eq!(ask(h).await.unwrap_err().code(), e, "{what}");
    };
    fault(Some(PqzPoolVerifierFault::Verify));
    refused("never verified", &h, "InternalFault").await;
    fault(None);
    let first = ask(&h).await.unwrap();
    fault(Some(PqzPoolVerifierFault::Verify));
    for until in [None, Some(first.verdict_valid_until)] {
        let again = PqzAnonHandoff {
            verdict_valid_until: until,
            ..handoff()
        };
        assert!(signs(&ask(&again).await.unwrap(), &again), "{until:?}");
    }
    let later = PqzAnonHandoff {
        valid_until_block: UNTIL + 1,
        ..with_statement(&real().later)
    };
    refused("another last block", &later, "InternalFault").await;
    let leaf = PqzAnonHandoff {
        valid_until_block: UNTIL + 1,
        ..handoff()
    };
    refused("a held proof of another", &leaf, "HandoffMismatch").await;
    fault(None);
}

/// R9-1: a handed `verdictValidUntil` still within every signer's limits is kept; one outside them is not.
#[test]
fn a_handed_valid_until_is_kept_within_the_limits() {
    let signer = |request_max_secs, valid_max_secs| PqzAnonAskedSigner {
        ua: hex(&VERIFIER),
        request_max_secs,
        valid_max_secs,
    };
    let (head, margin) = (60_000, 30);
    let of = |s: &[PqzAnonAskedSigner], last| within(s, last, head, margin, |n| n - 1);
    let two = [signer(600, 1_200), signer(300, 900)];
    let t = of(&two, None).unwrap();
    assert_eq!((t.expires_at, t.valid_until), (60_300, 60_900));
    let kept = |v| of(&two, Some(v)).unwrap();
    assert_eq!(
        (kept(60_600).expires_at, kept(60_600).valid_until),
        (60_300, 60_600)
    );
    // sooner than the request's own end: that comes down with it
    assert_eq!(
        (kept(60_120).expires_at, kept(60_120).valid_until),
        (60_120, 60_120)
    );
    for (what, v) in [
        ("past the shortest limit", 60_960),
        ("inside the margin", 60_060),
        ("no whole minute", 60_601),
        ("over", 59_940),
    ] {
        assert_eq!(kept(v).valid_until, 60_900, "{what}");
    }
    // no signer named, or limits past VS-0004's: its own
    let t = of(&[], Some(head + 3_660)).unwrap();
    assert_eq!((t.expires_at, t.valid_until), (60_600, 61_200));
    let t = of(&[signer(1 << 40, 1 << 40)], Some(head + 3_660)).unwrap();
    assert_eq!(t.valid_until, 61_200);
    assert_eq!(
        of(&[signer(600, 0)], None).unwrap_err().code(),
        "VerdictRefused"
    );
}

/// PQP-0116: no view handle authorizes a request, and no request is signed without the depositor's key.
#[tokio::test(flavor = "multi_thread")]
async fn only_the_depositors_signer_authorizes() {
    let w = world().await;
    w.scan().await;
    let h = spend_handle(&w.sdk, &w.r).unwrap();
    let mut on = On::of(&w.sdk, &w.r, &h, Tier::Spend).unwrap();
    let ok = request_auth(&on, &handoff(), Act::Sign(None)).await;
    ok.unwrap().signed().unwrap();
    on.who.tier = Tier::Full;
    for act in [Act::Show, Act::Sign(None)] {
        let e = request_auth(&on, &handoff(), act).await.err().unwrap();
        assert_eq!(e.code(), "AnonTierRefused");
    }
    let r = PqzAnonScanRequest {
        signer: None,
        ..w.r.clone()
    };
    let c = w.sdk.confidential();
    let e = c.pqz_anon_request_review(r.clone(), handoff()).await;
    assert_eq!(e.unwrap_err().code(), "Argument");
    let shown = c.pqz_anon_request_review(w.r.clone(), handoff()).await;
    let e = c.pqz_anon_request_auth(r, handoff(), shown.unwrap()).await;
    assert_eq!(e.unwrap_err().code(), "Argument");
}
