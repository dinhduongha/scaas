// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Task 12: an `msig` verifier's member answers a request with its own part (VS-0050, VS-0051, VS-0055), and signs nothing else.
#![recursion_limit = "256"]

mod common;
#[path = "common/lean.rs"]
mod lean;
#[path = "common/world.rs"]
mod world;

use lean::*;
use scaas_pqz_verifier::lean::{row_limit, Encoding, SIG_MAX_LEAST};
use scaas_pqz_verifier::mailbox::Store;
use scaas_pqz_verifier::msig::{member_auth_digest, member_digest, purpose_member};
use scaas_pqz_verifier::registry_domain;
use scaas_rpc::verify::{listed, results, PqzOutcome, VerifyStore};
use scaas_rpc::verify_store::{Memory, StoreLimits};
use serde_json::{json, Value};
use world::*;

/// The `msig` the tests' token names.
const MSIG: B256 = B256::repeat_byte(0x5e);
const GEN_1: Address = Address::repeat_byte(0x61);

fn config(index: u16, more: &str) -> String {
    format!(
        "{}\n[msig]\nua = \"{MSIG}\"\nindex = {index}\n{more}\n",
        *CONFIG
    )
}

/// The payment to `to`, asked of the `msig`, over a chain where `B` and `C` hold one key, proven for neither.
fn payment(to: B256) -> (Value, World) {
    let (st, proof) = vector("TRANSFER", None);
    let mut w = world(&st, &[A, B, AUD]);
    w.verifier = MSIG;
    let k = w.keys[&(B, 0)].clone();
    w.keys.insert((C, 0), k);
    let mut q = asking_op(&single(A, 0, to), &st, &proof);
    q["verifier"] = json!(MSIG);
    (q, w)
}

fn member(i: u16) -> VerdictKey {
    VerdictKey::from_secret(zeroize::Zeroizing::new(vec![i as u8 + 1; 32])).unwrap()
}

/// The endpoint of the member `i`, with a record store of its own.
fn endpoint(i: u16) -> Lean {
    let dir = Arc::new(Dir::new());
    Lean::at(
        &dir,
        payment(B).1,
        all_valid(),
        &config(i, ""),
        member(i),
        |s| s,
    )
}

async fn part(l: &Lean, q: &Value) -> Result<(u64, Vec<u8>), String> {
    let v = result(&l.run(q).await?)?;
    assert!(
        v["pqzVerdictSig"].is_null(),
        "a part and no verdict signature"
    );
    let (got, want) = (&v["pqzVerdict"], verdict_of(q));
    assert_eq!(got["statementHash"], json!(want.statementHash));
    assert_eq!(uint(&got["validUntil"]), want.validUntil);
    assert_eq!(v["part"]["members"], json!([]));
    Ok((uint(&v["part"]["index"]), bytes(&v["part"]["sig"])))
}

/// What the `msig`'s members sign for `q`.
fn md(q: &Value) -> B256 {
    let digest = verdict_digest(&verdict_of(q), CHAIN_UID);
    member_digest(MSIG, purpose_pqz_verdict(), digest)
}

/// Whose native signature of `md` `sig` is, in the domain `registry`.
fn signed_by(sig: &[u8], md: B256, registry: &Eip712Domain, who: B256) -> bool {
    let digest = member_auth_digest(registry, who, md);
    let by = Signature::from_raw(sig)
        .unwrap()
        .recover_address_from_prehash(&digest);
    by.is_ok_and(|a| a.into_word() == who)
}

fn pinned() -> Eip712Domain {
    registry_domain(1, CHAIN_ID, REGISTRY, CHAIN_UID)
}

// ------------------------------------------------------------------ what a member signs

/// The generated row of an `msig` with a native member: the registry's message, member digest and that member's own signature.
#[test]
fn member_part_digest_equals_the_registrys_member_digest() {
    let v = common::vectors("typed/typed_ops.json");
    let row = &v["ops"]["AuditorConsent"]["domains"]["zether"]["consent"]["msig"];
    let purpose = keccak256("scaas.ua.purpose.auditor-consent.v1");
    let md = member_digest(word(&row["ua"]), purpose, word(&row["digest"]));
    assert_eq!(md, word(&row["memberDigest"]));

    let a = &common::vectors("ua/structures.json")["contexts"]["A"];
    let registry = a["registry"].as_str().unwrap().parse().unwrap();
    let domain = registry_domain(1, uint(&a["chainId"]), registry, word(&a["chainUid"]));
    let native = &row["members"][0];
    assert_eq!(native["kind"], 1);
    let sig = bytes(&row["uaSig"]["members"][0]["sig"]);
    assert!(signed_by(&sig, md, &domain, word(&native["id"])));
}

#[tokio::test]
async fn member_answers_with_its_part_and_index() {
    let q = payment(B).0;
    for i in [0, 3] {
        let (index, sig) = part(&endpoint(i), &q).await.unwrap();
        assert_eq!(index, u64::from(i));
        assert!(signed_by(&sig, md(&q), &pinned(), member(i).ua()));
    }
}

#[tokio::test]
async fn part_signed_under_another_purpose_is_another_digest() {
    let q = payment(B).0;
    let digest = verdict_digest(&verdict_of(&q), CHAIN_UID);
    let (_, sig) = part(&endpoint(0), &q).await.unwrap();
    let (who, domain) = (member(0).ua(), pinned());
    assert!(signed_by(&sig, md(&q), &domain, who));
    // the msig's message under another purpose, and the verdict's digest itself
    let other = member_digest(MSIG, purpose_member(), digest);
    assert!(!signed_by(&sig, other, &domain, who) && !signed_by(&sig, digest, &domain, who));
    // the member's own verdict, which would serve a token that names the member alone
    let own = ua_auth_digest_at(registry_separator(), who, purpose_pqz_verdict(), md(&q));
    let by = Signature::from_raw(&sig)
        .unwrap()
        .recover_address_from_prehash(&own);
    assert_ne!(by.unwrap().into_word(), who);
}

/// CTR-UA-0060: the registry that holds the `msig` checks its members, in its own domain.
#[tokio::test]
async fn generation_1_msig_through_generation_2_signs_in_generation_1s_domain() {
    let (q, w) = payment(B);
    let w = World {
        pins: (2, CHAIN_UID),
        ..w
    };
    let held = format!("registry = \"{GEN_1}\"\nregistry_generation = 1");
    let config = config(0, &held).replacen("registry_generation = 1", "registry_generation = 2", 1);
    let l = Lean::at(
        &Arc::new(Dir::new()),
        w,
        all_valid(),
        &config,
        member(0),
        |s| s,
    );
    let (_, sig) = part(&l, &q).await.unwrap();
    let (md, who) = (md(&q), member(0).ua());
    assert!(signed_by(
        &sig,
        md,
        &registry_domain(1, CHAIN_ID, GEN_1, CHAIN_UID),
        who
    ));
    assert!(!signed_by(
        &sig,
        md,
        &registry_domain(2, CHAIN_ID, REGISTRY, CHAIN_UID),
        who
    ));
}

/// The production kind (VS-0014) as the registry checks a derived member: its kind's message under `member`.
#[tokio::test]
async fn mldsa65_members_part_verifies_under_the_registrys_rule() {
    let (q, w) = payment(B);
    let key = || PqVerdictKey::from_secret(MLDSA65, zeroize::Zeroizing::new(vec![7; 32])).unwrap();
    let pk = key().key_data();
    let l = Lean::at(
        &Arc::new(Dir::new()),
        w,
        all_valid(),
        &config(2, ""),
        key(),
        |s| s,
    );
    let (index, sig) = part(&l, &q).await.unwrap();
    let ok = |purpose: B256| {
        let m = scaas_ua::ua_message(MLDSA65, &purpose.0, &md(&q).0).unwrap();
        scaas_ua::verify::verify(MLDSA65, &pk, &m, &sig, false, false)
    };
    assert_eq!((index, sig.len()), (2, 3_309));
    assert!(ok(purpose_member()) && !ok(purpose_pqz_verdict()));
}

/// The post-quantum key signs for two purposes, and neither signature stands for the other: not over the digests the two really have,
/// nor over one digest, where the purpose alone tells them apart.
#[test]
fn mldsa65_member_part_is_no_verdict_and_a_verdict_no_member_part() {
    let key = PqVerdictKey::from_secret(MLDSA65, zeroize::Zeroizing::new(vec![7; 32])).unwrap();
    let pk = key.key_data();
    let q = payment(B).0;
    let (own, md) = (verdict_digest(&verdict_of(&q), CHAIN_UID), md(&q));
    for (verdict, part) in [(own, md), (md, md), (own, own)] {
        let as_verdict = key.sign_verdict(&pinned(), verdict).unwrap().signature;
        let as_member = key.sign_member(&pinned(), part).unwrap();
        // as the registry checks a derived kind
        let ok = |purpose: B256, digest: B256, sig: &[u8]| {
            let m = scaas_ua::ua_message(MLDSA65, &purpose.0, &digest.0).unwrap();
            scaas_ua::verify::verify(MLDSA65, &pk, &m, sig, false, false)
        };
        assert!(ok(purpose_pqz_verdict(), verdict, &as_verdict));
        assert!(ok(purpose_member(), part, &as_member));
        assert!(!ok(purpose_pqz_verdict(), verdict, &as_member));
        assert!(!ok(purpose_member(), part, &as_verdict));
    }
}

// ------------------------------------------------------------------ whom a member serves

#[tokio::test]
async fn not_a_member_is_not_this_verifier() {
    let (q, w) = payment(B);
    let alone = Lean::new(w, all_valid(), &CONFIG);
    assert_eq!(alone.ask(&q).await, Err("NOT_THIS_VERIFIER"));
    let mut other = q.clone();
    other["verifier"] = json!(B256::repeat_byte(0x5f));
    let l = endpoint(0);
    assert_eq!(l.ask(&other).await, Err("NOT_THIS_VERIFIER"));
    // nor another member's own requests
    other["verifier"] = json!(member(1).ua());
    assert_eq!(l.ask(&other).await, Err("NOT_THIS_VERIFIER"));
    assert_eq!((alone.asked(), l.asked()), (0, 0));
}

/// A member still serves the tokens that name it alone, each request with its own verdict.
#[tokio::test]
async fn member_is_its_own_verifier_too() {
    let (mut q, w) = payment(B);
    let w = World {
        verifier: signer().ua(),
        ..w
    };
    let l = Lean::at(
        &Arc::new(Dir::new()),
        w,
        all_valid(),
        &config(0, ""),
        signer(),
        |s| s,
    );
    part(&l, &q).await.unwrap();
    q["verifier"] = json!(signer().ua());
    l.answer(&q).await.unwrap();
}

#[tokio::test]
async fn record_is_per_request_and_member() {
    let q = payment(B).0;
    let id = decoded(&q).unwrap().id;
    let members = [endpoint(0), endpoint(1)];
    let mut sigs = vec![];
    for (i, l) in members.iter().enumerate() {
        sigs.push(part(l, &q).await.unwrap());
        let v: Value = serde_json::from_slice(&l.left(&q).await.unwrap().result.unwrap()).unwrap();
        let writer = member(i as u16).ua();
        assert_eq!(
            (&v["requestId"], &v["writer"]),
            (&json!(id), &json!(writer))
        );
        // the same request again is that member's record
        assert_eq!(part(l, &q).await.unwrap(), sigs[i]);
    }
    assert_ne!(sigs[0], sigs[1]);
}

/// VS-0080: a key the chain does not index, asked for two UAs of two quorums of a 3-of-5: the member in both keeps the second
/// below three parts.
#[tokio::test]
async fn three_of_five_two_quorums_share_a_member_second_ua_below_three_parts() {
    for (first, second) in [(B, C), (C, B)] {
        let members: Vec<_> = (0..5).map(endpoint).collect();
        let (q, other) = (payment(first).0, payment(second).0);
        for l in &members[..3] {
            part(l, &q).await.unwrap();
        }
        let mut parts = vec![];
        for l in &members[2..] {
            parts.push(part(l, &other).await.map(|p| p.0));
        }
        assert_eq!(
            parts,
            [Err("KEY_OWNED_ELSEWHERE".to_string()), Ok(3), Ok(4)]
        );
    }
}

// ------------------------------------------------------------------ through a mailbox

/// VS-0055 and VS-0036: one row serves every member, each publishing under its own name, and stays until it expires:
/// in a store that lets a member delete it too, so the member itself must not ask.
#[tokio::test]
async fn msig_row_read_by_two_members_row_stays_both_parts_published() {
    let q = payment(B).0;
    let limits = || StoreLimits {
        request_json: row_limit(Encoding::Json, SIG_MAX_LEAST),
        request_abi: row_limit(Encoding::Abi, SIG_MAX_LEAST),
        request_max_secs: 600,
        clock: Arc::new(|| NOW),
    };
    let row = json!({"v": 1, "verifier": MSIG, "expiresAt": q["expiresAt"], "request": q});
    let row = row.to_string();
    let id = decoded(&q).unwrap().id;
    for (open, store) in [
        (true, Memory::new(limits())),
        (false, Memory::with_credentials(limits())),
    ] {
        let put = store.put_request(row.as_bytes(), Encoding::Json);
        put.await.unwrap();
        for i in [1, 4] {
            let ua = member(i).ua();
            let at = Arc::new(if open {
                store.clone()
            } else {
                store.signer(ua.0)
            });
            let name = "shared".to_string();
            let l = Lean::at(
                &Arc::new(Dir::new()),
                payment(B).1,
                all_valid(),
                &config(i, ""),
                member(i),
                |s| s.with_stores(vec![Store { name, at }]),
            );
            l.svc.pass(&l.svc.stores()[0]).await.unwrap();
            l.svc.publish().await.unwrap();
            let asked = l.asked();
            l.svc.pass(&l.svc.stores()[0]).await.unwrap();
            assert_eq!(l.asked(), asked, "the row is marked");
            assert_eq!(listed(&store, &MSIG.0, 9).await.unwrap().len(), 1);
            let found = results(&store, &ua.0, &id.0, 9).await.unwrap();
            let [r] = &found[..] else { panic!("{found:?}") };
            let PqzOutcome::Part { index, sig, .. } = &r.outcome else {
                panic!("{r:?}")
            };
            assert_eq!((*index, r.writer), (i, ua.0));
            assert!(signed_by(sig, md(&q), &pinned(), ua));
        }
    }
}

/// A row of the `msig` stays for its other members, so the rows this member has answered hold no place of the listing either.
#[tokio::test]
async fn list_max_answered_rows_of_the_msig_then_a_valid_one_answered() {
    let q = payment(B).0;
    let store = Memory::with_credentials(StoreLimits {
        request_json: row_limit(Encoding::Json, SIG_MAX_LEAST),
        request_abi: row_limit(Encoding::Abi, SIG_MAX_LEAST),
        request_max_secs: 600,
        clock: Arc::new(|| NOW),
    });
    let early = json!((NOW + 60).to_string());
    let junk = |salt: u8| json!({"v": 1, "verifier": MSIG, "expiresAt": early, "request": salt});
    let row = json!({"v": 1, "verifier": MSIG, "expiresAt": q["expiresAt"], "request": q});
    for r in [junk(0), junk(1), row] {
        let r = r.to_string();
        let put = store.put_request(r.as_bytes(), Encoding::Json);
        put.await.unwrap();
    }
    let ua = member(1).ua();
    let config = config(1, "").replace("list_max = 100", "list_max = 2");
    let dir = Arc::new(Dir::new());
    // the second signer is the first started again: what it has answered stands in its records
    for _ in 0..2 {
        let at = Arc::new(store.signer(ua.0));
        let name = "shared".to_string();
        let l = Lean::at(&dir, payment(B).1, all_valid(), &config, member(1), |s| {
            s.with_stores(vec![Store { name, at }])
        });
        l.svc.pass(&l.svc.stores()[0]).await.unwrap();
        l.svc.pass(&l.svc.stores()[0]).await.unwrap();
        l.svc.publish().await.unwrap();
        assert_eq!(listed(&store, &MSIG.0, 9).await.unwrap().len(), 3);
    }
    let id = decoded(&q).unwrap().id;
    let found = results(&store, &ua.0, &id.0, 9).await.unwrap();
    assert!(matches!(found[..], [ref r] if matches!(r.outcome, PqzOutcome::Part { .. })));
}

// ------------------------------------------------------------------ the configuration

#[test]
fn config_of_a_member() {
    let ok = |more: &str| Config::parse(&config(15, more)).is_ok();
    assert!(Config::parse(&CONFIG).unwrap().msig.is_none());
    assert!(ok("") && ok(&format!("registry = \"{GEN_1}\"\nregistry_generation = 1")));
    // the holder by its address and its generation, or not at all
    assert!(!ok("registry_generation = 1") && !ok(&format!("registry = \"{GEN_1}\"")));
    assert!(Config::parse(&config(16, "")).is_err());
    let zero = config(0, "").replace(&MSIG.to_string(), &B256::ZERO.to_string());
    assert!(Config::parse(&zero).is_err());
    assert!(Config::parse(&config(0, "threshold = 2")).is_err());
}
