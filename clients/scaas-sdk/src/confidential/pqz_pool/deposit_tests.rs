// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ anonymity L4 Tasks 27 to 29's rules; the public deposit and the ASP root through `scaas-ua`. UNAUDITED.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
use super::super::fixture::{row, token, vectors, wallet, SET, TOKEN};
use super::*;

#[path = "../../../tests/common/fake_http.rs"]
mod fake_http;

use scaas_rpc::node::{PqzPoolFeeMin, PqzPoolToken};
use scaas_ua::wallet::UaKey;

fn code<T>(r: Result<T, SdkError>) -> &'static str {
    r.err().map_or("ok", |e| e.code())
}
fn says(entries: &[&str]) -> Announced {
    let t = PqzPoolToken {
        token: String::new(),
        design: "pqz".into(),
        relayers: vec![],
        fee_min: PqzPoolFeeMin::default(),
        release_margin_blocks: 0,
        fee0_entries: entries.iter().map(|e| (*e).to_owned()).collect(),
    };
    ("a".into(), [0; 32], t)
}

#[test]
fn a_step_two_has_a_path_before_step_one() {
    let go = |said: &[Announced], submitter, payer: Option<&Result<(), SdkError>>| {
        paths(
            Class::StepTwo,
            STEP_TWO,
            &Ways {
                said,
                submitter,
                payer,
            },
        )
    };
    let (ok, over) = (Ok(()), Err(SdkError::GasAboveTxCap));
    let lists = [says(&[]), says(&["mtxPoolRagequit", STEP_TWO])];
    assert_eq!(go(&lists, false, None).unwrap(), [Path::Gateway]);
    assert_eq!(go(&[], true, None).unwrap(), [Path::Submitter]);
    assert_eq!(go(&[], false, Some(&ok)).unwrap(), [Path::SelfRelay]);
    // a gateway that lists another entry, a payer over a cap: each is no path
    let other = [says(&["mtxPoolRagequit"])];
    assert_eq!(code(go(&other, false, Some(&over))), "SubmitPathNone");
    assert_eq!(code(go(&[], false, None)), "SubmitPathNone");
    // a registry write has a payer or nothing
    let w = Ways {
        said: &[says(&["setPaymentKemKey"])],
        submitter: true,
        payer: None,
    };
    let kem = paths(Class::KemVersion, "setPaymentKemKey", &w);
    assert_eq!(code(kem), "SubmitPathNone");
}

#[test]
fn the_deposit_number_is_the_one_of_the_built_commitment_and_salt() {
    let r = |no, c: u8, s: u8| OwnRecord {
        no,
        commitment: vec![c; 64],
        salt: [s; 16],
    };
    assert_eq!(format!("{:?}", r(4, 1, 1)), "OwnRecord");
    // two wallets of one UA in one block
    let own = [r(4, 1, 1), r(5, 2, 2), r(6, 1, 3)];
    assert_eq!(deposit_no(&own, &vec![1; 64], &[1; 16]), Some(4));
    assert_eq!(deposit_no(&own, &vec![1; 64], &[2; 16]), None);
    assert_eq!(deposit_no(&own, &vec![2; 64], &[1; 16]), None);
}

#[test]
fn the_kept_hash_tells_a_changed_delivery() {
    let d = |ct: &str, note: &str| json!({"kemScheme": 1, "kemCt": ct, "sealedNote": note, "creatorMemo": "0x"});
    let own = delivery_hash(&d("0x0102", "0x0304")).unwrap().unwrap();
    assert_eq!(own, scaas_ua::keccak256(&[1, 2, 3, 4]));
    for (ct, note) in [("0x0103", "0x0304"), ("0x0102", "0x0305")] {
        assert_ne!(delivery_hash(&d(ct, note)).unwrap(), Some(own));
    }
    assert_eq!(delivery_hash(&d("0x", "0x")).unwrap(), None);
}

#[test]
fn a_step_two_is_proved_again_only_when_it_must() {
    let p = Pending {
        proved: true,
        until: 50,
        block: 50,
        moved: false,
        offchain: true,
        verdict_holds: true,
        at: At::Nowhere,
        reason: None,
    };
    assert_eq!(step_two(&p), Do::Send);
    let lapsed = Pending {
        verdict_holds: false,
        ..p
    };
    assert_eq!(step_two(&lapsed), Do::AskAndSend);
    let precompile = Pending {
        offchain: false,
        ..lapsed
    };
    assert_eq!(step_two(&precompile), Do::Send);
    for again in [
        Pending { proved: false, ..p },
        Pending { block: 51, ..p },
        Pending { moved: true, ..p },
    ] {
        assert_eq!(step_two(&again), Do::Prove, "{again:?}");
    }
    let held = |at, reason| {
        step_two(&Pending {
            at,
            reason,
            ..lapsed
        })
    };
    let auth = Some(REQUEST_AUTH);
    assert_eq!(held(At::Submitter, auth), Do::RenewAtSubmitter);
    assert_eq!(held(At::Door, auth), Do::RenewAtDoor);
    // another reason, or none: the job holds it, nothing is posted
    assert_eq!(held(At::Door, Some("POOL_ROOT_STALE")), Do::Wait);
    assert_eq!(held(At::Submitter, None), Do::Wait);
}

/// A gateway that answers `status` of any job and queues any post; the client and the bodies posted.
async fn gateway(status: Value) -> (NodeClient, fake_http::Seen) {
    let (url, seen) =
        fake_http::serve(std::sync::Arc::new(move |m: &str, path: &str, _: &[u8]| {
            let answer = match (m, status.is_null()) {
                ("POST", _) => (200, json!({"status": "queued"})),
                (_, true) => (404, json!({"error": "NOT_FOUND"})),
                _ => {
                    let mut s = status.clone();
                    s["intent_id"] = path.rsplit('/').next().unwrap().into();
                    (200, s)
                }
            };
            (answer.0, answer.1.to_string().into_bytes())
        }))
        .await;
    let list = scaas_rpc::NodeList::from_urls(&[url]).unwrap();
    (NodeClient::new(list).unwrap(), seen)
}

/// PQP-0130 against the fake gateway: the same entry again with its verdict alone changed, and in no other state of a live job.
#[tokio::test]
async fn a_step_two_at_a_door_is_renewed_there_alone() {
    let id = hex(&[4; 32]);
    let token = hex(&TOKEN);
    let args =
        json!({"n": {"depositNo": 7}, "proof": "0x0102", "pqzVerdict": {"validUntil": "0x1"}});
    let op = job(STEP_TWO, &token, args);
    assert_eq!(op["contract"], "pqz");
    let fresh = json!({"validUntil": "0x2"});
    let run = async |status: Value, p: Pending<'static>| {
        let (c, seen) = gateway(status).await;
        let mut asked = 0;
        let verdict = async || {
            asked += 1;
            Ok(fresh.clone())
        };
        let (what, sent) = at_door(&c, 0, 1, (&op, &id), &p, verdict).await.unwrap();
        let mut posts = seen.lock().unwrap().clone();
        posts.retain(|(m, _, _)| m == "POST");
        assert_eq!(posts.len(), usize::from(sent.is_some()));
        let body = posts.pop().map(|(_, path, b)| {
            assert_eq!(path, "/v1/op");
            serde_json::from_str::<Value>(&b).unwrap()
        });
        (what, asked, body)
    };
    let p = Pending {
        proved: true,
        until: 50,
        block: 50,
        moved: false,
        offchain: true,
        verdict_holds: false,
        // what the caller last knew is no input: the gateway is asked
        at: At::Submitter,
        reason: None,
    };
    let waits = json!({"state": "queued", "reason": REQUEST_AUTH});
    let (what, asked, body) = run(waits.clone(), p).await;
    assert_eq!((what, asked), (Do::RenewAtDoor, 1));
    let mut body = body.unwrap();
    assert_eq!(body["intent_id"], json!(id));
    assert_eq!(body["op"]["args"]["pqzVerdict"], fresh);
    body["op"]["args"]["pqzVerdict"] = op["args"]["pqzVerdict"].clone();
    assert_eq!(body["op"], op);
    // a live job in any other state
    for s in [
        json!({"state": "queued"}),
        json!({"state": "queued", "reason": "POOL_INPUT_STALE"}),
        json!({"state": "broadcast", "reason": REQUEST_AUTH}),
    ] {
        assert_eq!(run(s.clone(), p).await, (Do::Wait, 0, None), "{s}");
    }
    // a dead job, or none, ends no credit: the kept proof goes again, with a verdict that holds
    let holds = Pending {
        verdict_holds: true,
        ..p
    };
    for s in [
        json!({"state": "dead", "reason": "expired before submit"}),
        Value::Null,
    ] {
        let (what, asked, body) = run(s.clone(), holds).await;
        assert_eq!((what, asked), (Do::Send, 0), "{s}");
        assert_eq!(body.unwrap()["op"], op);
        assert_eq!(run(s, p).await.0, Do::AskAndSend);
    }
    // its struct expired: a new proof, nothing posted
    let late = Pending { block: 51, ..p };
    assert_eq!(run(waits.clone(), late).await, (Do::Prove, 0, None));
    // no verdict: nothing posted
    let (c, seen) = gateway(waits).await;
    let none = async || Err(SdkError::VerdictRefused);
    let got = at_door(&c, 0, 1, (&op, &id), &p, none).await;
    assert_eq!(code(got), "VerdictRefused");
    assert!(seen.lock().unwrap().iter().all(|(m, _, _)| m == "GET"));
}

struct Scene {
    h: Handle,
    key: UaKey,
    at: Slot,
}
fn scene() -> Scene {
    let w = wallet("pq_kat");
    let key = w.ua_key(0x0131, 0, 0).unwrap();
    let ua = scaas_ua::derive_ua(0x0131, &key.key_data(), false).unwrap();
    Scene {
        h: Handle::Spend(w.pqz_pool_spend(ua).unwrap()),
        key,
        at: Slot {
            ua,
            batch: U256::ZERO,
            nonce: U256::from(9),
            until: 900,
        },
    }
}

#[test]
fn a_public_deposit_is_signed_as_shown() {
    let (s, t) = (scene(), token());
    let all = vectors(&format!("pqz-pool/{SET}/requests.json"));
    let r = row(&all["requests"], "genuine/note-only")["fields"].clone();
    for (request, creator) in [(None, false), (Some(&r), false), (Some(&r), true)] {
        let p = Public {
            token: &t,
            chain_id: 1,
            modes: Modes {
                creator,
                named_asp: !creator,
                reads_agreed: true,
            },
            denomination: 1_000_000,
            request,
            at: s.at,
        };
        let shown = p.shown().unwrap();
        let d = public(&s.h, Tier::Spend, Some(&s.key), &p, &shown).unwrap();
        // β = 1 exactly for another owner's note under `CREATOR`
        assert_eq!(d.message["passed"], u8::from(request.is_some() && creator));
        assert_eq!(d.delivery.is_some(), request.is_some());
        let Ends::PublicDeposit {
            depositor, nonce, ..
        } = d.ends
        else {
            panic!("a public deposit's")
        };
        assert_eq!((depositor, nonce), (s.at.ua, s.at.nonce.to_be_bytes()));
        let mut other = shown.clone();
        other["denomination"] = 1.into();
        let got = public(&s.h, Tier::Spend, Some(&s.key), &p, &other);
        assert_eq!(code(got), "PolicyRefused");
        let view = public(&s.h, Tier::Full, Some(&s.key), &p, &shown);
        assert_eq!(code(view), "AnonTierRefused");
    }
    // the request of another token, and one whose key is not the one it names
    for (k, v, want) in [
        ("token", hex(&[9; 20]), "AnonRequestForeign"),
        ("kemPkHash", hex(&[9; 32]), "KemHashMismatch"),
    ] {
        let mut x = r.clone();
        x[k] = v.into();
        assert_eq!(code(payee(&t, &x, false)), want);
    }
}

#[test]
fn a_deposit_for_another_owner_warns_by_its_modes() {
    let m = |creator, named_asp| Modes {
        creator,
        named_asp,
        reads_agreed: true,
    };
    assert!(lines(&m(false, true), false, false).is_empty());
    assert_eq!(
        lines(&m(true, true), true, true),
        ["step2Unsigned", "revocable"]
    );
    assert_eq!(lines(&m(false, false), true, false), ["noLoneRagequit"]);
    let lock = ["noLoneRagequit", "associationLock"];
    assert_eq!(lines(&m(false, true), true, false), lock);
}

#[test]
fn an_asp_root_goes_to_the_token_confirmed() {
    let (s, t) = (scene(), token());
    let other = Token {
        pool: (t.pool.0, [0x12; 20]),
        ..t.clone()
    };
    let root = [vec![0; 31], vec![1], vec![0; 32]].concat();
    let post = |t| AspPost {
        token: t,
        chain_id: 1,
        root: &root,
        at: s.at,
        seq: 41,
    };
    let (a, b) = (post(&t), post(&other));
    let x = signature("poolSignAspRoot", &s.key, &a.body(&a.shown()).unwrap()).unwrap();
    let y = signature("poolSignAspRoot", &s.key, &b.body(&b.shown()).unwrap()).unwrap();
    assert_eq!(a.message().unwrap()["token"], hex(&TOKEN));
    assert_eq!(b.message().unwrap()["token"], hex(&[0x12; 20]));
    assert_ne!(x, y);
    assert_eq!(a.next().unwrap(), 42);
    assert!(matches!(a.ends(), Ends::AspRoot { seq: 41, .. }));
    // the display of the one, the post of the other
    assert_eq!(
        code(signature(
            "poolSignAspRoot",
            &s.key,
            &b.body(&a.shown()).unwrap()
        )),
        "PolicyRefused"
    );
}
