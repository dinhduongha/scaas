// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Task 22: what a signer keeps by default (VS-0027): which request leaves which item, what an item holds and what it does not, the
//! bounds, the switches; and that no record, claim or verdict depends on any of it.
#![recursion_limit = "256"]

mod common;
#[path = "common/lean.rs"]
mod lean;
#[cfg(not(feature = "set-n2816-kmax65536"))] // no pool at this set
#[path = "common/pool.rs"]
mod pool;
#[path = "common/world.rs"]
mod world;

use lean::*;
use pqz_ffi::stmt::{self, Form};
use pqz_ffi::INVALID;
use scaas_pqz_verifier::lean::ENTRIES;
use world::*;

#[cfg(not(feature = "set-n2816-kmax65536"))]
use pool::POOL as SERVED;
#[cfg(feature = "set-n2816-kmax65536")]
use world::CONFIG as SERVED;

const DISCLOSE: &str = "verifyTransferAmount";

/// The configuration with the settings `more`.
fn with(more: &str) -> String {
    SERVED.replace("[releases]", &format!("{more}\n[releases]"))
}

/// A request of `entry` that gets its verdict where every proof is valid, on its chain.
fn case(entry: &str) -> (Value, World) {
    let named = |mut op: Value| {
        op["entry"] = json!(entry);
        op
    };
    match entry {
        "mtxConfidentialTransferSingle" | "mtxConfidentialTransferSingleCompact" => {
            let (st, proof) = vector("TRANSFER", None);
            let q = asking_op(&named(single(A, 0, B)), &st, &proof);
            (q, world(&st, &[A, B, AUD]))
        }
        "mtxConfidentialTransfer" | "mtxConfidentialTransferCompact" => {
            let (st, proof) = vector("TRANSFER", None);
            let q = asking_op(&named(multi(A, &[B], true)), &st, &proof);
            (q, world(&st, &[A, B, AUD]))
        }
        TAX => {
            let (st, proof) = tax_vector("S0F1A1");
            let q = asking_op(&tax_op(&st, false), &st, &proof);
            (q, tax_world(&st, false))
        }
        "mtxUnshield" | "mtxUnshieldUnwrap" => {
            let mut st = blank(Form::Burn.stmt_len(), stmt::PQZL_ID);
            st[32 * stmt::H_FROM..][..32].copy_from_slice(&A[..]);
            let mut op = named(unshield(A, 0));
            if entry == "mtxUnshieldUnwrap" {
                let o = op.as_object_mut().unwrap();
                let (amount, to) = (o.remove("amount"), o.remove("recipient"));
                op["unwrap"] =
                    json!({"underlying": ROGUE, "recipient": to, "amount": amount, "minOut": "4"});
            }
            (asking_op(&op, &st, b"proof"), world(&st, &[A]))
        }
        DISCLOSE => {
            let (st, proof) = vector("DISCLOSE-RECEIVER", None);
            let at = stmt::DISC_WORDS * 32;
            let mut w = world(&st, &[]);
            w.blob = blob(false, true, &[C, D]);
            w.keys.insert((D, 0), key(&st[at..at + PK], &[7; 8]));
            (disclosure(&st, &proof, 1, 1, 2, D), w)
        }
        #[cfg(not(feature = "set-n2816-kmax65536"))]
        _ => pool::case(entry),
        #[cfg(feature = "set-n2816-kmax65536")]
        _ => unreachable!(),
    }
}

/// The entries this set serves.
fn served() -> impl Iterator<Item = &'static str> {
    let all = ENTRIES.into_iter();
    all.filter(|e| SERVED.contains(&format!("\"{e}\"")))
}

fn has(b: &[u8], part: &[u8]) -> bool {
    b.windows(part.len()).any(|w| w == part)
}

fn at(b: &[u8], word: usize) -> usize {
    U256::from_be_slice(&b[32 * word..][..32]).to()
}

/// `op` of a request as its ABI form has it, by that form's offsets (VS-0007).
fn op_of(q: &Value) -> Vec<u8> {
    let whole = decoded(q).unwrap().abi()[32..].to_vec();
    whole[at(&whole, 5)..at(&whole, 6)].to_vec()
}

/// What an entry without a word of state for its proof leaves, written here from VS-0027's words.
fn item_of(q: &Value) -> Vec<u8> {
    let (op, proof) = (op_of(q), Bytes::from(bytes(&q["proof"])).abi_encode());
    let head = [
        U256::from(CHAIN_ID),
        U256::from_be_bytes(TOKEN.into_word().0),
        U256::from(128),
        U256::from(128 + op.len()),
    ];
    let head = head.map(|w| w.to_be_bytes::<32>()).concat();
    [&head, &op, &proof[32..]].concat()
}

/// Every entry but the disclosure leaves one item with its arguments and its proof, and nothing of who asked, how and when.
#[tokio::test]
async fn every_checked_proof_but_a_disclosures_leaves_one_item() {
    let mut left = 0;
    for entry in served() {
        let (q, w) = case(entry);
        let l = Lean::new(w, all_valid(), &SERVED);
        l.answer(&q).await.unwrap();
        l.svc.settled().await;
        let items = kept(&l.dir, PROOFS).await;
        if entry == DISCLOSE {
            assert_eq!(items, [], "{entry}");
            continue;
        }
        left += 1;
        let [(id, item)] = &items[..] else {
            panic!("{entry}: {} items", items.len())
        };
        let proof = bytes(&q["proof"]);
        let link = if entry == "mtxPoolLink" {
            assert!(has(item, &proof));
            id[20..52].to_vec()
        } else {
            assert_eq!(*item, item_of(&q), "{entry}");
            vec![0; 32]
        };
        assert_eq!(*id, [&TOKEN[..], &link, &keccak256(&proof)[..]].concat());
        // what is of the request alone; the party where the call does not spell it
        let r = decoded(&q).unwrap();
        let auth = ["pqzAuth", "poolAuth", "requestSig"].map(|f| q[f]["signature"].clone());
        let auth = auth.iter().find(|a| !a.is_null()).unwrap();
        let mut foreign = vec![r.id.to_vec(), bytes(auth), r.verifier.to_vec()];
        if !has(&op_of(&q), &r.subject[..]) {
            foreign.push(r.subject.to_vec());
        }
        for t in [r.expires_at, r.verdict_valid_until, NOW] {
            foreign.push(U256::from(t).to_be_bytes::<32>().to_vec());
        }
        for x in foreign {
            assert!(!has(item, &x) && !has(id, &x), "{entry}: {}", hx(&x));
        }
    }
    assert_eq!(left, served().count() - 1);
    assert!(left >= 7);
}

/// The one of the pool's entries whose call does not name who asked: a scan for the subject that can fail.
#[cfg(not(feature = "set-n2816-kmax65536"))]
#[test]
fn a_step_2s_call_does_not_spell_its_subject() {
    let (q, _) = case(pool::COMPLETE);
    assert!(!has(&op_of(&q), &word(&q["subject"])[..]));
}

#[tokio::test]
async fn refused_request_and_the_switch_off_leave_none() {
    for entry in served() {
        let (q, w) = case(entry);
        let invalid: Pqz = Arc::new(|i: &[u8]| {
            let key = i[0] == stmt::OP_REGISTER;
            Ok(if key { VALID } else { INVALID })
        });
        let l = Lean::new(w, invalid, &SERVED);
        assert_eq!(l.answer(&q).await, Err("VERDICT_ZERO".into()), "{entry}");
        l.svc.settled().await;
        assert_eq!(kept(&l.dir, PROOFS).await, [], "{entry}");
    }
    let (q, w) = case("mtxUnshield");
    let l = Lean::new(w, all_valid(), &with("keep_proofs = false"));
    l.answer(&q).await.unwrap();
    l.svc.settled().await;
    assert_eq!(kept(&l.dir, PROOFS).await, []);
}

/// `q` with the proof `p`, signed again.
fn proven(q: &Value, p: &[u8]) -> Value {
    let mut q = q.clone();
    q["proof"] = json!(hx(p));
    sign(&mut q);
    q
}

/// A full store drops its oldest, in the order kept, until the new one fits; never a record or a claim; what is larger than the whole
/// bound is not kept and drops nothing; what is kept already writes nothing.
#[tokio::test]
async fn full_store_drops_its_oldest_items_alone() {
    let (q, w) = case("mtxUnshield");
    let one = item_of(&proven(&q, &[0; 32])).len();
    let dir = Arc::new(Dir::new());
    let bound = with(&format!("keep_proofs_bytes = {}", 3 * one));
    let l = Lean::at(&dir, w, all_valid(), &bound, signer(), |s| s);
    let hashes = |of: &[&Value]| -> Vec<Vec<u8>> {
        let hash = |q: &&Value| keccak256(bytes(&q["proof"])).to_vec();
        of.iter().map(hash).collect()
    };
    let held = || async {
        l.svc.settled().await;
        let rows = kept(&dir, PROOFS).await;
        assert!(rows.iter().map(|r| r.1.len()).sum::<usize>() <= 3 * one);
        let ids = rows.iter().map(|r| r.0[52..].to_vec());
        ids.collect::<Vec<_>>()
    };
    let qs: Vec<Value> = (0..5u8).map(|n| proven(&q, &[n; 32])).collect();
    let mut first = None;
    for q in &qs[..3] {
        l.answer(q).await.unwrap();
        held().await;
        first = first.or(l.left(q).await);
    }
    assert_eq!(held().await, hashes(&[&qs[0], &qs[1], &qs[2]]));
    l.answer(&qs[3]).await.unwrap();
    assert_eq!(held().await, hashes(&[&qs[1], &qs[2], &qs[3]]));
    // one of twice the size takes the room of two
    let two = proven(&q, &vec![9; 32 + one]);
    assert_eq!(item_of(&two).len(), 2 * one);
    l.answer(&two).await.unwrap();
    assert_eq!(held().await, hashes(&[&qs[3], &two]));
    // over the whole bound
    let over = proven(&q, &vec![9; 64 + 2 * one]);
    assert!(item_of(&over).len() > 3 * one);
    l.answer(&over).await.unwrap();
    assert_eq!(held().await, hashes(&[&qs[3], &two]));
    // the same proof in another request
    let mut again = qs[3].clone();
    again["expiresAt"] = json!((NOW + 360).to_string());
    sign(&mut again);
    assert_ne!(decoded(&again).unwrap().id, decoded(&qs[3]).unwrap().id);
    l.answer(&again).await.unwrap();
    assert_eq!(held().await, hashes(&[&qs[3], &two]));
    // each request has its record still, the first as it was, and the key its claim
    for q in qs[..4].iter().chain([&two, &over, &again]) {
        assert!(l.left(q).await.unwrap().result.is_some());
    }
    assert_eq!(l.left(&qs[0]).await, first);
    let claims = "SELECT key, ua FROM claims";
    let owner = kept(&dir, claims).await;
    assert_eq!(owner.len(), 1);
    assert_eq!(owner[0].1, A[..]);
}

/// Endpoints of one signer that keep at the same time: the bound holds at every moment, and what is left is the last kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_endpoints_never_both_take_the_last_room() {
    let (q, _) = case("mtxUnshield");
    let one = item_of(&proven(&q, &[0; 32])).len();
    let dir = Arc::new(Dir::new());
    let bound = with(&format!("keep_proofs_bytes = {}", 2 * one));
    let ends = [(); 2].map(|()| {
        let w = case("mtxUnshield").1;
        Lean::at(&dir, w, all_valid(), &bound, signer(), |s| s)
    });
    for n in 0..16u8 {
        let qs = [0, 1].map(|e| proven(&q, &[2 * n + e; 32]));
        let (a, b) = tokio::join!(ends[0].answer(&qs[0]), ends[1].answer(&qs[1]));
        a.unwrap();
        b.unwrap();
        tokio::join!(ends[0].svc.settled(), ends[1].svc.settled());
        let rows = kept(&dir, PROOFS).await;
        assert_eq!(rows.len(), 2, "round {n}");
        for q in &qs {
            let hash = keccak256(bytes(&q["proof"]));
            assert!(rows.iter().any(|r| r.0[52..] == hash[..]), "round {n}");
        }
    }
}

/// None of the six is required; each has its default; the three of the option before them are unknown names.
#[test]
fn settings_have_their_defaults_and_link_keep_does_not_start() {
    let c = Config::parse(&CONFIG).unwrap();
    let switches = |c: &Config| {
        [
            c.keep_signing_keys,
            c.keep_pqz_keys,
            c.keep_kem_keys,
            c.keep_proofs,
        ]
    };
    assert_eq!(switches(&c), [true; 4]);
    let bounds = (c.keep_keys_bytes, c.keep_proofs_bytes);
    assert_eq!(bounds, (268_435_456, 4_294_967_296));
    let names = [
        "keep_signing_keys",
        "keep_pqz_keys",
        "keep_kem_keys",
        "keep_proofs",
    ];
    for (i, name) in names.into_iter().enumerate() {
        let c = Config::parse(&with(&format!("{name} = false"))).unwrap();
        let want: Vec<bool> = (0..4).map(|k| k != i).collect();
        assert_eq!(switches(&c)[..], want[..], "{name}");
    }
    let c = Config::parse(&with("keep_keys_bytes = 7\nkeep_proofs_bytes = 9")).unwrap();
    assert_eq!((c.keep_keys_bytes, c.keep_proofs_bytes), (7, 9));
    for gone in [
        "link_keep = true",
        "link_keep_bytes = 1",
        "link_keep_secs = 0",
    ] {
        let e = format!("{:#}", Config::parse(&with(gone)).unwrap_err());
        let name = gone.split(' ').next().unwrap();
        assert!(e.contains("unknown field") && e.contains(name), "{e}");
    }
}
