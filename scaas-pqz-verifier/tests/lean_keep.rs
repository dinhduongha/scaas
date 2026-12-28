// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Tasks 22 and 23: what a signer keeps by default (VS-0027): which request leaves which item, what an item holds and what it does not, the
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

// ------------------------------------------------------------------ the PQZ keys (plan Task 23)

type Asked = (Result<(), String>, [usize; 6], usize);

/// An endpoint that counts what it reads of keys and the registration proofs it checks; every proof is valid but [`BAD`].
struct End {
    l: Lean,
    checks: Arc<AtomicUsize>,
}

/// A proof of possession that does not verify.
const BAD: [u8; 8] = [0xbd; 8];

fn registering(checks: Arc<AtomicUsize>) -> Pqz {
    Arc::new(move |i: &[u8]| {
        if i[0] != stmt::OP_REGISTER {
            return Ok(VALID);
        }
        checks.fetch_add(1, SeqCst);
        Ok(if i.ends_with(&BAD) { INVALID } else { VALID })
    })
}

impl End {
    fn new(dir: &Arc<Dir>, w: World, config: &str) -> Self {
        let checks = Arc::new(AtomicUsize::new(0));
        let pqz = registering(checks.clone());
        let l = Lean::at(dir, w, pqz, config, signer(), |s| s);
        Self { l, checks }
    }
    /// The end of `q`, all it keeps kept, the reads of its keys by view and the registration proofs it checked.
    async fn asked(&self, q: &Value) -> Asked {
        self.l.world().calls.clear();
        self.checks.store(0, SeqCst);
        let r = self.l.answer(q).await.map(|_| ());
        let reads = key_reads(&self.l.world().calls);
        self.l.svc.settled().await;
        (r, reads, self.checks.load(SeqCst))
    }
}

/// The owner, the version's record, the pointer's code, the proof of possession, the digest it signs and its message.
fn key_reads(calls: &[(Address, [u8; 4])]) -> [usize; 6] {
    let of = |s: [u8; 4]| calls.iter().filter(|c| c.1 == s && c.0 != TOKEN).count();
    [
        of(R::keyOwnerCall::SELECTOR),
        of(R::pqzScopedKeyAtCall::SELECTOR),
        of([0; 4]),
        of(R::pqzScopedPopOfCall::SELECTOR),
        of(R::pqzScopedKeyDigestCall::SELECTOR),
        of(R::uaMessageCall::SELECTOR),
    ]
}

/// The parties of [`payment`], each at version 0, their keys in this order in its statement.
const PARTIES: [B256; 3] = [A, B, AUD];

fn payment(strict: bool) -> (Value, World, String) {
    let (q, w) = case("mtxConfidentialTransferSingle");
    let nodes = if strict { 3 } else { 1 };
    let config = if strict {
        strict_config()
    } else {
        CONFIG.clone()
    };
    (q, World { nodes, ..w }, config)
}

/// Another request of the same payment: its proof is number `n`.
fn nth(q: &Value, n: usize) -> Value {
    proven(q, &n.to_be_bytes())
}

/// Under the token's own scope and the shared one, each policy: a key that passed and was claimed is kept, once, and from then on its
/// owner and its record alone are read, or everything where a majority compares the reads, and no registration proof is checked; by
/// the memory and, after a restart, by the item. With the switch off a restart checks all again.
#[tokio::test]
async fn kept_key_spares_its_reads_and_its_check_after_a_restart() {
    for (strict, own, on) in [
        (false, false, true),
        (false, true, true),
        (true, true, true),
        (false, true, false),
        (true, false, false),
    ] {
        let (q, _, config) = payment(strict);
        let config = config.replace("[releases]", &format!("keep_pqz_keys = {on}\n[releases]"));
        let w = || World {
            own,
            ..payment(strict).1
        };
        let n = if strict { 9 } else { 3 };
        let all: Asked = (Ok(()), [n; 6], 3);
        let spared = if strict { n } else { 0 };
        let hit: Asked = (Ok(()), [n, n, spared, spared, spared, spared], 0);
        let what = format!("strict {strict}, own {own}, on {on}");
        // a majority ends the read of the node that is not in it: two whole ones at least
        let ask = async |e: &End, i: usize| {
            let mut a = e.asked(&nth(&q, i)).await;
            for reads in a.1.iter_mut().filter(|r| strict && (6..9).contains(*r)) {
                *reads = 9;
            }
            a
        };
        let dir = Arc::new(Dir::new());
        let e = End::new(&dir, w(), &config);
        assert_eq!(ask(&e, 0).await, all, "{what}");
        assert_eq!(ask(&e, 1).await, hit, "{what}: from memory");
        let again = End::new(&dir, w(), &config);
        let want = if on { &hit } else { &all };
        assert_eq!(ask(&again, 2).await, *want, "{what}: restarted");
        let st = bytes(&q["statement"]);
        let scope = if own { TOKEN } else { Address::ZERO };
        let items = PARTIES.iter().enumerate().map(|(i, ua)| {
            let pk = &st[640 + i * PK..][..PK];
            let id = [&[2], &ua[..], &scope[..], &[0; 8], &pqz_key_hash(pk)[..]];
            let pop = keccak256([i as u8 + 1; 8]);
            (id.concat(), [&ptr(*ua, 0)[..], &pop[..], pk].concat())
        });
        let mut want: Vec<_> = items.filter(|_| on).collect();
        let mut got = kept(&dir, KEYS).await;
        want.sort();
        got.sort();
        assert_eq!(got, want, "{what}");
    }
}

/// What becomes of a key's record under a kept item, and the code the request gets where nothing is kept.
const CHANGES: [(&str, &str); 5] = [
    ("absent", "KEY_NOT_STORED"),
    ("another pointer", "KEY_MISMATCH"),
    ("another hash", "POP_HASH"),
    ("no proof stored", "POP_NOT_STORED"),
    ("another proof", "POP_INVALID"),
];

fn change(w: &mut World, ua: B256, how: &str) {
    if how == "absent" {
        w.keys.remove(&(ua, 0));
        return;
    }
    let k = w.keys.get_mut(&(ua, 0)).unwrap();
    match how {
        "another pointer" => {
            w.moved.insert((ua, 0), ROGUE);
        }
        "another hash" => k.pop_hash = B256::repeat_byte(0xff),
        "no proof stored" => (k.pop, k.pop_hash) = (vec![], B256::repeat_byte(0xff)),
        "another proof" => *k = key(&k.pk.clone(), &BAD),
        _ => unreachable!(),
    }
}

/// The record at the pinned block decides, never the item or the memory: for the sender's key, the receiver's and the auditor's copy,
/// in either scope, under either policy.
#[tokio::test]
async fn record_that_left_or_changed_is_no_hit_on_a_lean_route() {
    let mut n = 0;
    let mut next = || {
        n += 1;
        n
    };
    for (strict, own) in [(false, true), (false, false), (true, true)] {
        let (q, _, config) = payment(strict);
        let w = || World {
            own,
            ..payment(strict).1
        };
        for ua in PARTIES {
            for (how, code) in CHANGES {
                let what = format!("strict {strict}, own {own}, {ua}: {how}");
                let refused = Err(code.to_string());
                let changed = || {
                    let mut w = w();
                    change(&mut w, ua, how);
                    w
                };
                let fresh = End::new(&Arc::new(Dir::new()), changed(), &config);
                assert_eq!(fresh.asked(&nth(&q, next())).await.0, refused, "{what}");
                let dir = Arc::new(Dir::new());
                let e = End::new(&dir, w(), &config);
                assert_eq!(e.asked(&nth(&q, next())).await.0, Ok(()));
                change(&mut e.l.world(), ua, how);
                let r = e.asked(&nth(&q, next())).await.0;
                assert_eq!(r, refused, "{what}: from memory");
                let r = End::new(&dir, changed(), &config);
                let r = r.asked(&nth(&q, next())).await.0;
                assert_eq!(r, refused, "{what}: from the item");
            }
        }
    }
}

/// A read that fails is no hit either: with its owner or its record unread, or read as no such words, a key that passed before ends its
/// request as one that never did. By every node, or by too many of them for a majority.
#[tokio::test]
async fn owner_or_record_unread_is_no_hit() {
    for (strict, nodes) in [(false, vec![0]), (true, vec![0, 1])] {
        let (q, w, config) = payment(strict);
        let dir = Arc::new(Dir::new());
        let e = End::new(&dir, w, &config);
        assert_eq!(e.asked(&nth(&q, 0)).await.0, Ok(()));
        let views = [R::keyOwnerCall::SELECTOR, R::pqzScopedKeyAtCall::SELECTOR];
        for (i, view) in views.into_iter().enumerate() {
            for garbled in [false, true] {
                let unread = |w: &mut World| {
                    let how = if garbled {
                        &mut w.garbles
                    } else {
                        &mut w.reverts
                    };
                    how.insert(view, nodes.clone());
                };
                let what = format!("strict {strict}, view {i}, garbled {garbled}");
                let n = 2 * (2 * i + garbled as usize) + 1;
                let on = |dir: &Arc<Dir>| {
                    let mut w = payment(strict).1;
                    unread(&mut w);
                    End::new(dir, w, &config)
                };
                let fresh = on(&Arc::new(Dir::new())).asked(&nth(&q, n)).await.0;
                // a view that reverts is the registry's word, bytes of no type are the node's fault
                let code = if garbled {
                    "RPC_UNAVAILABLE"
                } else {
                    "KEY_NOT_STORED"
                };
                assert_eq!(fresh, Err(code.to_string()), "{what}");
                let kept = on(&dir).asked(&nth(&q, n)).await.0;
                assert_eq!(kept, fresh, "{what}: item");
                unread(&mut e.l.world());
                assert_eq!(e.asked(&nth(&q, n + 1)).await.0, fresh, "{what}: memory");
                let mut w = e.l.world();
                w.reverts.clear();
                w.garbles.clear();
            }
        }
    }
}

/// The same on the kept route, which has no record of a request and no claim: its reads after the first by view, too.
#[tokio::test]
async fn record_that_left_or_changed_is_no_hit_on_the_kept_route() {
    let (st, proof) = vector("TRANSFER", None);
    let q = request(single(A, 0, B), &st, &proof);
    let w = || world(&st, &[A, B, AUD]);
    let signed = |r: &(u16, Value)| assert_signed(r, keccak256(&st), keccak256(&proof));
    let dir = Arc::new(Dir::new());
    let checks = Arc::new(AtomicUsize::new(0));
    let s = service_in(&dir, w(), registering(checks.clone()));
    for (how, reads, checked) in [("first", [3; 6], 3), ("from memory", [3, 3, 0, 0, 0, 0], 3)] {
        s.world().calls.clear();
        signed(&verdict(&s, &q).await);
        assert_eq!(key_reads(&s.world().calls), reads, "{how}");
        assert_eq!(checks.load(SeqCst), checked, "{how}");
    }
    s.svc.settled().await;
    let again = service_in(&dir, w(), registering(checks.clone()));
    signed(&verdict(&again, &q).await);
    assert_eq!(key_reads(&again.world().calls), [3, 3, 0, 0, 0, 0]);
    assert_eq!(checks.load(SeqCst), 3);
    for ua in PARTIES {
        for (how, code) in CHANGES {
            let changed = || {
                let mut w = w();
                change(&mut w, ua, how);
                w
            };
            let fresh = service(changed(), registering(checks.clone()));
            assert_refused(&verdict(&fresh, &q).await, code);
            let kept = service_in(&dir, changed(), registering(checks.clone()));
            assert_refused(&verdict(&kept, &q).await, code);
            let known = service_in(&dir, w(), registering(checks.clone()));
            signed(&verdict(&known, &q).await);
            change(&mut known.world(), ua, how);
            assert_refused(&verdict(&known, &q).await, code);
        }
    }
}

/// Whose a key is stays the registry's word and the claims', whatever is kept of it.
#[tokio::test]
async fn kept_key_another_ua_owns_is_refused() {
    let elsewhere = Err("KEY_OWNED_ELSEWHERE".to_string());
    for strict in [false, true] {
        let (q, w, config) = payment(strict);
        let h = pqz_key_hash(&bytes(&q["statement"])[640..][..PK]);
        let dir = Arc::new(Dir::new());
        let e = End::new(&dir, w, &config);
        assert_eq!(e.asked(&nth(&q, 0)).await.0, Ok(()));
        let mut w = payment(strict).1;
        w.owner.insert(h, D);
        let owned = End::new(&dir, w, &config);
        assert_eq!(owned.asked(&nth(&q, 1)).await.0, elsewhere);
        e.l.world().owner.insert(h, D);
        assert_eq!(e.asked(&nth(&q, 2)).await.0, elsewhere, "from memory");
        // the claim another endpoint of the signer made
        let claimed = "UPDATE claims SET ua = zeroblob(32)";
        let done = sqlx::raw_sql(claimed).execute(&mut store(&dir).await).await;
        assert_eq!(done.unwrap().rows_affected(), 3);
        let again = End::new(&dir, payment(strict).1, &config);
        assert_eq!(again.asked(&nth(&q, 3)).await.0, elsewhere, "the claim");
    }
}

/// Another key at the same version under the same words of the record: the item is of other bytes than the ones in hand.
#[tokio::test]
async fn item_of_other_bytes_than_the_key_in_hand_is_no_hit() {
    let (q, w, config) = payment(false);
    let dir = Arc::new(Dir::new());
    let e = End::new(&dir, w, &config);
    assert_eq!(e.asked(&q).await.2, 3);
    let (mut st, proof) = (bytes(&q["statement"]), bytes(&q["proof"]));
    st[640 + PK] ^= 1;
    let q = asking_op(&single(A, 0, B), &st, &proof);
    let again = End::new(&dir, world(&st, &PARTIES), &config);
    assert_eq!(again.asked(&q).await, (Ok(()), [3, 3, 1, 1, 1, 1], 1));
    // beside the first
    assert_eq!(kept(&dir, KEYS).await.len(), 4);
}

/// A full bound refuses no key: its oldest item goes, whose reads and check come back, and no claim with it; nothing fits a bound below
/// one item. And the claims' own bound stands with all that room: the key it refuses is not kept.
#[tokio::test]
async fn key_bounds_are_apart() {
    let claims = "SELECT key, ua FROM claims";
    let item = 52 + PK;
    for (bytes, fit) in [(3 * item, 3), (2 * item, 2), (item - 1, 0)] {
        let (q, w, _) = payment(false);
        let config = with(&format!("keep_keys_bytes = {bytes}"));
        let dir = Arc::new(Dir::new());
        let e = End::new(&dir, w, &config);
        assert_eq!(e.asked(&nth(&q, 0)).await.0, Ok(()));
        assert_eq!(kept(&dir, KEYS).await.len(), fit);
        assert_eq!(kept(&dir, claims).await.len(), 3);
        let again = End::new(&dir, payment(false).1, &config);
        let n = 3 - fit;
        let want = (Ok(()), [3, 3, n, n, n, n], n);
        assert_eq!(again.asked(&nth(&q, 1)).await, want, "{bytes} B");
        assert_eq!(kept(&dir, claims).await.len(), 3);
    }
    let (q, w, config) = payment(false);
    let config = config.replace("key_claims_max = 1000", "key_claims_max = 2");
    let dir = Arc::new(Dir::new());
    let e = End::new(&dir, w, &config);
    let full = Err("KEY_RECORD_FULL".to_string());
    assert_eq!(e.asked(&nth(&q, 0)).await.0, full);
    assert_eq!(e.asked(&nth(&q, 1)).await.0, full);
    assert_eq!(kept(&dir, KEYS).await.len(), 2);
}

#[tokio::test]
async fn key_that_failed_is_not_kept() {
    let (q, mut w, config) = payment(false);
    change(&mut w, B, "another proof");
    let dir = Arc::new(Dir::new());
    let e = End::new(&dir, w, &config);
    assert_eq!(e.asked(&q).await.0, Err("POP_INVALID".into()));
    let owners = kept(&dir, KEYS)
        .await
        .into_iter()
        .map(|r| r.0[1..33].to_vec());
    assert_eq!(owners.collect::<Vec<_>>(), [A.to_vec()]);
}
