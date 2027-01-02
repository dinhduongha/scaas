// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan Tasks 22 to 24: what a signer keeps by default (VS-0027): which request leaves which item, what an item holds and what it does not, the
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

/// The harness's configuration without its two switches: nothing is set of what the signer keeps.
fn quiet_off(config: &str) -> String {
    assert_eq!(config.matches(QUIET).count(), 1);
    config.replace(QUIET, "")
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
        TRANSFER_2 => payment_2(&stmt::aud2::AUD2_FORMS[0]),
        TAX_2 => {
            let mut forms = stmt::aud2::AUD2_FORMS.iter();
            payment_2(forms.find(|f| f.op == 19 && !f.split).unwrap())
        }
        DISCLOSE_2 => {
            let (st, proof) = second_vector("DISCLOSE-AUD2-w0");
            let q = disclosure_2((&st, &proof), (0, 3, 4), 4, SECOND);
            (q, disclosing_2(&st, SECOND))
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
        if [DISCLOSE, DISCLOSE_2].contains(&entry) {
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
    assert_eq!(left, served().count() - 2);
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
    let c = Config::parse(&quiet_off(&CONFIG)).unwrap();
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
    let with = |more: &str| quiet_off(&with(more));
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
            let pop = keccak256([i as u8 + 1; 8]);
            let id = [
                &[2],
                &ua[..],
                &scope[..],
                &[0; 8],
                &pqz_key_hash(pk)[..],
                &[strict as u8],
                &ptr(*ua, 0)[..],
                &pop[..],
                &CHAIN_UID[..],
            ];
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

/// What one node's word let pass is nothing to a signer that asks a majority: that node named another chain in the digest, and the stored
/// proof was made for that chain.
#[tokio::test]
async fn key_kept_on_one_nodes_word_is_no_hit_for_a_majority() {
    let other = B256::repeat_byte(0xcc);
    let (q, w, config) = payment(false);
    let h = pqz_key_hash(&bytes(&q["statement"])[640..][..PK]);
    let digest = (A, 2u16, other, Address::ZERO, 0u64, h).abi_encode();
    let purpose = keccak256("scaas.ua.purpose.pqz-scoped-key.v1");
    let digest = tagged("scoped", digest);
    let message = tagged("message", (0x0142u16, purpose, digest).abi_encode());
    let end = |dir: &Arc<Dir>, mut w: World, config: &str| {
        change(&mut w, A, "another proof");
        let pqz: Pqz = Arc::new(move |i: &[u8]| {
            let a_s = i[0] == stmt::OP_REGISTER && i.ends_with(&BAD);
            let valid = !a_s || has(i, &message[..]);
            Ok(if valid { VALID } else { INVALID })
        });
        Lean::at(dir, w, pqz, config, signer(), |s| s)
    };
    let invalid = Some("POP_INVALID".to_string());
    let honest = end(&Arc::new(Dir::new()), payment(false).1, &config);
    assert_eq!(honest.answer(&nth(&q, 0)).await.err(), invalid);
    let dir = Arc::new(Dir::new());
    let lying = World {
        other_chain: Some(other),
        ..w
    };
    let l = end(&dir, lying, &config);
    l.answer(&nth(&q, 1)).await.unwrap();
    l.svc.settled().await;
    let items = kept(&dir, KEYS).await;
    assert!(items.iter().any(|r| r.0[1..33] == A[..]));
    let (_, w, strict) = payment(true);
    let l = end(&dir, w, &strict);
    assert_eq!(l.answer(&nth(&q, 2)).await.err(), invalid);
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
        let got = again.asked(&nth(&q, 1)).await;
        // the key read again is kept beside the request, and on a slow machine its place is another's before that one is looked up
        let n = got.2;
        let most = if fit == 3 { 0 } else { 3 };
        assert!((3 - fit..=most).contains(&n), "{bytes} B: {n} read again");
        assert_eq!(got, (Ok(()), [3, 3, n, n, n, n], n), "{bytes} B");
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

// ------------------------------------------------------------------ the signing key and the KEM keys (plan Task 24)

const SIGNING: u8 = 1;
const KEM: u8 = 4;
const DAY: u64 = 24 * 60 * 60;

fn kem(n: u8) -> KemKey {
    KemKey {
        scheme: 1,
        mlkemEk: vec![n; 1568].into(),
        x25519: B256::repeat_byte(n),
    }
}

/// `w` with what the registry holds for the parties of [`payment`]: `A` everything, `B` a signing key alone, the auditor a kind that
/// stores no key and a KEM record; the Zether pool's payment family for each beside.
fn registered(mut w: World) -> World {
    w.families = U256::from(6);
    w.signing.insert(A, (0x0131, vec![0xa1; 1312]));
    w.signing.insert(B, (0x0130, vec![0xb2; 33]));
    w.signing.insert(AUD, (0x0200, vec![]));
    w.kem.insert((A, 0), (3, kem(1)));
    w.kem.insert((A, 2), (9, kem(2)));
    w.kem.insert((AUD, 0), (0, kem(3)));
    for ua in PARTIES {
        w.kem.insert((ua, 1), (5, kem(0xee)));
    }
    w
}

fn signing_item(ua: B256, kind: u16, key: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let id = [
        &[SIGNING],
        &ua[..],
        &REGISTRY[..],
        &keccak256(key)[..],
        &CHAIN_UID[..],
    ];
    (id.concat(), [&kind.to_be_bytes(), key].concat())
}

/// The hash is the registry's own word for the record: `kemRecordHash` of its own, `kemPkHash` of a payment record.
fn kem_item(ua: B256, family: u8, version: u64, k: &KemKey) -> (Vec<u8>, Vec<u8>) {
    let hash = match family {
        0 => tagged("kem", (ua, version).abi_encode()),
        _ => kem_pk_hash(k),
    };
    let v = version.to_be_bytes();
    let id = [
        &[KEM],
        &ua[..],
        &REGISTRY[..],
        &[family],
        &v,
        &hash[..],
        &CHAIN_UID[..],
    ];
    let key = [&[k.scheme], &k.mlkemEk[..], &k.x25519[..]].concat();
    (id.concat(), key)
}

/// What [`registered`] leaves of the payment, by id.
fn all_items() -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut items = vec![
        signing_item(A, 0x0131, &[0xa1; 1312]),
        kem_item(A, 0, 3, &kem(1)),
        kem_item(A, 2, 9, &kem(2)),
        signing_item(B, 0x0130, &[0xb2; 33]),
        kem_item(AUD, 0, 0, &kem(3)),
    ];
    items.sort();
    items
}

/// The kept keys but the PQZ ones, by id: an endpoint reads the UAs of a request in no order.
async fn others(dir: &Dir) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut rows = kept(dir, KEYS).await;
    rows.retain(|r| r.0[0] != 2);
    rows.sort();
    rows
}

/// How often each view of a UA's own keys was read: kind, key, KEM record, its hash, the families, the last version, its record.
fn own_reads(l: &Lean) -> [usize; 7] {
    let w = l.world();
    let of = |s: [u8; 4]| w.calls.iter().filter(|c| c.1 == s).count();
    [
        of(R::kindOfCall::SELECTOR),
        of(R::keyOfCall::SELECTOR),
        of(R::kemKeyOfCall::SELECTOR),
        of(R::kemRecordHashCall::SELECTOR),
        of(R::paymentKemFamiliesCall::SELECTOR),
        of(R::paymentKemLatestCall::SELECTOR),
        of(R::paymentKemAtCall::SELECTOR),
    ]
}

/// A request with nothing set of what is kept.
fn by_default(strict: bool) -> (Value, World, String) {
    let (q, w, config) = payment(strict);
    (q, registered(w), quiet_off(&config))
}

/// The subject and each UA whose key was checked: one item each of what the registry holds, read at the request's own block of one node;
/// each switch off keeps, and reads, none of its kind and changes nothing else.
#[tokio::test]
async fn a_served_uas_public_keys_are_kept_by_default() {
    let (q, w, config) = by_default(false);
    let e = End::new(&Arc::new(Dir::new()), w, &config);
    assert_eq!(e.asked(&q).await.0, Ok(()));
    assert_eq!(others(&e.l.dir).await, all_items());
    assert_eq!(own_reads(&e.l), [3, 3, 3, 2, 3, 3, 3]);
    let seen = e.l.world().seen.clone();
    assert!(seen.iter().all(|s| *s == (0, 100)), "{seen:?}");
    for (off, first, reads) in [
        ("keep_signing_keys", KEM, [0, 0, 3, 2, 3, 3, 3]),
        ("keep_kem_keys", SIGNING, [3, 3, 0, 0, 0, 0, 0]),
    ] {
        let (q, w, config) = by_default(false);
        let config = config.replace("[releases]", &format!("{off} = false\n[releases]"));
        let e = End::new(&Arc::new(Dir::new()), w, &config);
        assert_eq!(e.asked(&q).await.0, Ok(()));
        let mut want = all_items();
        want.retain(|i| i.0[0] == first);
        assert_eq!(others(&e.l.dir).await, want, "{off}");
        assert_eq!(own_reads(&e.l), reads, "{off}");
        assert_eq!(kept(&e.l.dir, KEYS).await.len(), want.len() + 3);
    }
}

/// The payment family is read where the release lists it, and the other pool's never.
#[tokio::test]
async fn the_pools_payment_key_is_read_where_the_release_lists_its_family() {
    for (families, want) in [(6, 5), (4, 5), (2, 4), (0, 4)] {
        let (q, mut w, config) = by_default(false);
        w.families = U256::from(families);
        let e = End::new(&Arc::new(Dir::new()), w, &config);
        assert_eq!(e.asked(&q).await.0, Ok(()));
        let items = others(&e.l.dir).await;
        assert_eq!(items.len(), want, "{families}");
        let listed = if want == 5 { 3 } else { 0 };
        assert_eq!(own_reads(&e.l)[5..], [listed, listed], "{families}");
        assert!(!items.iter().any(|i| has(&i.1, &[0xee; 32])));
    }
}

#[tokio::test]
async fn refused_request_keeps_no_key_of_its_uas_and_reads_none() {
    let (q, w, config) = by_default(false);
    let invalid: Pqz = Arc::new(|i: &[u8]| {
        let key = i[0] == stmt::OP_REGISTER;
        Ok(if key { VALID } else { INVALID })
    });
    let l = Lean::new(w, invalid, &config);
    assert_eq!(l.answer(&q).await, Err("VERDICT_ZERO".into()));
    l.svc.settled().await;
    assert_eq!(others(&l.dir).await, []);
    assert_eq!(own_reads(&l), [0; 7]);
}

/// The answer, and a second request with its own, are there while the read made only to keep hangs.
#[tokio::test]
async fn answer_is_given_before_the_keeping_read_ends() {
    let (q, w, config) = by_default(false);
    let e = End::new(&Arc::new(Dir::new()), w, &config);
    let go = Arc::new(tokio::sync::Semaphore::new(0));
    let view = R::keyOfCall::SELECTOR;
    e.l.world().held.insert(view, go.clone());
    let wait = std::time::Duration::from_secs(20);
    for n in 0..2 {
        let q = nth(&q, n);
        let answer = tokio::time::timeout(wait, e.l.answer(&q)).await;
        answer.expect("an answer beside the read").unwrap();
        assert!(e.l.left(&q).await.unwrap().result.is_some());
    }
    assert_eq!(others(&e.l.dir).await, []);
    go.add_permits(100);
    e.l.svc.settled().await;
    assert_eq!(others(&e.l.dir).await, all_items());
}

/// By one endpoint once a day and after each start; what is there already changes no byte of the store, what is new stands beside it.
#[tokio::test]
async fn views_are_read_again_after_a_start_or_a_day_and_not_before() {
    let (q, w, config) = by_default(false);
    let dir = Arc::new(Dir::new());
    let e = End::new(&dir, w, &config);
    let places = "SELECT id, CAST(at AS TEXT) || hex(item) FROM kept_keys ORDER BY at";
    let texts = || async {
        let rows: Vec<(Vec<u8>, String)> = sqlx::query_as(places)
            .fetch_all(&mut store(&dir).await)
            .await
            .unwrap();
        rows
    };
    // the request's own times go with the clock
    let ask = async |e: &End, n: usize, at: u64| {
        e.l.now.store(NOW + at, SeqCst);
        let mut q = nth(&q, n);
        q["expiresAt"] = json!((NOW + at / 60 * 60 + 300).to_string());
        q["verdictValidUntil"] = json!((NOW + at + 600).to_string());
        sign(&mut q);
        assert_eq!(e.asked(&q).await.0, Ok(()));
        own_reads(&e.l)[1]
    };
    assert_eq!(ask(&e, 0, 0).await, 3);
    let first = texts().await;
    assert_eq!(first.len(), 8);
    assert_eq!(ask(&e, 1, 0).await, 0);
    assert_eq!(ask(&e, 2, DAY - 1).await, 0);
    assert_eq!(ask(&e, 3, DAY).await, 3);
    assert_eq!(ask(&e, 4, DAY + 1).await, 0);
    let again = End::new(&dir, by_default(false).1, &config);
    assert_eq!(ask(&again, 5, 1).await, 3);
    assert_eq!(texts().await, first, "the same bytes write nothing");
    // a rotated KEM key, a version of the payment key, another key at the same version
    {
        let mut w = again.l.world();
        w.kem.insert((A, 0), (4, kem(7)));
        w.kem.insert((A, 2), (10, kem(8)));
        w.signing.insert(B, (0x0130, vec![0xb3; 33]));
    }
    assert_eq!(ask(&again, 6, DAY + 1).await, 3);
    let mut want = all_items();
    want.push(kem_item(A, 0, 4, &kem(7)));
    want.push(kem_item(A, 2, 10, &kem(8)));
    want.push(signing_item(B, 0x0130, &[0xb3; 33]));
    want.sort();
    assert_eq!(others(&dir).await, want);
    assert_eq!(texts().await[..8], first[..]);
}

/// A node that fails a keeping read is left for the next one; where none is left the verdict stands, nothing of that UA is kept, the read
/// is not repeated for the request, and the next request reads again.
#[tokio::test]
async fn keeping_read_that_fails_keeps_nothing_and_changes_no_verdict() {
    let view = R::kemKeyOfCall::SELECTOR;
    let (q, mut w, config) = by_default(false);
    w.reverts.insert(view, vec![0]);
    let e = End::new(&Arc::new(Dir::new()), w, &config);
    assert_eq!(e.asked(&nth(&q, 0)).await.0, Ok(()));
    assert_eq!(others(&e.l.dir).await, [], "nor what was read before it");
    assert_eq!(own_reads(&e.l), [3, 3, 3, 0, 0, 0, 0]);
    e.l.world().reverts.clear();
    assert_eq!(e.asked(&nth(&q, 1)).await.0, Ok(()));
    assert_eq!(others(&e.l.dir).await, all_items());
    // two nodes: each UA whole from the one that answers
    let (q, mut w, config) = by_default(false);
    w.nodes = 2;
    w.reverts.insert(view, vec![0]);
    w.odd_keys.insert(0, vec![0xdd; 33]);
    let e = End::new(&Arc::new(Dir::new()), w, &config);
    assert_eq!(e.asked(&q).await.0, Ok(()));
    assert_eq!(others(&e.l.dir).await, all_items());
    // each read at the request's own block, on the other node too
    assert!(e.l.world().seen.iter().all(|s| s.1 == 100));
}

/// Under `strict_majority` what two of three nodes give at the request's block, and at no later one, is kept; three words of three nodes,
/// nothing.
#[tokio::test]
async fn under_majority_an_item_is_what_most_nodes_gave() {
    for (odd, agreed) in [(vec![1], true), (vec![0, 1], false)] {
        let (q, mut w, config) = by_default(true);
        for node in &odd {
            w.odd_keys.insert(*node, vec![0xd0 + *node as u8; 33]);
        }
        let e = End::new(&Arc::new(Dir::new()), w, &config);
        // the chain grows between the answer and the reads
        let go = Arc::new(tokio::sync::Semaphore::new(0));
        e.l.world().held.insert(R::keyOfCall::SELECTOR, go.clone());
        e.l.answer(&q).await.unwrap();
        e.l.world().grown = 7;
        go.add_permits(100);
        e.l.svc.settled().await;
        let want = if agreed { all_items() } else { vec![] };
        let got = others(&e.l.dir).await;
        assert_eq!(got, want, "{odd:?}");
        let seen = e.l.world().seen.clone();
        assert!(seen.iter().all(|s| s.1 == seen[0].1), "{seen:?}");
    }
}

/// Of every entry: a kept key names the subject or an owner of a key the checks held, and holds nothing of the request that named it.
#[tokio::test]
async fn kept_key_joins_no_request_and_names_no_other_ua() {
    let config = quiet_off(&SERVED);
    for entry in served() {
        let (q, mut w) = case(entry);
        let keyed: Vec<B256> = w.keys.keys().map(|k| k.0).collect();
        for ua in [A, B, C, D, AUD, LISTED].into_iter().chain(keyed) {
            w.signing.insert(ua, (0x0130, [&ua[..], &[7]].concat()));
        }
        w.signing.insert(word(&q["subject"]), (0x0130, vec![8; 33]));
        let l = Lean::new(w, all_valid(), &config);
        l.answer(&q).await.unwrap();
        l.svc.settled().await;
        let rows = kept(&l.dir, KEYS).await;
        let uas = |tag: u8| -> HashSet<Vec<u8>> {
            let of = rows.iter().filter(|r| r.0[0] == tag);
            of.map(|r| r.0[1..33].to_vec()).collect()
        };
        let mut named = uas(2);
        named.insert(word(&q["subject"]).to_vec());
        assert_eq!(uas(SIGNING), named, "{entry}");
        let r = decoded(&q).unwrap();
        let hashes = [&r.statement, &r.proof].map(|b| keccak256(b).to_vec());
        let mut foreign = vec![r.id.to_vec(), entry.as_bytes().to_vec()];
        foreign.extend(hashes);
        // a time in either of the ways a store writes one
        for t in [NOW, r.expires_at, r.verdict_valid_until] {
            foreign.push(t.to_be_bytes().to_vec());
            foreign.push(t.to_string().into_bytes());
        }
        for (id, item) in &rows {
            for x in &foreign {
                assert!(!has(id, x) && !has(item, x), "{entry}: {}", hx(x));
            }
        }
    }
    // the tables have a place, an id and the item, and no column besides
    let (q, w, config) = by_default(false);
    let e = End::new(&Arc::new(Dir::new()), w, &config);
    assert_eq!(e.asked(&q).await.0, Ok(()));
    let columns = "SELECT CAST(m.name AS BLOB), CAST(group_concat(c.name) AS BLOB) FROM sqlite_schema m, pragma_table_info(m.name) c
        WHERE m.name LIKE 'kept%' GROUP BY m.name ORDER BY m.name";
    let tables = ["kept_keys", "kept_proofs"].map(|t| (t.into(), b"at,id,item".to_vec()));
    assert_eq!(kept(&e.l.dir, columns).await, tables);
}
