// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! PQZ pool L4 Task 9 as changed by the key-refresh plan's Task 5: the key reads against fake nodes of one registry line (its
//! rotation lists, current words, keys and opening keys), each node's requests recorded; the batch's creation code on a real
//! EVM (`anvil`, opt-in: `-- --ignored creation_code`). UNAUDITED.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic
)]

#[allow(clippy::duplicate_mod)]
#[path = "../../../tests/common/fake_chain.rs"]
mod fake_chain;

use super::*;
use alloy::hex;
use fake_chain::{fake, serve, CHAIN_ID};
use scaas_rpc::{Class, Endpoint, NodeList, Policy};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

const REG: Address = Address::repeat_byte(0x5a);
const GEN1: Address = Address::repeat_byte(0x51);
/// the build's set: a key of its length
const KEY: usize = 18_432;

fn space() -> KeySpace {
    KeySpace {
        registry: REG,
        scope: Some(Address::ZERO),
        opening: true,
    }
}
fn ua(n: u64) -> W {
    U256::from(n).to_be_bytes()
}
fn uas(r: std::ops::Range<u64>) -> BTreeSet<W> {
    r.map(ua).collect()
}

/// The registry's state: its two generations' lists, each UA's version, and by a node's own fault what it answers instead.
#[derive(Default, Clone)]
struct State {
    lists: [Vec<W>; 2],
    versions: BTreeMap<W, u64>,
    /// pointers that carry another number than their version's (a false word)
    ptr: BTreeMap<W, u8>,
    /// pointers whose code the node does not give
    no_code: bool,
    /// it substitutes the opening keys
    substitutes: bool,
    /// it serves no state (the pin is lost)
    no_state: bool,
}

impl State {
    fn rotate(&mut self, generation: usize, u: W, version: u64) {
        self.lists[generation].push(u);
        self.versions.insert(u, version);
    }
    fn pointer(&self, u: &W) -> Address {
        let mut a = [0u8; 20];
        a[..8].copy_from_slice(&u[24..]);
        a[18] = *self.versions.get(u).unwrap() as u8;
        a[19] = self.ptr.get(u).copied().unwrap_or(1);
        a.into()
    }
    fn word(&self, u: &W) -> Vec<u8> {
        let mut w = vec![0u8; WORD];
        if let Some(v) = self.versions.get(u) {
            w[24..32].copy_from_slice(&v.to_be_bytes());
            w[44..64].copy_from_slice(self.pointer(u).as_slice());
            w[127] = 1;
        }
        w
    }
}

type Log = Arc<Mutex<Vec<String>>>;
type Shared = Arc<Mutex<State>>;

/// A node over `state`: its URL and the state requests it got, one line each.
async fn node(state: Shared) -> (String, Log) {
    let (c, log) = (fake(), Log::default());
    let l = log.clone();
    c.lock().unwrap().on_rpc = Some(Arc::new(move |_, r| {
        let (s, p) = (state.lock().unwrap(), &r["params"][0]);
        let note = |t: String| l.lock().unwrap().push(t);
        let ok = |b: Vec<u8>| Some(json!({ "result": hex::encode_prefixed(b) }));
        let refused = || Some(json!({"error": {"code": -32000, "message": "missing trie node"}}));
        match r["method"].as_str().unwrap() {
            "eth_getCode" => {
                let a: Address = p.as_str().unwrap().parse().unwrap();
                if s.no_state || (s.no_code && a != REG) {
                    return refused();
                }
                if a == REG {
                    note("serves".into());
                    return ok(vec![1]);
                }
                note(format!(
                    "key {} v{}",
                    u64::from_be_bytes(a[..8].try_into().unwrap()),
                    a[18]
                ));
                let mut code = vec![0u8; KEY + 1];
                code[1..21].copy_from_slice(a.as_slice());
                ok(code)
            }
            "eth_call" => {
                if s.no_state {
                    return refused();
                }
                let d = p["input"].as_str().or(p["data"].as_str()).unwrap();
                let d = hex::decode(d).unwrap();
                let Some(to) = p["to"].as_str() else {
                    // the batch: the form and the UAs whose creation code it is
                    let (hash, keys) = [true, false]
                        .into_iter()
                        .find_map(|hash| {
                            let k = d.get(space().code(&[], !hash).len()..)?.chunks(32);
                            let k: Vec<B256> =
                                k.map(B256::try_from).collect::<Result<_, _>>().ok()?;
                            (space().code(&k, !hash)[..] == d[..]).then_some((hash, k))
                        })
                        .unwrap();
                    let keys: Vec<W> = keys.into_iter().map(|k| k.0).collect();
                    let ids: Vec<u64> = keys.iter().map(|k| U256::from_be_bytes(*k).to()).collect();
                    let form = if hash { "hash" } else { "words" };
                    note(match ids.len() {
                        0..=3 => format!("{form} {ids:?}"),
                        n => format!("{form} of {n} from {}", ids[0]),
                    });
                    let all: Vec<u8> = keys.iter().flat_map(|k| s.word(k)).collect();
                    let body = if hash {
                        scaas_ua::keccak256(&all).to_vec()
                    } else {
                        all
                    };
                    return ok([&[0][..], &body].concat());
                };
                let to: Address = to.parse().unwrap();
                let list = &s.lists[usize::from(to == REG)];
                let gen = if to == REG { 2 } else { 1 };
                let sel: [u8; 4] = d[..4].try_into().unwrap();
                if sel == pqzScopedRotationCountCall::SELECTOR {
                    note(format!("length g{gen}"));
                    return ok(ua(list.len() as u64).to_vec());
                }
                if let Ok(c) = pqzScopedRotationPageCall::abi_decode(&d) {
                    let (from, n): (usize, usize) = (c.start.to(), c.n.to());
                    note(format!("page g{gen} {from}+{n}"));
                    let to = (from + n).min(list.len());
                    let page: Vec<B256> = list[from..to].iter().map(|w| B256::from(*w)).collect();
                    return ok(pqzScopedRotationPageCall::abi_encode_returns(&page));
                }
                let c = pqzOpenKemAtCall::abi_decode(&d).unwrap();
                note(format!(
                    "opening {} v{}",
                    U256::from_be_bytes(c.ua.0),
                    c.version
                ));
                let k = KemKey {
                    scheme: 1,
                    mlkemEk: vec![if s.substitutes { 0xee } else { c.version as u8 }; 1_568].into(),
                    x25519: c.ua,
                };
                ok(pqzOpenKemAtCall::abi_encode_returns(&k))
            }
            _ => None,
        }
    }));
    (serve(c).await, log)
}

fn pool(urls: &[&str], policy: Policy) -> EvmPool {
    let e = |u: &&str| Endpoint::new(u, Class::Named, None, None).unwrap();
    let l = NodeList::new(urls.iter().map(e).collect(), policy, 2_000, 2_000, 5_000).unwrap();
    let uid: W = hex::decode(fake_chain::uid()).unwrap().try_into().unwrap();
    EvmPool::connect(l, CHAIN_ID, Some(uid.into())).unwrap()
}

struct Run {
    pool: EvmPool,
    keys: Keys,
    /// the source every read of a pin asks
    these: Vec<usize>,
    /// the most tail pages of a pin
    pages: usize,
}

impl Run {
    fn new(pool: EvmPool, these: &[usize]) -> Self {
        Run {
            pool,
            keys: Keys::default(),
            these: these.to_vec(),
            pages: 1_000,
        }
    }

    /// A pin's lists at the final block and what they did.
    async fn pin(&mut self, followed: &BTreeSet<W>) -> Result<(Taken, u64, B256), SdkError> {
        let (pool, keys, line) = (&self.pool, &self.keys, [GEN1, REG]);
        let (space, line, pages) = (&space(), &line, self.pages);
        let a = pool
            .read_at_block_from(BlockChoice::Finalized, PURPOSE, Source::These(&self.these), |at| async move {
                lists(pool, &at, space, line, keys, followed.len(), pages).await
            })
            .await?;
        let by = pool.read_by(&a.members);
        Ok((self.keys.take(&a.value, followed, &by), a.number, a.hash))
    }

    /// One pin of the read: its lists, words and parts.
    async fn pass(&mut self, followed: &BTreeSet<W>) -> Result<Taken, SdkError> {
        let (taken, number, hash) = self.pin(followed).await?;
        if taken != Taken::Whole {
            return Ok(taken);
        }
        let source = Source::These(&self.these);
        let pin = Pin {
            pool: &self.pool,
            number,
            hash,
            source,
        };
        let s = space();
        let (code, plain) = (
            |k: &[B256], words: bool| s.code(k, words),
            |k: &B256| (REG, s.call(k.0).into()),
        );
        read_words(&pin, &BatchCall::new(&code, &plain, WORD), &mut self.keys).await?;
        read_parts(&pin, &s, &mut self.keys).await?;
        Ok(taken)
    }

    /// A scheduled read that one pin serves.
    async fn read(&mut self, followed: &BTreeSet<W>) {
        self.keys.begin();
        assert_eq!(self.pass(followed).await.unwrap(), Taken::Whole);
        assert!(self.keys.complete(&space()));
    }

    fn version(&self, n: u64) -> Option<u8> {
        match self.keys.part(&ua(n), false) {
            Got::Part(p) => Some(p.bytes[18]),
            _ => None,
        }
    }
}

fn take(l: &Log) -> Vec<String> {
    std::mem::take(&mut *l.lock().unwrap())
}

const LENGTHS: [&str; 2] = ["length g1", "length g2"];

/// One node over UAs `0..n` at version 1, scanned once.
async fn scanned(n: u64) -> (Shared, Log, Run) {
    let s = Shared::default();
    for i in 0..n {
        s.lock().unwrap().rotate(1, ua(i), 1);
    }
    let (url, log) = node(s.clone()).await;
    let mut r = Run::new(pool(&[&url], Policy::Failover), &[0]);
    r.read(&uas(0..n)).await;
    (s, log, r)
}

/// PKR-0002's quiet read, a followed UA's rotation, an outsider's, and one in an older generation's list.
#[tokio::test(flavor = "multi_thread")]
async fn only_what_a_tail_names_is_asked() {
    let (s, log, mut r) = scanned(3).await;
    assert_eq!(
        take(&log),
        [
            &LENGTHS[..],
            &["words [0, 1, 2]"],
            &[
                "key 0 v1",
                "opening 0 v1",
                "key 1 v1",
                "opening 1 v1",
                "key 2 v1",
                "opening 2 v1"
            ]
        ]
        .concat(),
        "a first scan"
    );
    for _ in 0..3 {
        r.read(&uas(0..3)).await;
        assert_eq!(take(&log), LENGTHS, "a quiet read");
    }
    s.lock().unwrap().rotate(1, ua(1), 2);
    r.read(&uas(0..3)).await;
    assert_eq!(
        take(&log),
        [
            &LENGTHS[..],
            &["page g2 3+1", "words [1]", "key 1 v2", "opening 1 v2"]
        ]
        .concat(),
        "a followed UA rotated"
    );
    assert_eq!(r.version(1), Some(2));
    s.lock().unwrap().rotate(1, ua(9), 2);
    r.read(&uas(0..3)).await;
    assert_eq!(
        take(&log),
        [&LENGTHS[..], &["page g2 4+1"]].concat(),
        "another UA rotated"
    );
    s.lock().unwrap().rotate(0, ua(2), 5);
    r.read(&uas(0..3)).await;
    assert_eq!(
        take(&log),
        [
            &LENGTHS[..],
            &["page g1 0+1", "words [2]", "key 2 v5", "opening 2 v5"]
        ]
        .concat(),
        "in the older generation's list"
    );
}

/// PKR-0002: tails longer than the followed set are not read at a read's first pin (the words of all, a batch's hash standing
/// for the held words), are read page by page where the set is longer, and at a later pin whatever their length.
#[tokio::test(flavor = "multi_thread")]
async fn a_long_tail_is_read_only_where_it_is_the_shorter_way() {
    let (s, log, mut r) = scanned(100).await;
    take(&log);
    let append = |n: u64| (0..n).for_each(|i| s.lock().unwrap().lists[1].push(ua(1_000 + i)));
    append(300);
    r.read(&uas(0..100)).await;
    assert_eq!(
        take(&log),
        [&LENGTHS[..], &["hash of 100 from 0"]].concat(),
        "the held words stand"
    );
    append(300);
    s.lock().unwrap().rotate(1, ua(7), 2);
    r.read(&uas(0..100)).await;
    let got = take(&log);
    assert_eq!(
        got[2..4],
        ["hash of 100 from 0", "words of 100 from 0"],
        "a word moved"
    );
    assert_eq!((got.len(), r.version(7)), (6, Some(2)));
    // a later pin of a read: 300 more, a followed UA among them
    r.keys.begin();
    r.pass(&uas(0..100)).await.unwrap();
    take(&log);
    append(300);
    s.lock().unwrap().rotate(1, ua(8), 2);
    r.pass(&uas(0..100)).await.unwrap();
    assert_eq!(
        take(&log),
        [
            &LENGTHS[..],
            &["page g2 701+301", "words [8]", "key 8 v2", "opening 8 v2"]
        ]
        .concat()
    );
    // a set of 3,000 and 2,500 appends: three pages, the end at the pin's length
    let all = uas(0..3_000);
    r.read(&all).await;
    take(&log);
    append(2_500);
    r.keys.begin();
    r.pin(&all).await.unwrap();
    assert_eq!(
        take(&log),
        [
            &LENGTHS[..],
            &["page g2 1002+1024", "page g2 2026+1024", "page g2 3050+452"]
        ]
        .concat()
    );
}

/// PKR-0002, PKR-0006: a length below its cursor. At a read's first pin the words of all are asked and the length is the
/// cursor; under the source that this read took the cursor from it is that source's failure; under another one a new start.
#[tokio::test(flavor = "multi_thread")]
async fn a_length_below_its_cursor() {
    let (s, log, mut r) = scanned(10).await;
    take(&log);
    s.lock().unwrap().lists[1].truncate(4);
    r.read(&uas(0..10)).await;
    assert_eq!(take(&log), [&LENGTHS[..], &["hash of 10 from 0"]].concat());
    s.lock().unwrap().rotate(1, ua(3), 2);
    r.read(&uas(0..10)).await;
    assert_eq!(r.version(3), Some(2), "the cursor is the length taken");
    // the same source, at a later pin of one read
    r.keys.begin();
    s.lock().unwrap().lists[1].push(ua(50));
    r.pin(&uas(0..10)).await.unwrap();
    let was = r.keys.clone();
    s.lock().unwrap().lists[1].truncate(2);
    assert_eq!(r.pin(&uas(0..10)).await.unwrap().0, Taken::Failed);
    assert_eq!(r.keys, was, "nothing of the refused answer is kept");
    // another source
    let (other, _) = node(s.clone()).await;
    r.pool = pool(&[&other], Policy::Failover);
    assert_eq!(r.pin(&uas(0..10)).await.unwrap().0, Taken::Restart);
}

/// PKR-0002: a UA that left the set and rotated meanwhile has its new entry read when it is named again, a UA without a key is
/// kept as that until its first key appends it, and a word with another pointer at a held version names another entry.
#[tokio::test(flavor = "multi_thread")]
async fn left_unkeyed_and_false_entries() {
    let (s, log, mut r) = scanned(3).await;
    r.read(&uas(0..2)).await;
    s.lock().unwrap().rotate(1, ua(2), 2);
    r.read(&uas(0..2)).await;
    assert_eq!(r.keys.part(&ua(2), false), Got::Unread, "not followed");
    r.read(&uas(0..3)).await;
    assert_eq!(r.version(2), Some(2), "named again");
    r.read(&uas(0..4)).await;
    assert_eq!(r.keys.part(&ua(3), false), Got::NoKey);
    take(&log);
    r.read(&uas(0..4)).await;
    assert_eq!(take(&log), LENGTHS, "an absence is an answer");
    s.lock().unwrap().rotate(1, ua(3), 0);
    r.read(&uas(0..4)).await;
    assert_eq!(r.version(3), Some(0));
    // the same version, another pointer
    s.lock().unwrap().ptr.insert(ua(0), 9);
    s.lock().unwrap().rotate(1, ua(0), 1);
    let Got::Part(first) = r.keys.part(&ua(0), false) else {
        panic!()
    };
    let first = first.clone();
    r.read(&uas(0..4)).await;
    let Got::Part(now) = r.keys.part(&ua(0), false) else {
        panic!()
    };
    assert_ne!(first.hash, now.hash);
}

/// PKR-0005, PKR-0006: a part that a node serving the pin does not give is missing: the scan may commit, what uses it waits and
/// never takes the superseded one; the next read, and another source, are asked for it. A lost pin records nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_missing_part_holds_only_what_uses_it() {
    let (s, log, mut r) = scanned(2).await;
    s.lock().unwrap().rotate(1, ua(1), 2);
    s.lock().unwrap().no_code = true;
    take(&log);
    r.read(&uas(0..2)).await;
    assert_eq!(take(&log)[3..], ["words [1]", "serves", "opening 1 v2"]);
    assert_eq!(
        r.keys.part(&ua(1), false),
        Got::Missing,
        "never the superseded key"
    );
    assert!(
        matches!(r.keys.part(&ua(1), true), Got::Part(_)),
        "the parts apart"
    );
    assert_eq!(r.version(0), Some(1), "another UA's stands");
    s.lock().unwrap().no_code = false;
    r.read(&uas(0..2)).await;
    assert_eq!(r.version(1), Some(2), "the next read asks it again");
    s.lock().unwrap().rotate(1, ua(1), 3);
    s.lock().unwrap().no_code = true;
    r.read(&uas(0..2)).await;
    assert_eq!(r.keys.part(&ua(1), false), Got::Missing);
    r.keys.other_source();
    assert!(!r.keys.complete(&space()), "another source is asked");
    s.lock().unwrap().no_code = false;
    r.read(&uas(0..2)).await;
    assert_eq!(r.version(1), Some(3));
    // the pin lost among the parts
    s.lock().unwrap().rotate(1, ua(0), 2);
    r.keys.begin();
    let (_, number, hash) = r.pin(&uas(0..2)).await.unwrap();
    let (sp, w) = (space(), s.lock().unwrap().word(&ua(0)));
    let by = Evidence {
        number,
        hash: hash.0,
        by: r.keys.moved_by.clone().unwrap(),
    };
    r.keys.answered(ua(0), w, &by);
    // the same number on another fork is not the pin: its answer is not taken for the pin's
    let fork = Pin {
        pool: &r.pool,
        number,
        hash: B256::repeat_byte(9),
        source: Source::Any,
    };
    assert!(read_parts(&fork, &sp, &mut r.keys).await.is_err());
    assert!(!r.keys.complete(&sp) && r.keys.missing.is_empty());
    s.lock().unwrap().no_state = true;
    let pin = Pin {
        pool: &r.pool,
        number,
        hash,
        source: Source::Any,
    };
    assert!(read_parts(&pin, &sp, &mut r.keys).await.is_err());
    assert!(r.keys.missing.is_empty() && !r.keys.complete(&sp));
}

/// PKR-0006: over several pins a page and a word once read stand; a word answered before the tail that names its UA is asked
/// again, before those an earlier pin left; no commit with a cursor below its length.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_over_several_pins() {
    let (s, log, mut r) = scanned(0).await;
    // UAs without a key: the words alone
    (0..2_000).for_each(|i| s.lock().unwrap().lists[1].push(ua(i)));
    r.read(&uas(0..2_000)).await;
    (0..1_500).for_each(|i| s.lock().unwrap().lists[1].push(ua(1_999 - i)));
    take(&log);
    r.pages = 1;
    r.keys.begin();
    let all = uas(0..2_000);
    r.pin(&all).await.unwrap();
    assert_eq!(r.keys.asks().len(), 1_024, "the first page's");
    assert!(!r.keys.complete(&space()));
    let words: Vec<(W, Vec<u8>)> = {
        let s = s.lock().unwrap();
        let named = r.keys.asks();
        named.iter().map(|u| (*u, s.word(u))).collect()
    };
    let by = r.keys.words[&ua(0)].by.clone();
    for (u, w) in words.into_iter().skip(8) {
        r.keys.answered(u, w, &by);
    }
    // one already answered rotates again; it sorts above the eight left
    s.lock().unwrap().lists[1].push(ua(1_999));
    r.pin(&all).await.unwrap();
    assert_eq!(
        take(&log),
        [
            &LENGTHS[..],
            &["page g2 2000+1024"],
            &LENGTHS[..],
            &["page g2 3024+477"]
        ]
        .concat()
    );
    let asks = r.keys.asks();
    let tail = 1_500 - 1_024 + 1;
    assert_eq!(asks.len(), tail + 8, "what an earlier pin answered stands");
    assert_eq!(
        (asks[tail - 1], asks[tail]),
        (ua(1_999), ua(976)),
        "this pin's first"
    );
}

/// PKR-0001, PKR-0003: a part keeps the evidence of its own read when another node confirms its word later.
#[tokio::test(flavor = "multi_thread")]
async fn a_later_word_never_replaces_a_parts_evidence() {
    let (s, _, mut r) = scanned(1).await;
    let Got::Part(first) = r.keys.part(&ua(0), false) else {
        panic!()
    };
    let first = first.clone();
    let (other, _) = node(s.clone()).await;
    r.pool = pool(&[&other], Policy::Failover);
    s.lock().unwrap().rotate(1, ua(0), 1);
    r.read(&uas(0..1)).await;
    assert_ne!(
        r.keys.words[&ua(0)].by.by,
        first.by.by,
        "the word's is the later node's"
    );
    assert_eq!(r.keys.part(&ua(0), false), Got::Part(&first));
}

/// PKR-0003 under the strict majority: a unit is the agreeing group's whole answer, a substituted opening key is outvoted, and
/// where a group's two nodes differ on it that part alone is missing.
#[tokio::test(flavor = "multi_thread")]
async fn a_substituted_opening_key_needs_the_group() {
    let honest = Shared::default();
    honest.lock().unwrap().rotate(1, ua(0), 1);
    let mut lies = honest.lock().unwrap().clone();
    lies.substitutes = true;
    let (a, _) = node(honest.clone()).await;
    let (b, _) = node(honest.clone()).await;
    let (c, _) = node(Arc::new(Mutex::new(lies))).await;
    for (these, given) in [([0, 1], true), ([1, 2], false)] {
        let mut r = Run::new(pool(&[&a, &b, &c], Policy::StrictMajority), &these);
        r.read(&uas(0..1)).await;
        assert_eq!(r.version(0), Some(1), "{these:?}");
        match r.keys.part(&ua(0), true) {
            Got::Part(p) => assert!(given && p.bytes[1] == 1 && p.by.by.agreed),
            g => assert!(!given && g == Got::Missing, "{these:?}: {g:?}"),
        }
    }
}

/// An answer no honest registry gives is that node's failure: a word of a dirty form, a page of another length.
#[test]
fn a_word_is_taken_in_its_one_form() {
    let mut s = State::default();
    s.rotate(1, ua(1), 3);
    let w = s.word(&ua(1));
    assert_eq!(word_of(&w).unwrap().unwrap().0, 3);
    assert_eq!(word_of(&[0; WORD]), Some(None));
    for i in [0, 32, 126] {
        let mut d = w.clone();
        d[i] = 1;
        assert_eq!(word_of(&d), None, "byte {i}");
    }
    assert_eq!(word_of(&w[..WORD - 1]), None);
}

/// The key-refresh spec §4: the creation code on a real EVM, 1,024 UAs by hash and 128 by words, a scoped and a registry key;
/// a hash that begins `0xEF` answered; a view that fails or answers another length refuses the batch.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "opt-in: a local anvil"]
async fn creation_code_runs_on_an_evm() {
    use std::io::BufRead;
    struct Stop(std::process::Child);
    impl Drop for Stop {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let args = ["--port", "0", "--chain-id", "31337"];
    let mut a = std::process::Command::new("anvil")
        .args(args)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .map(Stop)
        .expect("anvil in PATH");
    let mut out = std::io::BufReader::new(a.0.stdout.take().unwrap()).lines();
    let url = out.find_map(|l| {
        l.unwrap()
            .strip_prefix("Listening on ")
            .map(|u| format!("http://{u}"))
    });
    let url = url.unwrap();
    std::thread::spawn(move || out.for_each(drop));
    let http = |method: &str, params: Value| {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let r = scaas_rpc::tls::client().post(&url).json(&body).send();
        async move { r.await.unwrap().json::<Value>().await.unwrap()["result"].clone() }
    };
    // a registry whose view answers the call's own words: `CALLDATACOPY(0, 4, 64) RETURN(0, 128)`
    let short = Address::repeat_byte(0x33);
    let set = |at: Address, code: &str| http("anvil_setCode", json!([at, code]));
    set(REG, "0x604060045f3760805ff3").await;
    set(GEN1, "0x5f5ffd").await;
    set(short, "0x607f5ff3").await;
    let genesis = http("eth_getBlockByNumber", json!(["0x0", false])).await;
    let h: W = hex::decode(genesis["hash"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let l = vec![Endpoint::new(&url, Class::Named, None, None).unwrap()];
    let l = NodeList::new(l, Policy::Failover, 10_000, 10_000, 30_000).unwrap();
    let p = EvmPool::connect(l, 31337, Some(scaas_ua::chain_uid(&h, 31337).into())).unwrap();
    let ask = |registry, scope, ids: Vec<B256>, words: bool| {
        let (s, p) = (
            KeySpace {
                registry,
                scope,
                opening: false,
            },
            &p,
        );
        async move {
            let tx =
                alloy::rpc::types::TransactionRequest::default().input(s.code(&ids, words).into());
            let tx = &tx;
            let a = p
                .read_at_block(BlockChoice::Latest, PURPOSE, |at| async move {
                    p.call_tx_at(&at, tx.clone()).await
                })
                .await;
            a.map(|a| a.value.to_vec())
        }
    };
    let scope = Address::repeat_byte(0x77);
    let answer = |scope: Option<Address>, k: &B256| {
        [&k[..], &pad(&scope.unwrap_or_default().0 .0), &[0; 64]].concat()
    };
    let ids = |n: u64| (0..n).map(|i| B256::from(ua(i + 1))).collect::<Vec<_>>();
    for scope in [None, Some(scope)] {
        for (n, words) in [(1, false), (1_024, false), (1, true), (128, true)] {
            let all: Vec<u8> = ids(n).iter().flat_map(|k| answer(scope, k)).collect();
            let want = if words {
                all
            } else {
                scaas_ua::keccak256(&all).to_vec()
            };
            let got = ask(REG, scope, ids(n), words).await.unwrap();
            assert_eq!(
                got,
                [&[0][..], &want].concat(),
                "{scope:?}, {n}, words {words}"
            );
        }
    }
    let ef = (0..)
        .map(|i| B256::from(ua(i)))
        .find(|k| scaas_ua::keccak256(&answer(None, k))[0] == 0xef);
    let got = ask(REG, None, vec![ef.unwrap()], false).await.unwrap();
    assert_eq!(got[..2], [0, 0xef]);
    for to in [GEN1, short] {
        assert!(ask(to, None, ids(2), false).await.is_err(), "{to}");
    }
}

/// The keys of a read that follows the UAs `0..n`, each word confirmed and both parts of `len` bytes held, all read `by`.
// its caller, the scan's tests, is built under `vectors`
#[cfg_attr(not(feature = "vectors"), allow(dead_code))]
pub(crate) fn filled(n: u64, len: usize, by: &ReadBy) -> Keys {
    let by = Evidence {
        number: 1,
        hash: [7; 32],
        by: by.clone(),
    };
    let mut k = Keys {
        cursors: Some(vec![0]),
        followed: (0..n).map(ua).collect(),
        ..Keys::default()
    };
    let ptr = Address::repeat_byte(3);
    for u in k.followed.clone() {
        let raw = pqzKeyOfCall::abi_encode_returns(&pqzKeyOfReturn {
            version: 1,
            ptr,
            pqzPopHash: B256::repeat_byte(4),
            proven: true,
        });
        k.answered(u, raw, &by);
        for opening in [false, true] {
            let of = PartOf {
                ua: u,
                version: 1,
                ptr,
                opening,
            };
            let mut bytes = vec![opening as u8; len.max(33)];
            bytes[..32].copy_from_slice(&u);
            let (bytes, hash) = (bytes.into(), [5; 32]);
            let by = by.clone();
            k.parts.insert(of, Part { bytes, hash, by });
        }
    }
    k
}
