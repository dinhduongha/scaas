// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A PQZ pool on fake nodes, for the scan's tests and the operations' (feature `vectors`): the scripted lines of `ua-rs`'s own
//! recovery tests (`clients/ua-rs/tests/support`) as the views, storage words and codes a node answers, each node with its own
//! state, its own faults and a log of what it was asked. UNAUDITED.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

#[allow(clippy::duplicate_mod)]
#[path = "../../../tests/common/fake_chain.rs"]
pub(super) mod fake_chain;
#[path = "../../../tests/common/pqz_made.rs"]
pub(super) mod pqz_made;

use super::door::{Handle, Tier};
use super::pages::abi::*;
use super::pages::{el, sink_slot, El, SUNK};
use super::scan::{PqzAnonNote, PqzAnonNoteId, PqzAnonNotes, PqzAnonScanRequest};
use super::written;
use crate::confidential::pqz::ns;
use crate::confidential::pqz_received::abi::{
    secondAuditorTaxedEntryCall, secondAuditorTaxedEntryReturn, TaxedBlobView, TaxedLanding,
};
use crate::confidential::words::{rec_slot, W};
use crate::vault::store::{SecureStore, StoreError, StoreLock, StorePolicy, StoredItem};
use crate::vault::{ImportWords, MemoryStore, Unlock};
use crate::*;
use alloy::hex;
use alloy::primitives::{Address, B256, U256};
use alloy::sol_types::{SolCall, SolValue};
use fake_chain::{block, fake, serve, uid, Fake, CHAIN_ID};
use scaas_rpc::{Class, Policy};
use scaas_ua::facade::pqz::SecondAt;
use scaas_ua::facade::pqz_ffi::pool::hash as ph;
use scaas_ua::facade::pqz_pack::{pack, PKP, VP};
use scaas_ua::facade::pqz_pool::{
    Elem, Line, MemoId, Out, PqzPoolDeliveryWords, PqzPoolDepositWords, PqzPoolFull,
    PqzPoolIssueRead, PqzPoolNote, PqzPoolOwnDeposit, PqzPoolPages, PqzPoolPayoutKeys,
    PqzPoolPayoutOp, PqzPoolRequest, PqzPoolRequestOrigin, PqzPoolSpend, PqzPoolSpendWords,
    PqzPoolToken, Spent,
};
use scaas_ua::facade::{pqz_ffi, pqz_pool::PqzPoolHandles};
use scaas_ua::factory::{clone_runtime, ChainEnv};
use scaas_ua::wallet::{SecretBytes, Wallet};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub(super) const OWNER: &str =
    "legal winner thank year wave sausage worth useful legal winner thank yellow";
pub(super) const OWNER_UA: W = [0x51; 32];
pub(super) const PASS: &str = "river-otter-7 ünï";
pub(super) const REG: Address = Address::repeat_byte(0xe0);
pub(super) const FACTORY: Address = Address::repeat_byte(0xf0);
pub(super) const TOKEN: Address = Address::repeat_byte(0xc2);
/// The other party of a deposit or a payout.
pub(super) const OTHER: W = [0x99; 32];

pub(super) fn wallet(words: &str) -> Wallet {
    scaas_ua::facade::vectors_unlock(scaas_ua::facade::TestOnly);
    Wallet::from_mnemonic(words, "").unwrap()
}

include!("../../../../ua-rs/tests/support/pool_history.rs");
include!("../../../../ua-rs/tests/support/pool_lines.rs");

pub(super) fn digest(e: &Elem) -> PqzPoolDigest {
    let w = |a: &[u64]| {
        let b: Vec<u8> = a.iter().flat_map(|x| x.to_be_bytes()).collect();
        U256::from_be_slice(&b)
    };
    PqzPoolDigest {
        w0: w(&e[..4]),
        w1: w(&e[4..]),
    }
}

/// What a node answers of the pool.
#[derive(Clone, Default)]
pub(super) struct Served {
    pub creator: bool,
    /// `associationMode` and the form of its tree
    pub association: u8,
    pub step: u8,
    /// `poolWithdrawForm()`
    pub form: u8,
    pub leaves: Vec<PqzPoolDigest>,
    pub deposits: Vec<PqzPoolDepositRecord>,
    /// the head moves on each time it is asked for
    pub moving: bool,
    /// the byte of every step-1 credit's word answered altered
    pub sink_byte: Option<usize>,
    /// deposit 0 as the head alone has it
    pub deposit_head: Option<PqzPoolDepositRecord>,
    pub completions: Vec<u64>,
    pub deliveries: Vec<PqzPoolDeliveryRecord>,
    pub spends: Vec<PqzPoolSpendRecord>,
    /// the step-A record of each of them, set where it was made with a second auditor
    pub second_steps: Vec<PqzPoolStepASecondAuditorRecord>,
    /// the landed payouts with one, by their reference, a taxed one's with its record
    pub second: BTreeMap<W, (SecondAuditorRecord, Option<TaxedBlobView>)>,
    /// the reader's payment KEM versions
    pub kems: Vec<(u64, W)>,
    pub epoch: u64,
    /// the ASP's posts, oldest first, and those only the head has
    pub asp: Vec<El>,
    pub asp_head: Vec<El>,
    /// the root it names that is not its own: 1 the notes', 2 the association's
    pub false_root: u8,
    /// the spend log's pages lack their last record
    pub short: bool,
    /// the calls it answers before it serves no state, and whether it serves none
    pub left: Option<usize>,
    /// the blocks whose hash it names otherwise
    pub reorged: BTreeSet<u64>,
    /// the list whose pages are followed by 64 bytes more
    pub padded: Option<&'static str>,
    /// the length of every blob's code; none: one byte
    pub blob: Option<usize>,
    /// the block of every state request
    pub blocks: BTreeSet<u64>,
    /// how often the list of the reader's payment KEM versions was asked for
    pub kem_reads: Arc<AtomicUsize>,
    /// every UA's next nonce on the token
    pub nonce: usize,
    /// the version of every UA's current PQZ key, at [`KEY_PTR`]; none: no UA has one
    pub keyed: Option<u64>,
    /// the UAs whose current key is at another pointer than [`KEY_PTR`]
    pub keyed_apart: Vec<(W, Address)>,
    /// the version no UA has a key at
    pub unkeyed: Option<u64>,
    /// the auditor of every hidden deposit's entry; zero: none
    pub sunk_for: W,
    /// the UAs of the rotation lists
    pub rotated: Vec<W>,
    /// the opening KEM key of every UA's scoped record: scheme, ML-KEM key, X25519 key
    pub open_kem: Vec<u8>,
    /// the UAs whose opening KEM key is another
    pub open_kem_apart: Vec<(W, Vec<u8>)>,
    /// the token's auditor and with it the auditor link; its key scope, on an `OFFCHAIN` token; both also in its storage words
    /// ([`World::audited`])
    pub auditor: Option<W>,
    pub scope: Option<Address>,
    /// a token with an auditor that was created without the link
    pub unlinked: bool,
    /// the link records by nullifier key, and the transactions it serves by hash
    pub links: BTreeMap<W, PqzPoolLinkRecord>,
    pub txs: BTreeMap<String, Value>,
    pub receipts: BTreeMap<String, Value>,
}

pub(super) type Log = Arc<Mutex<Vec<String>>>;
pub(super) type Shared = Arc<Mutex<Served>>;

/// A node over `s`: its chain, URL and log.
#[derive(Clone)]
pub(super) struct Node {
    pub c: Fake,
    pub url: String,
    pub s: Shared,
    pub log: Log,
}

pub(super) fn low(a: Address) -> String {
    format!("{a:#x}")
}

/// What the node was asked since the last call: each request as the methods and parameters it holds together, those of the state
/// between two others in one order, since some are sent at once.
pub(super) fn traced(n: &Node) -> Vec<Value> {
    let all = std::mem::take(&mut n.c.lock().unwrap().requests);
    let one = |r: &String| -> Value {
        let calls = match serde_json::from_str(r).unwrap() {
            Value::Array(a) => a,
            v => vec![v],
        };
        let calls = calls.iter().map(|x| json!([x["method"], x["params"]]));
        calls.collect()
    };
    let mut all: Vec<Value> = all.iter().map(one).collect();
    let state = |x: &Value| {
        let m = |c: &Value| c[0].as_str().unwrap().to_owned();
        let state = ["eth_call", "eth_getStorageAt", "eth_getCode"];
        let calls = x.as_array().unwrap();
        calls.iter().all(|c| state.contains(&m(c).as_str()))
    };
    for reads in all.chunk_by_mut(|a, b| state(a) == state(b)) {
        reads.sort_by_cached_key(Value::to_string);
    }
    all
}

/// What a handle's scan of [`runs`] says: its notes, or its error.
pub(super) type Said = Result<Vec<PqzAnonNote>, &'static str>;
/// What each of two nodes was asked by each scan of [`runs`].
pub(super) type Asked = Vec<[Vec<Value>; 2]>;

/// The chain of `n` a day later: a stranger's deposit with a delivery to nobody here, and a stranger's withdraw.
pub(super) fn grown(n: &Node) {
    use scaas_ua::facade::pqz_pool::{POOL_CREATOR_MEMO, POOL_KEM_CT, POOL_SEALED_NOTE};
    let mut s = n.s.lock().unwrap();
    let (no, at) = (s.deposits.len() as u64, s.leaves.len() as u32);
    s.leaves.extend([digest(&[3; 8]), digest(&[4; 8])]);
    s.deposits.push(written::public_deposit(
        [0x98; 32],
        digest(&[5; 8]),
        [0xd1; 16],
        1,
        at,
    ));
    s.deliveries.push(PqzPoolDeliveryRecord {
        leafIndex: at,
        depositNo: no,
        delivery: PqzPoolDelivery {
            kemScheme: 1,
            kemCt: vec![7; POOL_KEM_CT].into(),
            sealedNote: vec![7; POOL_SEALED_NOTE].into(),
            creatorMemo: vec![7; POOL_CREATOR_MEMO].into(),
        },
    });
    let first = written::First {
        key: [0x77; 32],
        change: at + 1,
        fee: 1,
        salt: [0xd2; 16],
        v_memo: [0; 2],
    };
    s.spends.push(written::withdraw(first, 1, OTHER, None));
    drop(s);
    let mut c = n.c.lock().unwrap();
    (c.finalized, c.head) = (c.finalized + 2, c.finalized + 4);
    c.timestamp += 24 * 60 * 60;
}

/// Two nodes of all `w` has, each changed by `bad`, and three scans of a new store over them by the handle of `tier` that `words` have for
/// `w`'s UA, the third once the chain has [`grown`]; `import`: the first one with this opening. What the last one says and what each
/// asked: all but the words is equal in two calls with other `words`.
///
/// A scan as long as a request's timeout is no measurement and is made anew: this process was stopped or starved, its request timed out and
/// the scan went on at the other node, by the clock and not by a record. A difference that a record makes is there every time.
pub(super) async fn runs(
    w: &World,
    of: (&str, Tier),
    bad: &dyn Fn(&Node),
    import: Option<&str>,
) -> (Said, Asked) {
    for _ in 0..5 {
        let (said, asked, longest) = one_run(w, of, bad, import).await;
        if longest < Duration::from_millis(scaas_rpc::endpoint::TIMEOUT_MS) {
            return (said, asked);
        }
    }
    panic!("five times a scan lasted as long as a request may: no measurement");
}

/// One measurement of [`runs`], and how long its longest scan took.
async fn one_run(
    w: &World,
    (words, tier): (&str, Tier),
    bad: &dyn Fn(&Node),
    import: Option<&str>,
) -> (Said, Asked, Duration) {
    let (a, b) = (w.second().await, w.second().await);
    bad(&a);
    bad(&b);
    let sdk = sdk_on(MemoryStore::new(), &[&a.url, &b.url]).await;
    let mut r = w.r.clone();
    r.seed = words_in(&sdk, words).await;
    if let Some(crate::op::KeyRef::Ua { seed, .. }) = &mut r.signer {
        seed.clone_from(&r.seed);
    }
    let open = sdk.open_seed(&r.seed).unwrap();
    let own = open
        .wallet
        .pqz_pool_spend(super::scan::word32(&r.ua).unwrap());
    let own = own.unwrap();
    let h = match tier {
        Tier::Spend => Handle::Spend(own),
        Tier::Full => Handle::Full(own.full_view().unwrap()),
        Tier::Incoming => Handle::Incoming(own.incoming_view(None).unwrap()),
        Tier::Version(v) => Handle::Incoming(own.incoming_view(Some(v)).unwrap()),
    };
    let on = super::scan::On::of(&sdk, &r, &h, tier).unwrap();
    let ask = || [traced(&a), traced(&b)];
    ask();
    let t0 = Instant::now();
    if let Some(o) = import {
        let _ = super::scan::import(&on, &r, o).await;
    } else {
        let _ = super::scan::scan(&on, &r, None).await;
    }
    let mut longest = t0.elapsed();
    let first = ask();
    let t0 = Instant::now();
    let _ = super::scan::scan(&on, &r, None).await;
    longest = longest.max(t0.elapsed());
    let second = ask();
    grown(&a);
    grown(&b);
    let t0 = Instant::now();
    let said = super::scan::scan(&on, &r, None).await;
    longest = longest.max(t0.elapsed());
    let all = vec![first, second, ask()];
    assert!(all.iter().all(|x| x.iter().any(|l| !l.is_empty())));
    (said.map(|x| x.0.notes).map_err(|e| e.code()), all, longest)
}

/// `PqzCore.entryRefOf`.
pub(super) fn entry_ref(from: &W, counter: u64) -> W {
    let tag = scaas_ua::keccak256(b"SCAAS-PQZ-ENTRY-V1");
    let n = |n: u64| U256::from(n).to_be_bytes::<32>();
    let (uid, token) = (token().chain_uid, TOKEN.into_word().0);
    let id = [tag, n(CHAIN_ID), uid, token, *from, n(counter)];
    scaas_ua::keccak256(&id.concat())
}
pub(super) fn token() -> PqzPoolToken {
    PqzPoolToken {
        chain_uid: hex::decode(uid()).unwrap().try_into().unwrap(),
        token: TOKEN.into_array(),
        set: ph::PoolSet::from_name(pqz_ffi::stmt::SET).unwrap(),
        matrix: ph::PoolMatrix::Mds,
        pool_psid: pqz_ffi::stmt::pool::PQZH_POOL_ID_MDS,
    }
}

pub(super) fn token_words() -> Value {
    let t = token();
    json!({"chainUid": hex::encode_prefixed(t.chain_uid), "token": low(TOKEN), "set": pqz_ffi::stmt::SET, "hashMatrix": 0,
        "poolPsid": hex::encode_prefixed(t.pool_psid)})
}

fn free(cmd: &str, body: Value) -> Value {
    super::door::free(cmd, &body, &PqzPoolHandles::default()).unwrap()
}

fn root_of(a: &Value) -> PqzPoolDigest {
    let b = hex::decode(a["root"].as_str().unwrap()).unwrap();
    PqzPoolDigest {
        w0: U256::from_be_slice(&b[..32]),
        w1: U256::from_be_slice(&b[32..]),
    }
}

impl Served {
    /// Where the PQZ key of `ua` is, at every version.
    fn key_ptr(&self, ua: &[u8]) -> Address {
        let apart = self.keyed_apart.iter().find(|(of, _)| of == ua);
        apart.map_or(KEY_PTR, |(_, ptr)| *ptr)
    }
    /// The current-key word of `ua`.
    fn key_word(&self, ua: &[u8]) -> [u8; 128] {
        let mut word = [0u8; 128];
        if let Some(v) = self.keyed {
            let ptr = self.key_ptr(ua);
            word[24..32].copy_from_slice(&v.to_be_bytes());
            word[44..64].copy_from_slice(ptr.as_slice());
            (word[95], word[127]) = (7, 1);
        }
        word
    }
    fn root(&self) -> PqzPoolDigest {
        let l: Vec<String> = self
            .leaves
            .iter()
            .map(|d| hex::encode_prefixed(el(d)))
            .collect();
        let pages: Vec<&[String]> = l.chunks(100).collect();
        root_of(&free(
            "poolLeafTree",
            json!({"token": token_words(), "pages": pages}),
        ))
    }
    /// The association tree's root by the token's own step (PQP-0014), its completions with it.
    fn assoc(&self) -> PqzPoolDigest {
        let public = |d: &PqzPoolDepositRecord| self.step == 1 || d.source == 2;
        let l: Vec<Value> = self
            .deposits
            .iter()
            .map(|d| json!({"public": public(d), "excluded": d.excluded}))
            .collect();
        let pages: Vec<&[Value]> = l.chunks(100).collect();
        let done: Vec<Value> = match self.step {
            1 => vec![],
            _ => self
                .completions
                .iter()
                .map(|n| json!({"depositNo": n, "excluded": self.deposits[*n as usize].excluded}))
                .collect(),
        };
        let b =
            json!({"token": token_words(), "step": self.step, "pages": pages, "completions": done});
        root_of(&free("poolAssociationTree", b))
    }
    fn view(&self, d: &[u8], head: bool, note: &dyn Fn(String)) -> Option<Vec<u8>> {
        let ring = |l: &[PqzPoolDigest]| {
            let mut r: [PqzPoolDigest; 30] = Default::default();
            for (i, x) in l.iter().enumerate() {
                r[i % 30] = x.clone();
            }
            r
        };
        let run = |what: &str, from: u64, n: u64, len: usize| {
            if n != 0 {
                note(format!("{what} {from}+{n}"));
            }
            let from = from as usize;
            from.min(len)..(from + n as usize).min(len)
        };
        let sel: [u8; 4] = d[..4].try_into().unwrap();
        let of = |call: &str| sel == scaas_ua::keccak256(call.as_bytes())[..4];
        Some(match sel {
            poolOnCall::SELECTOR => poolOnCall::abi_encode_returns(&true),
            // the verifier of an epoch: the epoch in its last byte
            _ if of("verifierAt(uint32)") => [&[0xe0; 31][..], &d[35..36]].concat(),
            poolConfigCall::SELECTOR => poolConfigCall::abi_encode_returns(&PqzPoolConfig {
                ragequitMode: if self.creator { 1 } else { 2 },
                associationMode: self.association,
                // PQP-0003: a token whose hidden withdraw is one transaction has no link
                auditorLink: self.auditor.is_some() && self.form == 2 && !self.unlinked,
                ..Default::default()
            }),
            poolPsidCall::SELECTOR => token().pool_psid.to_vec(),
            poolAssocStepCall::SELECTOR => poolAssocStepCall::abi_encode_returns(&self.step),
            poolWithdrawFormCall::SELECTOR => poolWithdrawFormCall::abi_encode_returns(&self.form),
            poolRootsCall::SELECTOR => {
                let mut r = self.root();
                if self.false_root == 1 {
                    r.w1 = U256::from(5);
                }
                poolRootsCall::abi_encode_returns(&poolRootsReturn {
                    roots: ring(&[r]),
                    rootCount: 1,
                })
            }
            poolAssocRootsCall::SELECTOR => {
                let on = self.association == 1;
                let mut r: Vec<PqzPoolDigest> = on.then(|| self.assoc()).into_iter().collect();
                if self.false_root == 2 {
                    r[0].w1 = U256::from(5);
                }
                // the ring's first root is its creation's, each completion moves it on
                if let Some(now) = r.first().cloned() {
                    r.resize(1 + self.completions.len(), now);
                }
                poolAssocRootsCall::abi_encode_returns(&poolAssocRootsReturn {
                    roots: ring(&r),
                    rootCount: r.len() as u64,
                    assocEpoch: self.epoch,
                })
            }
            poolAspRootsCall::SELECTOR => {
                let late = self.asp_head.iter().filter(|_| head);
                let l: Vec<PqzPoolDigest> = self
                    .asp
                    .iter()
                    .chain(late)
                    .map(|e| PqzPoolDigest {
                        w0: U256::from_be_slice(&e[..32]),
                        w1: U256::from_be_slice(&e[32..]),
                    })
                    .collect();
                if head {
                    note("asp head".into());
                }
                poolAspRootsCall::abi_encode_returns(&poolAspRootsReturn {
                    roots: ring(&l),
                    aspSeq: l.len() as u64,
                })
            }
            poolNextIndexCall::SELECTOR => be(self.leaves.len()),
            poolReservedLeavesCall::SELECTOR => {
                be(self.deposits.iter().filter(|d| d.status == SUNK).count())
            }
            poolDepositCountCall::SELECTOR => be(self.deposits.len()),
            poolDeliveryCountCall::SELECTOR => be(self.deliveries.len()),
            poolLeavesCall::SELECTOR => {
                let c = poolLeavesCall::abi_decode(d).unwrap();
                let r = run("leaves", c.from, c.count, self.leaves.len());
                poolLeavesCall::abi_encode_returns(&self.leaves[r].to_vec())
            }
            poolDepositsCall::SELECTOR => {
                let c = poolDepositsCall::abi_decode(d).unwrap();
                let r = run("deposits", c.from, c.count, self.deposits.len());
                let mut l = self.deposits[r].to_vec();
                if let (true, 0, Some(d)) = (head, c.from, &self.deposit_head) {
                    l[0] = d.clone();
                }
                poolDepositsCall::abi_encode_returns(&l)
            }
            poolDeliveriesCall::SELECTOR => {
                let c = poolDeliveriesCall::abi_decode(d).unwrap();
                let r = run("deliveries", c.from, c.count, self.deliveries.len());
                poolDeliveriesCall::abi_encode_returns(&self.deliveries[r].to_vec())
            }
            poolCompletionsCall::SELECTOR => {
                let c = poolCompletionsCall::abi_decode(d).unwrap();
                let r = run("completions", c.from, c.count, self.completions.len());
                poolCompletionsCall::abi_encode_returns(&poolCompletionsReturn {
                    depositNos: self.completions[r].to_vec(),
                    completionCount: self.completions.len() as u64,
                })
            }
            poolSpendsCall::SELECTOR => {
                let c = poolSpendsCall::abi_decode(d).unwrap();
                let r = run("spends", c.from, c.count, self.spends.len());
                poolSpendsCall::abi_encode_returns(&poolSpendsReturn {
                    spends: self.spends[r.start..r.end - usize::from(self.short && !r.is_empty())]
                        .to_vec(),
                    spendCount: self.spends.len() as u64,
                })
            }
            poolSecondAuditorSpendsCall::SELECTOR => {
                let c = poolSecondAuditorSpendsCall::abi_decode(d).unwrap();
                let r = run("second steps", c.from, c.count, self.second_steps.len());
                poolSecondAuditorSpendsCall::abi_encode_returns(&poolSecondAuditorSpendsReturn {
                    records: self.second_steps[r].to_vec(),
                    spendCount: self.spends.len() as u64,
                })
            }
            secondAuditorOfCall::SELECTOR => {
                note("second auditor".into());
                let (r, _) = self.second.get(&d[4..36])?;
                secondAuditorOfCall::abi_encode_returns(r)
            }
            secondAuditorTaxedEntryCall::SELECTOR => {
                note("second auditor's taxed entry".into());
                let (r, t) = self.second.get(&d[4..36])?;
                secondAuditorTaxedEntryCall::abi_encode_returns(&secondAuditorTaxedEntryReturn {
                    blob: r.blob,
                    split: r.split,
                    record: t.clone()?,
                    landing: TaxedLanding {
                        termsVersion: 1,
                        minAmtVersion: 1,
                        feeFloorsVersion: 1,
                        fee: 0,
                        verifierFee: 0,
                    },
                })
            }
            auditorUAOfCall::SELECTOR => self.sunk_for.to_vec(),
            paymentKemCountCall::SELECTOR => {
                self.kem_reads.fetch_add(1, Ordering::SeqCst);
                be(self.kems.len())
            }
            paymentKemVersionsCall::SELECTOR => {
                let v = self.kems.iter().map(|k| k.0).collect();
                paymentKemVersionsCall::abi_encode_returns(&v)
            }
            paymentKemAtCall::SELECTOR => {
                let c = paymentKemAtCall::abi_decode(d).unwrap();
                let k = self.kems.iter().find(|k| k.0 == c.version).unwrap();
                paymentKemAtCall::abi_encode_returns(&paymentKemAtReturn {
                    kem: KemKey {
                        scheme: 0,
                        mlkemEk: Default::default(),
                        x25519: B256::ZERO,
                    },
                    kemPkHash: k.1.into(),
                    sig: Default::default(),
                })
            }
            pqzKeyLatestCall::SELECTOR => be(1),
            pqzKeyAtCall::SELECTOR => pqzKeyAtCall::abi_encode_returns(&pqzKeyAtReturn {
                ptr: match self.unkeyed == Some(pqzKeyAtCall::abi_decode(d).unwrap().version) {
                    true => Address::ZERO,
                    false => self.key_ptr(&d[4..36]),
                },
                pqzPopHash: B256::ZERO,
                proven: true,
            }),
            pqzScopedKeyLatestCall::SELECTOR => be(1),
            pqzScopedKeyAtCall::SELECTOR => {
                pqzScopedKeyAtCall::abi_encode_returns(&pqzScopedKeyAtReturn {
                    ptr: self.key_ptr(&d[4..36]),
                    pqzPopHash: B256::ZERO,
                    proven: true,
                })
            }
            _ if of("pqzRotationCount()") || of("pqzScopedRotationCount(address)") => {
                be(self.rotated.len())
            }
            // `(scope,) start, n`: the last two words
            _ if of("pqzRotationPage(uint256,uint256)")
                || of("pqzScopedRotationPage(address,uint256,uint256)") =>
            {
                let at = |back: usize| {
                    U256::from_be_slice(&d[d.len() - back..d.len() - back + 32]).to::<usize>()
                };
                let page = &self.rotated[at(64)..at(64) + at(32)];
                let page: Vec<B256> = page.iter().map(B256::from).collect();
                page.abi_encode()
            }
            _ if of("pqzKeyOf(bytes32)") || of("pqzScopedKeyOf(bytes32,address)") => {
                self.key_word(&d[4..36]).to_vec()
            }
            _ if of("pqzOpenKemAt(bytes32,address,uint64)") => match self
                .open_kem_apart
                .iter()
                .find(|(ua, _)| d[4..36] == ua[..])
                .map_or(&self.open_kem, |(_, k)| k)
                .split_first()
            {
                None => KemKey {
                    scheme: 0,
                    mlkemEk: Default::default(),
                    x25519: B256::ZERO,
                },
                Some((scheme, k)) => KemKey {
                    scheme: *scheme,
                    mlkemEk: k[..k.len() - 32].to_vec().into(),
                    x25519: B256::from_slice(&k[k.len() - 32..]),
                },
            }
            .abi_encode(),
            _ if d[..] == crate::op::nonce_call("pqz", &OWNER_UA, U256::ZERO, None)[..] => {
                be(self.nonce)
            }
            _ => return None,
        })
    }
}

/// Where every PQZ key of the fake registry is.
pub(super) const KEY_PTR: Address = Address::repeat_byte(0x4b);
/// The code there: the key of [`World::keyed`].
fn key_code() -> String {
    static CODE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let key = || wallet(PAYEE).pqz_key(0, 0).unwrap().pk();
    let code = || hex::encode_prefixed([&[0u8][..], &key()].concat());
    CODE.get_or_init(code).clone()
}
/// Where the blob of a hidden deposit is.
pub(super) fn blob_ptr(no: u64) -> Address {
    let mut a = [0xb1; 20];
    a[12..].copy_from_slice(&no.to_be_bytes());
    a.into()
}

/// Where the hidden payout under a nullifier key is.
pub(super) fn payout_ptr(key: &W) -> Address {
    Address::from_slice(&key[12..])
}

fn be(n: usize) -> Vec<u8> {
    U256::from(n).to_be_bytes::<32>().to_vec()
}

pub(super) async fn node(s: Served) -> Node {
    let (c, log, s) = (fake(), Log::default(), Arc::new(Mutex::new(s)));
    let env = ChainEnv {
        chain_uid: token().chain_uid,
        registry: REG.into_array(),
        gov_router: [0; 20],
        smart_key_account_impl: [0; 20],
        hedera: false,
        deps: vec![],
        params: vec![],
    };
    let mut rec = [0u8; 32];
    (rec[29], rec[31]) = (4, 1);
    {
        let mut c = c.lock().unwrap();
        let code = hex::encode_prefixed(clone_runtime(&[0xd0; 20], &env));
        c.code.insert(low(TOKEN), code);
        c.code.insert(low(REG), "0x01".into());
        // a version the registry answers has its key, whether or not it is anyone's current one
        c.code.insert(low(KEY_PTR), key_code());
        let slot = hex::encode_prefixed(rec_slot(&TOKEN.into_array()));
        c.storage
            .insert((low(FACTORY), slot), hex::encode_prefixed(rec));
        let psid = hex::encode_prefixed(ns("psid"));
        c.storage.insert(
            (low(TOKEN), psid),
            hex::encode_prefixed(pqz_ffi::stmt::PQZL_ID),
        );
        let (l, s) = (log.clone(), s.clone());
        c.on_rpc = Some(Arc::new(move |c, r| {
            let note = |t: String| l.lock().unwrap().push(t);
            let p = &r["params"];
            let mut s = s.lock().unwrap();
            let method = r["method"].as_str().unwrap();
            let state = ["eth_call", "eth_getCode", "eth_getStorageAt"].contains(&method);
            if state {
                if s.left == Some(0) {
                    return Some(
                        json!({"error": {"code": -32000, "message": "missing trie node"}}),
                    );
                }
                s.left = s.left.map(|n| n - 1);
                let at = p.as_array().unwrap().last().unwrap();
                let at = at["blockHash"]
                    .as_str()
                    .and_then(fake_chain::number_of_hash);
                s.blocks.extend(at);
            }
            let hash = |v: &Value| v["blockHash"].as_str().and_then(fake_chain::number_of_hash);
            match method {
                // how a read at the head finds it: the node's own answer, one block on
                "eth_blockNumber" => {
                    c.head += u64::from(s.moving);
                    None
                }
                "eth_getBlockByNumber" => {
                    let n = p[0].as_str()?.trim_start_matches("0x");
                    let n = u64::from_str_radix(n, 16)
                        .ok()
                        .filter(|n| s.reorged.contains(n))?;
                    let mut b = block(c, n);
                    b["hash"] = json!(format!("0x{:064x}", 0xdead_0000u64 + n));
                    Some(json!({ "result": b }))
                }
                "eth_getStorageAt" => {
                    let slot = p[1].as_str()?.trim_start_matches("0x");
                    let slot = hex::decode(format!("{slot:0>64}")).unwrap();
                    let at: W = slot[..].try_into().unwrap();
                    // the last entry of a key is what its records hold
                    let held = |r: &PqzPoolSpendRecord| written::word(r, &at);
                    if let Some(w) = s.spends.iter().rev().find_map(held) {
                        return Some(json!({"result": hex::encode_prefixed(w)}));
                    }
                    let sunk = |n: &u64| sink_slot(*n)[..] == slot[..];
                    let no = (0..s.deposits.len() as u64).find(sunk)?;
                    note(format!("sink {no}"));
                    let mut w = [0u8; 32];
                    // `PqzPoolStore.SinkCredit`: the blob lowest, then the places of `P(u)` and `P(v_t)` in it
                    w[12..].copy_from_slice(blob_ptr(no).as_slice());
                    w[10..12].copy_from_slice(&16u16.to_be_bytes());
                    w[8..10].copy_from_slice(&(16 + PKP as u16).to_be_bytes());
                    if let Some(x) = s.sink_byte.and_then(|i| w.get_mut(i)) {
                        *x ^= 1;
                    }
                    Some(json!({"result": hex::encode_prefixed(w)}))
                }
                "eth_getCode" => {
                    let a: Address = p[0].as_str()?.parse().ok()?;
                    if ![TOKEN, REG].contains(&a) {
                        note(format!("code {}", low(a)));
                    }
                    let code = c.code.get(&low(a)).cloned();
                    let blob = || hex::encode_prefixed(vec![0; s.blob.unwrap_or(1)]);
                    Some(json!({"result": code.unwrap_or_else(blob)}))
                }
                "eth_getTransactionByHash" => {
                    note("transaction".into());
                    let t = s.txs.get(p[0].as_str()?).cloned();
                    Some(json!({"result": t}))
                }
                "eth_getTransactionReceipt" if !s.txs.is_empty() => {
                    let r = s.receipts.get(p[0].as_str()?).cloned();
                    Some(json!({"result": r}))
                }
                "eth_call" => {
                    let d = p[0]["input"].as_str().or(p[0]["data"].as_str())?;
                    let d = hex::decode(d).unwrap();
                    let Some(to) = p[0]["to"].as_str() else {
                        // a batch of current-key words
                        let space = super::keys::KeySpace {
                            registry: REG,
                            scope: s.scope,
                            opening: false,
                        };
                        let uas = d[space.code(&[], true).len()..].chunks(32);
                        note(format!("words of {}", uas.len()));
                        let words = uas.flat_map(|ua| s.key_word(ua));
                        let words: Vec<u8> = std::iter::once(0).chain(words).collect();
                        return Some(json!({"result": hex::encode_prefixed(words)}));
                    };
                    let to: Address = to.parse().ok()?;
                    let head = hash(&p[1]).is_some_and(|n| n > c.finalized);
                    let mut a = ([TOKEN, REG].contains(&to))
                        .then(|| s.view(&d, head, &note))
                        .flatten()?;
                    let last = l.lock().unwrap().last().cloned().unwrap_or_default();
                    if s.padded.is_some_and(|p| last.starts_with(p)) {
                        a.extend([0; 64]);
                    }
                    Some(json!({"result": hex::encode_prefixed(a)}))
                }
                _ => None,
            }
        }));
    }
    Node {
        url: serve(c.clone()).await,
        c,
        s,
        log,
    }
}

/// The scripted pool, its reader and one node that serves it.
pub(super) struct World {
    pub sim: Sim,
    pub node: Node,
    pub sdk: Arc<Sdk>,
    pub r: PqzAnonScanRequest,
    pub store: Arc<dyn SecureStore>,
    pub mem: Arc<MemoryStore>,
    /// the spend log: a key and its event, and the step As consumed
    pub spends: Vec<([u8; 32], u8)>,
    /// the spends made with a second auditor: whom each names, and its `payId`
    pub second: BTreeMap<W, (W, W)>,
    pub excluded: BTreeSet<u64>,
    /// the completion log
    pub done: Vec<u64>,
    /// the depositors: this wallet's deposits', the other ones'
    pub depositors: (W, W),
    /// the token's auditor epoch
    pub epoch: u32,
    /// whom every payout pays
    pub to: W,
}

fn sec(s: &str) -> Arc<SecretBytes> {
    Arc::new(SecretBytes::from_zeroizing(s.as_bytes().to_vec().into()).unwrap())
}

pub(super) async fn sdk_of(
    store: Arc<dyn SecureStore>,
    urls: &[&str],
    classes: &[Class],
    policy: Policy,
) -> Arc<Sdk> {
    sdk_priced(store, urls, classes, policy, Default::default()).await
}

/// The reference rows but those of a payout with a second auditor, a withdraw's two steps at one measured figure whatever the token.
pub(super) fn two_steps() -> crate::GasRows {
    let file = crate::op::gas::reference_file();
    let mut g = crate::op::gas::with_tx(crate::GasTable::parse_own(file).unwrap().rows);
    g.base.retain(|b| !b.entry.ends_with("SecondAuditor"));
    let bits = |n: u8| [3, 2, 1, 0].map(|i| n >> i & 1);
    for (e, tails) in [
        (
            "mtxPoolWithdrawStepA",
            &[",delivery=empty", ",delivery=populated"][..],
        ),
        ("mtxPoolWithdrawStepB", &[""][..]),
    ] {
        let on = |v: &Option<String>| v.as_deref().is_some_and(|v| v.contains("path=precompile"));
        let mut rows = g.base.iter();
        let row = rows.find(|b| b.entry == e && on(&b.variant)).unwrap();
        let row = row.clone();
        g.base.retain(|b| b.entry != e);
        for [a, c, l, u] in (0..16).map(bits) {
            for tail in tails {
                let mut b = row.clone();
                b.variant = Some(format!(
                    "A={a},C={c},L={l},U={u},hashMatrix=mds,path=precompile{tail}"
                ));
                g.base.push(b);
            }
        }
    }
    g
}

/// [`sdk_of`] over a chain with its own gas rows.
/// Every shape of a ragequit at the figure of the measured hidden one, a `kind` key checked for `check`; a step 2 of an `OFFCHAIN`
/// token at every association step at its measured one. `verdict`: the check of a
/// native verifier's signature; the public payout is then at its own measured figure.
pub(super) fn priced(kind: u16, check: u64, verdict: Option<u64>) -> crate::GasRows {
    let file = crate::op::gas::reference_file();
    let mut g = crate::op::gas::with_tx(crate::GasTable::parse_own(file).unwrap().rows);
    let of = |g: &crate::GasRows, payout: &str| {
        let has = |v: &str| v.contains(payout) && v.contains("path=precompile");
        let is = |v: &Option<String>| v.as_deref().is_some_and(has);
        let mut rows = g.base.iter();
        let row = rows.find(|b| b.entry == "mtxPoolRagequit" && b.kind == "pqz" && is(&b.variant));
        row.unwrap().clone()
    };
    let hidden = of(&g, "payout=hidden");
    let public = match verdict {
        Some(_) => of(&g, "payout=public"),
        None => hidden.clone(),
    };
    g.base.retain(|b| b.entry != "mtxPoolRagequit");
    for (c, u) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
        for (payout, row) in [("hidden", &hidden), ("public", &public)] {
            for path in ["precompile", "offchain"] {
                let mut b = row.clone();
                b.variant = Some(format!(
                    "payout={payout},C={c},U={u},hashMatrix=mds,path={path}"
                ));
                g.base.push(b);
            }
        }
    }
    let two = g.base.iter().find(|b| {
        let is = |v: &String| v.contains("mds") && v.contains("path=offchain");
        b.entry == "mtxPoolDepositComplete" && b.variant.as_ref().is_some_and(is)
    });
    let two = two.unwrap().clone();
    g.base.retain(|b| {
        b.entry != two.entry
            || b.variant
                .as_ref()
                .is_some_and(|v| v.contains("path=precompile"))
    });
    for step in 0..3 {
        let mut b = two.clone();
        b.variant = Some(format!("hashMatrix=mds,step={step},path=offchain"));
        g.base.push(b);
    }
    g.verify.retain(|v| v.signer == kind);
    g.verify.truncate(1);
    for v in &mut g.verify {
        (v.gas, v.margin, v.line) = (check, 0, Default::default());
    }
    if let Some(gas) = verdict {
        let mut v = g.verify[0].clone();
        (v.signer, v.gas) = (crate::op::gas::NATIVE_EVM, gas);
        g.verify.push(v);
    }
    g
}

/// A cap on regular gas that no entry of the pool fits, its proof's calldata alone above it.
pub(super) const LOW: u64 = 1_000_000;

/// Every shape of an entry whose `prepare` is held to the caps before the pages, at the figure of the dearest measured withdraw:
/// 11,500,000 regular gas, under 2^24 as it is and above it with the margin. The check of each kind a depositor may have is cheap, of a
/// `dear` one above every cap.
pub(super) fn every_shape(dear: &[u16]) -> crate::GasRows {
    use super::gas::{Entry, Modes};
    let any = super::public::By::any_holder();
    let mut g = priced(any.kinds()[0], 0, None);
    let one = g.verify[0].clone();
    let of = |k: &u16| crate::GasVerify {
        signer: *k,
        gas: if dear.contains(k) { 1 << 25 } else { 100_000 },
        ..one.clone()
    };
    g.verify = any.kinds().iter().map(of).collect();
    // the row of an entry nobody signs
    g.verify.push(crate::GasVerify {
        signer: crate::op::NATIVE_EVM,
        gas: 0,
        sig_bytes: 96,
        ..one.clone()
    });
    let mut rows = g.base.iter();
    let row = rows.find(|b| b.entry == "mtxPoolWithdraw" && b.regular == Some(11_500_000));
    let row = row.unwrap().clone();
    g.base.retain(|b| b.kind != "pqz");
    let mut seen = BTreeSet::new();
    for n in 0..96u8 {
        let on = |i: u8| n >> i & 1 == 1;
        let m = Modes {
            association: on(0),
            creator: on(1),
            link: on(2),
            audited: on(3),
            assoc_step: (n % 48) >> 4,
            offchain: n >= 48,
            ..Modes::default()
        };
        let sent = |d| {
            let delivery = Some(d);
            [
                Entry::Withdraw { delivery },
                Entry::WithdrawHidden { delivery },
                Entry::StepA { delivery },
            ]
        };
        let other = [
            Entry::StepB,
            Entry::Link,
            Entry::DepositComplete,
            Entry::Ragequit { hidden: true },
            Entry::Ragequit { hidden: false },
        ];
        for e in sent(false).into_iter().chain(sent(true)).chain(other) {
            let variant = e.variant(&m);
            if seen.insert((e.name(), variant.clone())) {
                g.base.push(crate::GasBase {
                    entry: e.name().into(),
                    variant: Some(variant),
                    ..row.clone()
                });
            }
        }
    }
    g
}

pub(super) async fn sdk_priced(
    store: Arc<dyn SecureStore>,
    urls: &[&str],
    classes: &[Class],
    policy: Policy,
    gas: crate::GasRows,
) -> Arc<Sdk> {
    sdk_over(store, urls, classes, policy, gas, vec![]).await
}

pub(super) fn at(url: &str, class: Class) -> EndpointConfig {
    EndpointConfig {
        url: url.into(),
        class,
        label: None,
        auth: None,
    }
}

/// [`sdk_priced`] with a list of gateways.
pub(super) async fn sdk_over(
    store: Arc<dyn SecureStore>,
    urls: &[&str],
    classes: &[Class],
    policy: Policy,
    gas: crate::GasRows,
    gateways: Vec<EndpointConfig>,
) -> Arc<Sdk> {
    sdk_edited(store, (urls, classes), policy, gas, gateways, |_| ()).await
}

/// [`sdk_over`], its chain profile edited.
pub(super) async fn sdk_edited(
    store: Arc<dyn SecureStore>,
    (urls, classes): (&[&str], &[Class]),
    policy: Policy,
    gas: crate::GasRows,
    gateways: Vec<EndpointConfig>,
    edit: impl FnOnce(&mut ChainProfile),
) -> Arc<Sdk> {
    let edit = |p: &mut ChainProfile, _: &mut Limits| edit(p);
    sdk_limited(store, (urls, classes), policy, gas, gateways, edit).await
}

/// [`sdk_edited`] with the SDK's own limits edited too.
pub(super) async fn sdk_limited(
    store: Arc<dyn SecureStore>,
    (urls, classes): (&[&str], &[Class]),
    policy: Policy,
    gas: crate::GasRows,
    gateways: Vec<EndpointConfig>,
    edit: impl FnOnce(&mut ChainProfile, &mut Limits),
) -> Arc<Sdk> {
    let endpoint = |(u, c): (&&str, &Class)| at(u, *c);
    let mut p = ChainProfile {
        key: "local".into(),
        family: Family::Evm,
        chain_id: Some(CHAIN_ID),
        chain_uid: uid(),
        rpc: urls
            .iter()
            .zip(classes.iter().cycle())
            .map(endpoint)
            .collect(),
        rpc_policy: policy,
        gateways,
        registry: Some(low(REG)),
        factory: Some(low(FACTORY)),
        router: None,
        finality: Finality::Finalized,
        tx_gas_cap: Some(1 << 24),
        gas,
        max_valid_secs: None,
        verifiers: vec![],
        verifier_policy: Policy::Failover,
        #[cfg(feature = "pqz")]
        pqz_signers: vec![],
        gas_opt_in: vec![],
        dexes: vec![],
        wrappers: vec![],
        tokens: vec![],
        l1_fee: None,
        pinned_reads: true,
        #[cfg(feature = "zether-anon")]
        zether_pool: None,
        disabled_kinds: vec![],
        family_params: None,
    };
    let mut limits = Limits::default();
    edit(&mut p, &mut limits);
    Sdk::open(SdkConfig {
        chain_profiles: vec![p],
        store,
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits,
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap()
}

pub(super) async fn sdk_on(store: Arc<dyn SecureStore>, urls: &[&str]) -> Arc<Sdk> {
    sdk_of(store, urls, &[Class::Named], Policy::Failover).await
}

/// The words' seed in `sdk`'s vault.
pub(super) async fn words_in(sdk: &Arc<Sdk>, words: &str) -> String {
    words_as(sdk, "main", words).await
}

/// [`words_in`] under a label of its own.
pub(super) async fn words_as(sdk: &Arc<Sdk>, label: &str, words: &str) -> String {
    wallet(words);
    let w = ImportWords {
        label: label.into(),
        words: sec(words),
        vault_passphrase: sec(PASS),
    };
    sdk.vault().import_words(w).await.unwrap().id
}

/// The first native account of the set `seed`, as a request names it for the own account, and the confirmation of it.
pub(super) fn own_account(
    sdk: &Sdk,
    seed: &str,
) -> (Option<String>, Option<crate::op::ConfirmPayerLink>) {
    let a = crate::op::quote::payer_address(sdk, &native(seed, 0)).unwrap();
    let payer = a.to_string();
    (
        Some(payer.clone()),
        Some(crate::op::ConfirmPayerLink { payer }),
    )
}

/// The native account `index` of the set `seed`.
pub(super) fn native(seed: &str, index: u32) -> crate::op::KeyRef {
    crate::op::KeyRef::Native {
        seed: seed.into(),
        network: "evm".into(),
        index,
    }
}

pub(super) fn request(seed: &str, ua: W) -> PqzAnonScanRequest {
    PqzAnonScanRequest {
        seed: seed.into(),
        ua: hex::encode_prefixed(ua),
        chain: "local".into(),
        token: low(TOKEN),
        signer: None,
        asp: None,
    }
}

impl World {
    /// An empty pool, read by the owner of `words` and `ua`: `OWNER` the depositor, `PAYEE` the one paid.
    pub(super) async fn new(creator: bool, (words, ua): (&str, W)) -> World {
        let sim = sim_of(token(), creator);
        let hash = |v: u64| {
            let h = wallet(words);
            let h = h.pqz_pool_spend(ua).unwrap();
            h.payment_kem_key(v).unwrap().kem_pk_hash()
        };
        let node = node(Served {
            creator,
            association: 1,
            step: 1,
            form: 2,
            kems: vec![(1, hash(1))],
            ..Default::default()
        })
        .await;
        let mem = MemoryStore::new();
        let store: Arc<dyn SecureStore> = mem.clone();
        let sdk = sdk_on(store.clone(), &[&node.url]).await;
        let seed = words_in(&sdk, words).await;
        let w = World {
            sim,
            node,
            sdk,
            r: request(&seed, ua),
            store,
            mem,
            spends: vec![],
            second: BTreeMap::new(),
            excluded: BTreeSet::new(),
            done: vec![],
            depositors: (OWNER_UA, OTHER),
            epoch: 0,
            to: OTHER,
        };
        // no kind of this pool has the tax round, until a test says so
        w.answers("poolTaxPsid()", &[0; 32]);
        w
    }
    /// The owner under its own key's UA, so that it signs: the deposits of this pool are that UA's.
    pub(super) async fn signing(creator: bool, kind: u16) -> (World, crate::op::KeyRef) {
        let of = Box::leak(Box::new(wallet(OWNER)));
        let ua = of.ua_key(kind, 0, 0).unwrap().ua().unwrap();
        let mut w = World::new(creator, (OWNER, ua)).await;
        w.sim.me = of.pqz_pool_spend(ua).unwrap();
        w.sim.full = w.sim.me.full_view().unwrap();
        w.depositors.0 = ua;
        let key = crate::op::KeyRef::Ua {
            seed: w.r.seed.clone(),
            kind,
            account: 0,
            index: 0,
        };
        (w, key)
    }
    pub(super) async fn owner(creator: bool) -> World {
        World::new(creator, (OWNER, OWNER_UA)).await
    }
    pub(super) async fn payee(creator: bool) -> World {
        World::new(creator, (PAYEE, PAYEE_UA)).await
    }

    /// Every UA's current PQZ key is this one, at version `v`; a later version than the first is a rotation in the lists.
    pub(super) fn keyed(&self, v: u64) {
        let mut s = self.node.s.lock().unwrap();
        if s.keyed.is_some() {
            let uas = [self.depositors.0, self.depositors.1, OWNER_UA, PAYEE_UA];
            s.rotated.extend(uas);
        }
        s.keyed = Some(v);
    }

    /// The registry has `pk` as the own key of `ua`, at the pointer of the bytes `at`.
    pub(super) fn keyed_own(&self, ua: W, at: u8, pk: &[u8]) {
        let at = Address::repeat_byte(at);
        self.node.s.lock().unwrap().keyed_apart.push((ua, at));
        let code = hex::encode_prefixed([&[0u8][..], pk].concat());
        self.node.c.lock().unwrap().code.insert(low(at), code);
    }

    /// The step A of the last spend is paid out.
    pub(super) fn step_b(&mut self) {
        self.step_b_of(self.sim.spends.last().unwrap().key);
    }
    pub(super) fn step_b_of(&mut self, key: [u8; 32]) {
        self.logged();
        let (u, v) = (vec![0; PKP], vec![0; VP]);
        self.pays(&key, &El::ZERO, [0; 16], &u, &[&v]);
        self.spends.push((key, 5));
    }
    /// The step A of the last spend, made with the second auditor `c`, is to be paid out by a step B with it.
    pub(super) fn named(&mut self, c: W) -> W {
        let key = self.sim.spends.last().unwrap().key;
        self.second.insert(key, (c, [0x1d; 32]));
        key
    }
    /// The step A under `key`, whose nullifier is `nf`, is paid out with its second auditor: zeros for its ciphertexts.
    pub(super) fn second_step_b(&mut self, key: W, nf: &El) {
        self.logged();
        let (u, v) = (vec![0; PKP], vec![0; VP]);
        self.pays(&key, nf, [0; 16], &u, &[&v, &v]);
        self.lands_second(&key);
        self.spends.push((key, 8));
    }
    /// The payout under `key` is one with the second auditor it names: its blob's count marked, its words and record written.
    fn lands_second(&self, key: &W) {
        let ((ua, pay_id), blob) = (self.second[key], payout_ptr(key));
        let mut c = self.node.c.lock().unwrap();
        let mut code = hex::decode(&c.code[&low(blob)]).unwrap();
        let copies = *code.last().unwrap();
        *code.last_mut().unwrap() |= 0x80;
        let (uid, token) = (token().chain_uid, TOKEN.into_array());
        let r = SecondAt::reference_of(&code, CHAIN_ID, &uid, &token);
        let r = r.unwrap().unwrap();
        c.code.insert(low(blob), hex::encode_prefixed(&code));
        // from the low bit: the index, the state's copy, the pool's bit, one leg, the form, the block
        let audited = u128::from(copies == 3);
        let lo = 5 | audited << 64 | 1 << 65 | 1 << 66 | 4 << 74 | 77 << 82;
        let mut meta = [0; 32];
        meta[16..].copy_from_slice(&u128::to_be_bytes(lo));
        for (slot, w) in super::pages::second_slots(&r).into_iter().zip([ua, meta]) {
            let at = (low(TOKEN), hex::encode_prefixed(slot));
            c.storage.insert(at, hex::encode_prefixed(w));
        }
        drop(c);
        let of = SecondAuditorRecord {
            secondAuditorUA: ua.into(),
            index: 5,
            stateCopy: copies == 3,
            pool: true,
            legs: 1,
            form: 4,
            landedBlock: 77,
            payId: pay_id.into(),
            keyVersion: 1,
            blob,
            ..Default::default()
        };
        self.node.s.lock().unwrap().second.insert(r, (of, None));
    }
    /// The payout under `key`, of the nullifier `nf`, is this blob, for [`OTHER`], its copies `vs` at version 1.
    fn pays(&self, key: &W, nf: &El, salt: [u8; 16], u: &[u8], vs: &[&[u8]]) {
        let b = written::payout_blob(nf, salt, u, vs, OTHER, &vec![1; vs.len()]);
        let mut c = self.node.c.lock().unwrap();
        c.code.insert(low(payout_ptr(key)), hex::encode_prefixed(b));
    }
    /// The wallet's own `n` pays [`OTHER`] `w` by a merged hidden withdraw: the blob as `scaas-ua` encrypts it, to the key that
    /// [`World::keyed`] gave every UA, the auditor's copy with it where the token has one, to a key of its own.
    pub(super) fn merged(&mut self, n: &N, w: u64, by: &PqzPoolSpend) -> N {
        self.merged_to(n, w, by, None)
    }
    /// [`World::merged`], with the second auditor `c` where one is named.
    pub(super) fn merged_to(&mut self, n: &N, w: u64, by: &PqzPoolSpend, c: Option<W>) -> N {
        self.one_step();
        let (salt, nf) = (self.sim.salt(), self.sim.nf(by, n));
        let next = self
            .sim
            .spend_with(by, n, w, How::Merged, Change::Kept, salt, None);
        let one = hex::encode_prefixed(1u64.to_be_bytes());
        let pk = hex::encode_prefixed(wallet(PAYEE).pqz_key(0, 0).unwrap().pk());
        let mut to = json!({"recipient": hex::encode_prefixed(OTHER), "keyVersion": one, "pqzKey": pk,
            "salt": hex::encode_prefixed(salt)});
        let auditor = self.node.s.lock().unwrap().auditor;
        if let Some(ua) = auditor {
            let of = to.as_object_mut().unwrap();
            of.insert("auditor".into(), hex::encode_prefixed(ua).into());
            of.insert("auditorKeyVersion".into(), one.clone().into());
            let own = self.auditor_keyed(ua);
            of.insert("auditorKey".into(), hex::encode_prefixed(&own).into());
        }
        if let Some(c) = c {
            let of = to.as_object_mut().unwrap();
            of.insert("secondAuditor".into(), hex::encode_prefixed(c).into());
            of.insert("secondAuditorKeyVersion".into(), one.into());
            let own = wallet(PAYEE).pqz_key_version(0, 0, 1).unwrap().pk();
            of.insert("secondAuditorKey".into(), hex::encode_prefixed(&own).into());
            self.keyed_own(c, 0x4d, &own);
        }
        let keys = PqzPoolPayoutKeys::read(&to).unwrap();
        let p = by.vectors_payout(&token(), PqzPoolPayoutOp::Withdraw, &nf, &keys, w);
        let e = p.unwrap().enc;
        let vs: Vec<Vec<u8>> = e.vs.iter().map(|v| pack(&v[..]).unwrap()).collect();
        let vs: Vec<&[u8]> = vs.iter().map(|v| &v[..]).collect();
        let (key, nf) = (key_of(&nf), el(&digest(&nf)));
        self.pays(&key, &nf, salt, &pack(&e.u[..]).unwrap(), &vs);
        if let Some(c) = c {
            self.named(c);
            self.lands_second(&key);
        }
        next
    }
    /// The registry has a key of its own as the auditor `ua`'s, not the one [`World::keyed`] gave every UA; it.
    pub(super) fn auditor_keyed(&self, ua: W) -> Vec<u8> {
        let own = wallet(OWNER).pqz_key_version(0, 0, 1).unwrap().pk();
        self.keyed_own(ua, 0x4c, &own);
        own
    }
    /// The token's hidden withdraw is one transaction: `poolWithdrawForm()` 1, which PQP-0003 allows with no association mode alone.
    pub(super) fn one_step(&self) {
        let mut s = self.node.s.lock().unwrap();
        (s.form, s.association) = (1, 0);
    }
    /// The link of `key`'s spend is `l`, landed.
    pub(super) fn linked(&mut self, key: W, l: PqzPoolLinkRecord) {
        self.logged();
        self.spends.push((key, 4));
        self.node.s.lock().unwrap().links.insert(key, l);
    }
    /// The token's one auditor so far is `ua`; under `scope` an `OFFCHAIN` token's: the shared scope 0 with its opening, as
    /// CTR-PQZ-0037 has it, or the token's own without one.
    pub(super) fn audited(&self, ua: W, scope: Option<Address>) {
        let mut mode = [0u8; 32];
        (mode[10], mode[9]) = (2, scope.is_some().into());
        if let Some(scope) = scope {
            let class = match scope.is_zero() {
                true => "pqzOpening",
                false => "pqzOwnKey",
            };
            let sets = |i: &usize| {
                let mut w = [0; 32];
                w[*i] = 1;
                crate::confidential::pqz::field(&w, class) == 1
            };
            mode[(0..32).find(sets).unwrap()] = 1;
        }
        let mut c = self.node.c.lock().unwrap();
        for (slot, w) in [(ns("disclosureMode"), mode), (ns("auditorUA"), ua)] {
            let at = (low(TOKEN), hex::encode_prefixed(slot));
            c.storage.insert(at, hex::encode_prefixed(w));
        }
        drop(c);
        let mut s = self.node.s.lock().unwrap();
        (s.auditor, s.scope) = (Some(ua), scope);
    }
    /// The own-key token of [`World::audited`] has the opening too.
    pub(super) fn opens(&self) {
        self.opening(1);
    }
    fn opening(&self, on: u8) {
        let (slot, byte, _) = crate::confidential::verdict::slot_of("pqzOpening");
        let mut c = self.node.c.lock().unwrap();
        let at = (low(TOKEN), hex::encode_prefixed(slot));
        let mut w: W = hex::decode(&c.storage[&at]).unwrap().try_into().unwrap();
        w[31 - byte] = on;
        c.storage.insert(at, hex::encode_prefixed(w));
    }
    /// It has none, as before [`World::opens`].
    pub(super) fn closes(&self) {
        self.opening(0);
    }
    /// The token's auditor is `ua` from here on: the next epoch, the earlier one's kept under its own.
    pub(super) fn audited_next(&mut self, ua: W) {
        use crate::confidential::verdict::slot_of;
        use crate::confidential::words::{be as word, map_slot};
        let (slot, byte, _) = slot_of("auditorEpoch");
        let mut c = self.node.c.lock().unwrap();
        let at = |slot: W| (low(TOKEN), hex::encode_prefixed(slot));
        let old = c.storage[&at(ns("auditorUA"))].clone();
        let of = map_slot(&word(self.epoch.into()), &ns("auditorUAs[E]"));
        c.storage.insert(at(of), old);
        c.storage
            .insert(at(ns("auditorUA")), hex::encode_prefixed(ua));
        self.epoch += 1;
        let mut w: W = hex::decode(&c.storage[&at(slot)])
            .unwrap()
            .try_into()
            .unwrap();
        w[31 - byte] = self.epoch as u8;
        c.storage.insert(at(slot), hex::encode_prefixed(w));
        drop(c);
        self.node.s.lock().unwrap().auditor = Some(ua);
    }
    /// The token is an `OFFCHAIN` one from here on, its verifier the native account `by`; `None`: a `PRECOMPILE` one again.
    pub(super) fn verified(&self, by: Option<W>) {
        use crate::confidential::verdict::slot_of;
        let mut c = self.node.c.lock().unwrap();
        let (slot, b, _) = slot_of("pqzVerifyMode");
        let at = |slot: W| (low(TOKEN), hex::encode_prefixed(slot));
        let mut w = [0u8; 32];
        if let Some(held) = c.storage.get(&at(slot)) {
            w = hex::decode(held).unwrap().try_into().unwrap();
        }
        w[31 - b] = by.is_some().into();
        c.storage.insert(at(slot), hex::encode_prefixed(w));
        let ua = at(slot_of("pqzVerifierUA").0);
        c.storage
            .insert(ua, hex::encode_prefixed(by.unwrap_or_default()));
    }
    /// An `OFFCHAIN` token of its own key, its verifier `by`, whose signatures the registry takes.
    pub(super) fn offchain(&self, by: W) {
        self.verified(Some(by));
        self.own_key();
        let auth = "requireAuthorized(bytes32,bytes32,bytes32,(bytes,bytes,(uint16,(uint16,bytes)[],bytes)[]))";
        let auth = fake_chain::keccak_hex(auth.as_bytes())[..10].to_owned();
        let mut c = self.node.c.lock().unwrap();
        c.answers.push((low(REG), auth, "0x".to_owned()));
    }
    /// The token answers its view `view` with `word`, whatever it is asked about.
    pub(super) fn answers(&self, view: &str, word: &W) {
        let of = fake_chain::keccak_hex(view.as_bytes())[..10].to_owned();
        let mut c = self.node.c.lock().unwrap();
        c.answers.push((low(TOKEN), of, hex::encode_prefixed(word)));
    }
    /// It takes a proof by its hash, or whole (CTR-PQZ-0082).
    pub(super) fn hash_carry(&self, hash: bool) {
        let at = crate::confidential::verdict::slot_of("pqzVerifyMode").0;
        let mut c = self.node.c.lock().unwrap();
        let slot0 = c.storage.get_mut(&(low(TOKEN), hex::encode_prefixed(at)));
        let slot0 = slot0.unwrap();
        slot0.replace_range(2..4, if hash { "01" } else { "00" });
    }
    /// The `OFFCHAIN` token of [`World::verified`] reads each UA's key of its own scope.
    pub(super) fn own_key(&self) {
        let (slot, byte, _) = crate::confidential::verdict::slot_of("pqzOwnKey");
        let mut c = self.node.c.lock().unwrap();
        let at = (low(TOKEN), hex::encode_prefixed(slot));
        let mut w: W = hex::decode(&c.storage[&at]).unwrap().try_into().unwrap();
        w[31 - byte] = 1;
        c.storage.insert(at, hex::encode_prefixed(w));
        drop(c);
        self.node.s.lock().unwrap().scope = Some(TOKEN);
    }
    pub(super) fn logged(&mut self) {
        for s in &self.sim.spends {
            if !self.spends.iter().any(|(k, _)| *k == s.key) {
                let event = match (self.second.contains_key(&s.key), s.kind) {
                    (true, 3) => 7,
                    (true, _) => 9,
                    (false, k) => k,
                };
                self.spends.push((s.key, event));
            }
        }
    }

    /// `s`'s lists as the scripted pool now stands.
    pub(super) fn onto(&mut self, s: &mut Served) {
        self.logged();
        let h = &self.sim.hist;
        s.leaves = h.leaves.values().map(digest).collect();
        s.deposits = h
            .deposits
            .iter()
            .map(|(no, d)| {
                let own = self.sim.own.iter().find(|o| o.deposit_no == *no);
                let depositor = own.map_or(self.depositors.1, |_| self.depositors.0);
                let salt = own.map_or([0xd0; 16], |o| o.salt);
                let of = digest(&d.commitment);
                let mut r = match d.source {
                    2 => {
                        let v = own.map_or(1, |o| o.denomination);
                        written::public_deposit(depositor, of, salt, v, d.leaf_index)
                    }
                    _ => {
                        let entry = entry_ref(&depositor, *no);
                        let mut r = written::hidden_deposit(depositor, of, salt, (entry, *no, 1));
                        if d.status == 2 {
                            written::complete(&mut r, d.leaf_index);
                        }
                        r
                    }
                };
                r.excluded = self.excluded.contains(no);
                if r.excluded {
                    r.excludeRef = B256::repeat_byte(0x5e);
                }
                r
            })
            .collect();
        let landed = h
            .deposits
            .iter()
            .filter(|(_, d)| d.source == 1 && d.status == 2);
        let landed: Vec<u64> = landed.map(|(n, _)| *n).collect();
        self.done.retain(|n| landed.contains(n));
        for n in landed {
            if !self.done.contains(&n) {
                self.done.push(n);
            }
        }
        s.completions.clone_from(&self.done);
        s.deliveries = h
            .deliveries
            .iter()
            .map(|d| PqzPoolDeliveryRecord {
                leafIndex: d.leaf_index,
                depositNo: d.deposit_no,
                delivery: PqzPoolDelivery {
                    kemScheme: d.kem_scheme,
                    kemCt: d.kem_ct.clone().into(),
                    sealedNote: d.sealed_note.clone().into(),
                    creatorMemo: d.creator_memo.clone().into(),
                },
            })
            .collect();
        let mut state: BTreeMap<W, PqzPoolSpendRecord> = BTreeMap::new();
        for (key, event) in &self.spends {
            let r = self.record(key, *event, s.links.get(key), state.remove(key));
            state.insert(*key, r);
        }
        let entry = |(key, event): &(W, u8)| PqzPoolSpendRecord {
            spendEvent: *event,
            ..state[key].clone()
        };
        s.spends = self.spends.iter().map(entry).collect();
        let own = |r: &mut PqzPoolSpendRecord| match self.second.get(&r.key.0) {
            Some((ua, pay_id)) if r.nullifier.kind == 4 => PqzPoolStepASecondAuditorRecord {
                stepA: std::mem::take(&mut r.stepA),
                secondAuditorUA: ua.into(),
                payId: pay_id.into(),
            },
            _ => Default::default(),
        };
        s.second_steps = s.spends.iter_mut().map(own).collect();
    }

    /// The record under `key` after its entry `event`, `was` what stood there.
    fn record(
        &self,
        key: &W,
        event: u8,
        link: Option<&PqzPoolLinkRecord>,
        was: Option<PqzPoolSpendRecord>,
    ) -> PqzPoolSpendRecord {
        if let Some(mut r) = was {
            match event {
                4 => written::link(&mut r, link.unwrap()),
                _ => written::step_b(&mut r, event, payout_ptr(key)),
            }
            return r;
        }
        let w = self.sim.spends.iter().find(|s| s.key == *key).unwrap();
        let first = written::First {
            key: *key,
            change: w.change_index,
            fee: w.fee,
            salt: w.salt,
            v_memo: w.v_memo,
        };
        let link = link.map(|l| written::Linked {
            commit: l.linkCommit.clone(),
            fee: l.feeL,
            epoch: l.auditorEpoch,
            fee_recipient: [0xfe; 32],
        });
        let mut r = match w.kind {
            1 if w.hidden => written::merged(first, payout_ptr(key), self.epoch),
            1 => written::withdraw(first, w.w, self.to, link.as_ref()),
            2 => written::ragequit(*key, w.salt, w.w),
            _ => {
                let owed = written::Owed {
                    cw: digest(&w.cw),
                    to: self.to,
                    w_memo: w.w_memo,
                    fee_b: w.fee_b,
                    epoch: self.epoch,
                };
                written::step_a(first, &owed, link.as_ref())
            }
        };
        if self.second.contains_key(key) {
            written::seconded(&mut r);
        }
        r
    }

    /// The scripted pool as it stands is the chain's at a later final block.
    pub(super) fn land(&mut self) {
        let s = self.node.s.clone();
        self.onto(&mut s.lock().unwrap());
        self.later();
    }
    pub(super) fn later(&self) {
        let mut c = self.node.c.lock().unwrap();
        (c.finalized, c.head) = (c.finalized + 2, c.finalized + 4);
    }

    pub(super) async fn try_scan(&self) -> Result<PqzAnonNotes, SdkError> {
        self.sdk.confidential().pqz_anon_scan(self.r.clone()).await
    }
    pub(super) async fn scan(&self) -> PqzAnonNotes {
        self.try_scan().await.unwrap()
    }
    pub(super) async fn notes(&self) -> PqzAnonNotes {
        self.sdk
            .confidential()
            .pqz_anon_notes(self.r.clone())
            .await
            .unwrap()
    }
    /// A wallet of the same words that kept nothing, over the same node: what a restore finds.
    pub(super) async fn restored(&self, words: &str) -> PqzAnonNotes {
        let sdk = sdk_on(MemoryStore::new(), &[&self.node.url]).await;
        let seed = words_in(&sdk, words).await;
        let r = PqzAnonScanRequest {
            seed,
            ..self.r.clone()
        };
        sdk.confidential().pqz_anon_scan(r).await.unwrap()
    }
    /// `sdk`'s scan for this world's reader, of `words`.
    pub(super) async fn by(&self, sdk: &Arc<Sdk>, words: &str) -> Result<PqzAnonNotes, SdkError> {
        let seed = words_in(sdk, words).await;
        let r = PqzAnonScanRequest {
            seed,
            ..self.r.clone()
        };
        sdk.confidential().pqz_anon_scan(r).await
    }
    /// Another node of the same state.
    pub(super) async fn second(&self) -> Node {
        let s = self.node.s.lock().unwrap().clone();
        let n = node(s).await;
        let at = self.node.c.lock().unwrap().finalized;
        let (code, storage, logs) = {
            let c = self.node.c.lock().unwrap();
            (c.code.clone(), c.storage.clone(), c.logs.clone())
        };
        let mut c = n.c.lock().unwrap();
        (c.finalized, c.head) = (at, at + 2);
        (c.code, c.storage, c.logs) = (code, storage, logs);
        drop(c);
        n
    }
    /// The same wallet's store under another SDK over `urls`.
    pub(super) async fn reopen(&mut self, urls: &[&str], policy: Policy) {
        self.sdk = sdk_of(self.store.clone(), urls, &[Class::Named], policy).await;
        let pass = Unlock::Passphrase(sec(PASS));
        self.sdk
            .vault()
            .unlock(self.r.seed.clone(), pass)
            .await
            .unwrap();
    }
    /// The same wallet on a chain that serves no `finalized` block: its chain profile's final block is 2 below the head.
    pub(super) async fn by_depth(&mut self) {
        {
            let mut c = self.node.c.lock().unwrap();
            let served = c.on_rpc.take().unwrap();
            c.on_rpc = Some(Arc::new(move |c, r| {
                let tag = r["method"] == "eth_getBlockByNumber" && r["params"][0] == "finalized";
                match tag {
                    true => Some(json!({ "result": null })),
                    false => served(c, r),
                }
            }));
        }
        let (urls, classes) = ([&*self.node.url], [Class::Named]);
        let (store, none) = (self.store.clone(), Default::default());
        self.sdk = sdk_edited(
            store,
            (&urls, &classes),
            Policy::Failover,
            none,
            vec![],
            |p| p.finality = Finality::Depth(2),
        )
        .await;
        let pass = Unlock::Passphrase(sec(PASS));
        let v = self.sdk.vault();
        v.unlock(self.r.seed.clone(), pass).await.unwrap();
    }
    /// The same wallet over the gateways at `urls`, its pool not yet opened.
    pub(super) async fn over(&mut self, urls: &[String]) {
        self.over_at(urls, Default::default()).await;
    }
    /// [`World::over`] with the chain's own gas rows.
    pub(super) async fn over_at(&mut self, urls: &[String], gas: crate::GasRows) {
        self.over_edited(urls, gas, |_| ()).await;
    }
    /// [`World::over_at`] on a chain that takes `cap` regular gas a transaction, its rows [`every_shape`].
    pub(super) async fn capped(&mut self, urls: &[String], cap: u64, dear: &[u16]) {
        self.node.c.lock().unwrap().block_gas_limit = 1 << 27;
        let to = |p: &mut ChainProfile| p.tx_gas_cap = Some(cap);
        self.over_edited(urls, every_shape(dear), to).await;
    }
    /// [`World::over_at`], the chain profile edited.
    pub(super) async fn over_edited(
        &mut self,
        urls: &[String],
        gas: crate::GasRows,
        edit: impl FnOnce(&mut ChainProfile),
    ) {
        let (store, node) = (self.store.clone(), self.node.url.clone());
        let named = [Class::Named];
        self.sdk = sdk_edited(
            store,
            (&[&node], &named),
            Policy::Failover,
            gas,
            urls.iter().map(|u| at(u, Class::Named)).collect(),
            edit,
        )
        .await;
        let pass = Unlock::Passphrase(sec(PASS));
        let v = self.sdk.vault();
        v.unlock(self.r.seed.clone(), pass).await.unwrap();
    }
    /// The request of the scripted lines' payee, as text.
    pub(super) fn request_of_the_payee(&self) -> String {
        let p = &self.sim.payee;
        let read = PqzPoolIssueRead {
            kem_pk_hash: p.payment_kem_key(1).unwrap().kem_pk_hash(),
            record: None,
            reads_agreed: true,
        };
        let q = p.issue_request(&token(), 1, 5, &read, None).unwrap();
        q.to_string()
    }
    /// What the payer sends again of the delivery of `at` (PQP-0039), as the opening `pqz_anon_import_opening` takes.
    pub(super) fn resend(&self, at: usize) -> String {
        let (d, t) = (&self.sim.hist.deliveries[at], token());
        let x = |b: &[u8]| hex::encode_prefixed(b);
        json!({"chainUid": x(&t.chain_uid), "token": x(&t.token), "depositNo": x(&d.deposit_no.to_be_bytes()),
            "leafIndex": x(&d.leaf_index.to_be_bytes()), "kemVersion": x(&1u64.to_be_bytes()), "kemCt": x(&d.kem_ct),
            "sealedNote": x(&d.sealed_note)})
        .to_string()
    }
    /// What a payer sends for the note `n` as the change at its leaf, whatever its deposit's own delivery is.
    pub(super) fn sent_at_its_leaf(&self, n: &N, of: (u64, u32)) -> String {
        let (q, t, h) = (self.sim.request(of.0, of.1), token(), self.sim.hist.hash());
        let leaf = h.leaf(n.v, n.beta, n.no, &h.pre(&n.a, &n.rho));
        let note = PqzPoolNote {
            v: n.v,
            beta: n.beta,
            rho: n.rho,
            deposit_no: n.no.into(),
            seed_leg: [0; 32],
        };
        let id = MemoId::Deposit([9; 16]);
        let d = self
            .sim
            .me
            .vectors_seal_os(&q, &t, &note, &leaf, &id)
            .unwrap();
        let x = |b: &[u8]| hex::encode_prefixed(b);
        json!({"chainUid": x(&t.chain_uid), "token": x(&t.token), "depositNo": x(&[0xff; 8]),
            "leafIndex": x(&n.at.to_be_bytes()), "kemVersion": x(&of.0.to_be_bytes()), "kemCt": x(&d.kem_ct),
            "sealedNote": x(&d.sealed_note)})
        .to_string()
    }
    /// The delivery `at` on chain no longer opens.
    pub(super) fn garbled(&mut self, at: usize) {
        self.sim.hist.deliveries[at].sealed_note[0] ^= 1;
    }
    pub(super) async fn import_opening(&self, opening: String) -> Result<PqzAnonNote, SdkError> {
        self.sdk
            .confidential()
            .pqz_anon_import_opening(self.r.clone(), opening)
            .await
    }

    /// The head as a withdraw reads it after the last scan, and what `f` makes of it with the kept lists.
    pub(super) async fn at_tip<T>(
        &self,
        f: impl AsyncFnOnce(super::tip::Tip, &super::kept::Kept<'_>, &[El]) -> T,
    ) -> T {
        let h = super::scan::spend_handle(&self.sdk, &self.r).unwrap();
        let on = super::scan::On::of(&self.sdk, &self.r, &h, super::door::Tier::Spend).unwrap();
        let (_, _, pool) = crate::op::evm(&self.sdk, "local").unwrap();
        let (kept, st) = super::kept::Kept::load(&on.at, &pool, true).await.unwrap();
        let r = super::pages::Reader {
            pool: &pool,
            factory: FACTORY,
            chain_uid: on.chain_uid,
            token: TOKEN,
            ua: on.who.ua,
        };
        let tip = r.tip(st.held.leaves.len(), false).await.unwrap();
        f(tip, &kept, &st.held.leaves).await
    }

    /// The names of the kept items.
    pub(super) async fn names(&self) -> BTreeSet<super::records::Name> {
        let h = super::scan::spend_handle(&self.sdk, &self.r).unwrap();
        let on = super::scan::On::of(&self.sdk, &self.r, &h, super::door::Tier::Spend).unwrap();
        let (_, _, pool) = crate::op::evm(&self.sdk, "local").unwrap();
        super::kept::Kept::load(&on.at, &pool, true)
            .await
            .unwrap()
            .0
            .names
    }

    /// What the node was asked since the last call, sorted as asked.
    pub(super) fn asked(&self) -> Vec<String> {
        std::mem::take(&mut *self.node.log.lock().unwrap())
    }
    /// [`Self::asked`] without the ASP's last post, which every read of the token's own terms has: what was asked of the pages.
    pub(super) fn paged(&self) -> Vec<String> {
        let mut l = self.asked();
        l.retain(|x| x != "asp head");
        l
    }
}

/// `inner`, which refuses the write that `left` more reach.
pub(super) struct Failing {
    pub inner: Arc<dyn SecureStore>,
    pub left: Mutex<Option<usize>>,
}

#[async_trait::async_trait]
impl SecureStore for Failing {
    async fn get(&self, name: String, why: String) -> Result<Option<StoredItem>, StoreError> {
        self.inner.get(name, why).await
    }
    async fn put_if(
        &self,
        name: String,
        prev: Option<u64>,
        b: Vec<u8>,
        p: StorePolicy,
    ) -> Result<(), StoreError> {
        {
            let mut left = self.left.lock().unwrap();
            if *left == Some(0) {
                *left = None;
                return Err(StoreError::Io);
            }
            *left = left.map(|n| n - 1);
        }
        self.inner.put_if(name, prev, b, p).await
    }
    async fn delete(&self, name: String) -> Result<(), StoreError> {
        self.inner.delete(name).await
    }
    async fn lock(&self, name: String) -> Result<Arc<StoreLock>, StoreError> {
        self.inner.lock(name).await
    }
}

/// A request of a hidden payout, the vector's with a key the lattice encryption takes in place of its filler.
pub(super) fn payout_request() -> String {
    payout_request_to(None)
}
/// [`payout_request`], and with `own` to that UA on an `OFFCHAIN` token of its own key.
pub(super) fn payout_request_to(own: Option<W>) -> String {
    use super::fixture::{row, vectors, SET};
    let hex = |b: &[u8]| Value::from(hex::encode_prefixed(b));
    let all = vectors(&format!("pqz-pool/{SET}/requests.json"));
    let name = match own {
        Some(_) => "genuine/offchain-no-opening",
        None => "genuine/registry",
    };
    let mut q = row(&all["requests"], name)["fields"].clone();
    q["token"] = low(TOKEN).into();
    q["chainUid"] = hex(&token().chain_uid);
    let (of, t) = (wallet(PAYEE), token());
    let pk = match own {
        Some(ua) => {
            q["recipient"] = hex(&ua);
            let k = of.pqz_token_key_without_opening(0, 0, &t.chain_uid, &t.token, 1);
            k.unwrap().pk()
        }
        None => of.pqz_key(0, 0).unwrap().pk(),
    };
    let hash = scaas_ua::key_hash_of(0x0142, &pk).unwrap().unwrap();
    q["bundle"]["pqzKey"] = hex(&pk);
    q["bundle"]["pqzKeyHash"] = hex(&hash);
    q.to_string()
}

/// What a withdraw names of a listed note: its id and its leaf.
pub(super) fn named(n: &PqzAnonNote) -> (PqzAnonNoteId, u32) {
    (n.id, n.position.unwrap())
}
pub(super) fn one(n: &PqzAnonNotes) -> &PqzAnonNote {
    assert_eq!(n.notes.len(), 1, "{n:?}");
    &n.notes[0]
}
