// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A PQZ token with a pool on a [`World`]'s fake chain, as the SDK's own tests answer for one
//! (`clients/scaas-sdk/src/confidential/pqz_pool/receive_tests.rs`). UNAUDITED.
#![allow(dead_code)]
use super::zether_world::{add, be, hex, map_slot, put, unhex};
use super::*;
use alloy::sol_types::SolCall;
use pqz_ffi::stmt::{pool::PQZH_POOL_ID_MDS, PQZL_ID};
use scaas_ua::factory::{clone_runtime, ChainEnv};
use serde_json::json;

alloy::sol! {
    #[derive(Debug, Default, PartialEq)]
    struct PqzPoolDigest { uint256 w0; uint256 w1; }
    #[derive(Debug, Default)]
    struct PqzPoolConfig {
        uint8 mode; uint8 hashMatrix; uint8 hashKind; uint8 ragequitMode; uint8 associationMode; bytes32 aspUA;
        bool auditorLink; uint64[] denominations; uint64 maxFee;
    }
    #[derive(Debug, Default)]
    struct PqzPoolDepositRecord {
        bytes32 depositor; bytes32 entryRef; PqzPoolDigest commitment; bytes16 salt; uint64 sendCounter; uint64 keyVersion;
        uint64 denomination; uint32 leafIndex; uint8 source; uint8 status; bool excluded;
        bytes32 excludeRef; bytes32 proofHash;
    }
    #[derive(Debug, Default)]
    struct PqzPoolNullifierRecord {
        address outBlob; uint32 auditorEpoch; uint64 w; bytes16 salt; uint64 fee; uint32 changeIndex; uint8 kind;
        uint64[2] vMemo; bytes32 recipient; bytes32 feeRecipient; bytes32 proofHash;
    }
    #[derive(Debug, Default)]
    struct PqzPoolStepARecord {
        PqzPoolDigest cw; bytes32 recipient; bytes8 wMemo; uint64 feeB; uint32 auditorEpoch; bool consumed;
        bytes32 proofHash;
    }
    #[derive(Debug, Default)]
    struct PqzPoolLinkRecord {
        PqzPoolDigest linkCommit; address blob; uint64 feeL; uint32 auditorEpoch; bool linked; uint64 keyVersion;
        bytes32 proofHash; uint32 pqzVerifierEpoch;
    }
    #[derive(Debug, Default)]
    struct PqzPoolSpendRecord {
        bytes32 key; uint8 spendEvent; PqzPoolNullifierRecord nullifier; PqzPoolStepARecord stepA; PqzPoolLinkRecord link;
    }
    #[derive(Debug, Default)]
    struct PqzPoolDelivery { uint8 kemScheme; bytes kemCt; bytes sealedNote; bytes creatorMemo; }
    #[derive(Debug, Default)]
    struct PqzPoolDeliveryRecord { uint32 leafIndex; uint64 depositNo; PqzPoolDelivery delivery; }
    struct KemKey { uint8 scheme; bytes mlkemEk; bytes32 x25519; }

    function poolOn() external view returns (bool);
    function poolConfig() external view returns (PqzPoolConfig);
    function poolPsid() external view returns (bytes32);
    function poolAssocStep() external view returns (uint8);
    function poolWithdrawForm() external view returns (uint8);
    function poolRoots() external view returns (PqzPoolDigest[30] roots, uint64 rootCount);
    function poolAssocRoots() external view returns (PqzPoolDigest[30] roots, uint64 rootCount, uint64 assocEpoch);
    function poolAspRoots() external view returns (PqzPoolDigest[30] roots, uint64 aspSeq);
    function poolNextIndex() external view returns (uint64);
    function poolReservedLeaves() external view returns (uint64);
    function poolDepositCount() external view returns (uint64);
    function poolDeliveryCount() external view returns (uint64);
    function poolLeaves(uint64 from, uint64 count) external view returns (PqzPoolDigest[]);
    function poolDeposits(uint64 from, uint64 count) external view returns (PqzPoolDepositRecord[]);
    function poolDeliveries(uint64 from, uint64 count) external view returns (PqzPoolDeliveryRecord[]);
    function poolCompletions(uint64 from, uint64 count) external view returns (uint64[] depositNos, uint64 completionCount);
    function poolSpends(uint64 from, uint64 count) external view returns (PqzPoolSpendRecord[] spends, uint64 spendCount);
    function auditorUAOf(bytes32 entryRef) external view returns (bytes32);

    function pqzKeyLatest(bytes32 ua) external view returns (uint64);
    function pqzScopedKeyLatest(bytes32 ua, address scope) external view returns (uint64);
    function pqzKeyAt(bytes32 ua, uint64 version) external view returns (address ptr, bytes32 pqzPopHash, bool proven);
    function pqzScopedKeyAt(bytes32 ua, address scope, uint64 version) external view returns (address ptr, bytes32 pqzPopHash, bool proven);
    function pqzOpenKemAt(bytes32 ua, address scope, uint64 version) external view returns (KemKey);
    function paymentKemCount(bytes32 ua, uint8 family) external view returns (uint256);
    function paymentKemVersions(bytes32 ua, uint8 family, uint256 from, uint256 n) external view returns (uint64[] versions);
    function paymentKemAt(bytes32 ua, uint8 family, uint64 version) external view returns (KemKey kem, bytes32 kemPkHash, bytes sig);
}

pub fn answer(w: &World, to: &str, sel: [u8; 4], out: &[u8]) {
    let mut c = w.chain.lock().unwrap();
    c.answers.insert(0, (to.into(), hex(&sel), hex(out)));
}

/// `token` is a PQZ token of the factory's catalogue, with a pool under the MDS matrix.
pub fn token(w: &World, token: &str) {
    let env = ChainEnv {
        chain_uid: unhex(&fake_chain::uid()).try_into().unwrap(),
        registry: unhex(World::REGISTRY).try_into().unwrap(),
        gov_router: [0; 20],
        smart_key_account_impl: [0; 20],
        hedera: false,
        deps: vec![],
        params: vec![],
    };
    let code = hex(&clone_runtime(&[0xd0; 20], &env));
    w.chain.lock().unwrap().code.insert(token.into(), code);
    // the factory's record: class 1, kind 4 (PQZ)
    let mut rec = [0u8; 32];
    (rec[29], rec[31]) = (4, 1);
    let mut key = [0u8; 32];
    key[12..].copy_from_slice(&unhex(token));
    let slot = add(&map_slot(&key, &be(8)), 1);
    put(&w.chain, World::FACTORY, &slot, &rec);
    let config = poolConfigCall::abi_encode_returns(&PqzPoolConfig::default());
    answer(w, token, poolOnCall::SELECTOR, &be(1));
    answer(w, token, poolConfigCall::SELECTOR, &config);
    answer(w, token, poolPsidCall::SELECTOR, &PQZH_POOL_ID_MDS);
}

mod history {
    use alloy::primitives::hex;
    use pqz_ffi::pool::hash as ph;
    use scaas_ua::facade::pqz_pool::{
        Elem, PqzPoolDeliveryWords, PqzPoolDepositWords, PqzPoolPages, PqzPoolToken,
    };
    include!("../../../ua-rs/tests/support/pool_history.rs");
}

type W = [u8; 32];

/// What the token's pool views and the registry's payment KEM lists answer.
#[derive(Default)]
pub struct Served {
    pub token: String,
    /// `ragequitMode` `CREATOR`
    pub creator: bool,
    pub association: u8,
    pub step: u8,
    /// `poolWithdrawForm()`
    pub form: u8,
    pub denominations: Vec<u64>,
    pub leaves: Vec<PqzPoolDigest>,
    pub deposits: Vec<PqzPoolDepositRecord>,
    pub completions: Vec<u64>,
    pub deliveries: Vec<PqzPoolDeliveryRecord>,
    pub spends: Vec<PqzPoolSpendRecord>,
    pub epoch: u64,
    /// the ASP's UA and its posts, oldest first
    pub asp_ua: W,
    pub asp: Vec<PqzPoolDigest>,
    /// every UA's payment KEM versions of the PQZ family, with their hashes
    pub kems: Vec<(W, u64, W)>,
    pub nonce: u64,
    /// the UAs with a PQZ key, at version 0, each with its pointer
    pub keys: Vec<(W, [u8; 20])>,
    /// `auditorLink`
    pub link: bool,
}

pub fn digest(b: &[u8]) -> PqzPoolDigest {
    let w = |b: &[u8]| alloy::primitives::U256::from_be_slice(b);
    PqzPoolDigest {
        w0: w(&b[..32]),
        w1: w(&b[32..]),
    }
}

pub fn bytes_of(d: &PqzPoolDigest) -> Vec<u8> {
    [d.w0.to_be_bytes::<32>(), d.w1.to_be_bytes::<32>()].concat()
}

fn elem(d: &PqzPoolDigest) -> [u64; 8] {
    let b = bytes_of(d);
    std::array::from_fn(|i| u64::from_be_bytes(b[8 * i..8 * i + 8].try_into().unwrap()))
}

fn of_elem(e: &[u64; 8]) -> PqzPoolDigest {
    let b: Vec<u8> = e.iter().flat_map(|w| w.to_be_bytes()).collect();
    digest(&b)
}

/// The token as `scaas-ua`'s pool commands take it.
fn words_of(token: &str) -> Value {
    use pqz_ffi::stmt::SET;
    json!({"chainUid": fake_chain::uid(), "token": token, "set": SET, "hashMatrix": 0, "poolPsid": hex(&PQZH_POOL_ID_MDS)})
}

/// The root of `cmd` over `body`, by the product's own tree.
pub fn root(token: &str, cmd: &str, mut body: Value) -> PqzPoolDigest {
    use scaas_ua::facade::pqz_pool::{pqz_pool_call, PqzPoolHandles};
    body["token"] = words_of(token);
    let out = pqz_pool_call(cmd, body.to_string().as_bytes(), &PqzPoolHandles::default());
    let out: Value = serde_json::from_str(&out.unwrap()).unwrap();
    digest(&unhex(out["root"].as_str().unwrap()))
}

/// The 30 last roots of `l`, each at its place in the ring.
fn ring(l: &[PqzPoolDigest]) -> [PqzPoolDigest; 30] {
    let mut r: [PqzPoolDigest; 30] = Default::default();
    for (i, x) in l.iter().enumerate() {
        r[i % 30] = x.clone();
    }
    r
}

fn page<T: Clone>(l: &[T], from: u64, count: u64) -> Vec<T> {
    let at = |n: u64| (n as usize).min(l.len());
    l[at(from)..at(from.saturating_add(count))].to_vec()
}

impl Served {
    /// The token as `scaas-ua` takes it.
    pub fn pool_token(&self) -> scaas_ua::facade::pqz_pool::PqzPoolToken {
        use pqz_ffi::pool::hash::{PoolMatrix, PoolSet};
        scaas_ua::facade::pqz_pool::PqzPoolToken {
            chain_uid: unhex(&fake_chain::uid()).try_into().unwrap(),
            token: unhex(&self.token).try_into().unwrap(),
            set: PoolSet::from_name(pqz_ffi::stmt::SET).unwrap(),
            matrix: PoolMatrix::Mds,
            pool_psid: PQZH_POOL_ID_MDS,
        }
    }

    /// PQP-0011's hashes of this token, written on the test side.
    fn hash(&self) -> history::PoolHash {
        history::History::empty(self.pool_token()).hash()
    }

    fn note_root(&self) -> PqzPoolDigest {
        let l: Vec<String> = self.leaves.iter().map(|d| hex(&bytes_of(d))).collect();
        let pages: Vec<&[String]> = l.chunks(100).collect();
        root(&self.token, "poolLeafTree", json!({"pages": pages}))
    }

    fn assoc_root(&self) -> PqzPoolDigest {
        let public = |d: &PqzPoolDepositRecord| self.step == 1 || d.source == 2;
        let one = |d| json!({"public": public(d), "excluded": d.excluded});
        let l: Vec<Value> = self.deposits.iter().map(one).collect();
        let pages: Vec<&[Value]> = l.chunks(100).collect();
        // no association
        if self.step == 0 {
            return PqzPoolDigest::default();
        }
        let body = json!({"step": self.step, "pages": pages, "completions": []});
        root(&self.token, "poolAssociationTree", body)
    }

    /// The token's answer to the call `d`.
    fn pool(&self, d: &[u8]) -> Option<Vec<u8>> {
        let n = |n: usize| be(n as u64).to_vec();
        Some(match <[u8; 4]>::try_from(d.get(..4)?).unwrap() {
            poolOnCall::SELECTOR => n(1),
            poolConfigCall::SELECTOR => poolConfigCall::abi_encode_returns(&PqzPoolConfig {
                ragequitMode: if self.creator { 1 } else { 2 },
                associationMode: self.association,
                aspUA: self.asp_ua.into(),
                auditorLink: self.link,
                denominations: self.denominations.clone(),
                ..Default::default()
            }),
            poolPsidCall::SELECTOR => PQZH_POOL_ID_MDS.to_vec(),
            poolAssocStepCall::SELECTOR => n(self.step.into()),
            poolWithdrawFormCall::SELECTOR => n(self.form.into()),
            poolRootsCall::SELECTOR => poolRootsCall::abi_encode_returns(&poolRootsReturn {
                roots: ring(&[self.note_root()]),
                rootCount: 1,
            }),
            poolAssocRootsCall::SELECTOR => {
                let on = self.association == 1;
                let r: Vec<_> = on.then(|| self.assoc_root()).into_iter().collect();
                poolAssocRootsCall::abi_encode_returns(&poolAssocRootsReturn {
                    roots: ring(&r),
                    rootCount: r.len() as u64,
                    assocEpoch: self.epoch,
                })
            }
            poolAspRootsCall::SELECTOR => {
                poolAspRootsCall::abi_encode_returns(&poolAspRootsReturn {
                    roots: ring(&self.asp),
                    aspSeq: self.asp.len() as u64,
                })
            }
            poolNextIndexCall::SELECTOR => n(self.leaves.len()),
            poolReservedLeavesCall::SELECTOR => {
                n(self.deposits.iter().filter(|d| d.status == 1).count())
            }
            poolDepositCountCall::SELECTOR => n(self.deposits.len()),
            poolDeliveryCountCall::SELECTOR => n(self.deliveries.len()),
            poolLeavesCall::SELECTOR => {
                let c = poolLeavesCall::abi_decode(d).unwrap();
                poolLeavesCall::abi_encode_returns(&page(&self.leaves, c.from, c.count))
            }
            poolDepositsCall::SELECTOR => {
                let c = poolDepositsCall::abi_decode(d).unwrap();
                poolDepositsCall::abi_encode_returns(&page(&self.deposits, c.from, c.count))
            }
            poolDeliveriesCall::SELECTOR => {
                let c = poolDeliveriesCall::abi_decode(d).unwrap();
                poolDeliveriesCall::abi_encode_returns(&page(&self.deliveries, c.from, c.count))
            }
            poolCompletionsCall::SELECTOR => {
                let c = poolCompletionsCall::abi_decode(d).unwrap();
                poolCompletionsCall::abi_encode_returns(&poolCompletionsReturn {
                    depositNos: page(&self.completions, c.from, c.count),
                    completionCount: self.completions.len() as u64,
                })
            }
            poolSpendsCall::SELECTOR => {
                let c = poolSpendsCall::abi_decode(d).unwrap();
                poolSpendsCall::abi_encode_returns(&poolSpendsReturn {
                    spends: page(&self.spends, c.from, c.count),
                    spendCount: self.spends.len() as u64,
                })
            }
            auditorUAOfCall::SELECTOR => n(0),
            s if s == selector("mtxNonce(bytes32,uint256)") => be(self.nonce).to_vec(),
            _ => return None,
        })
    }

    /// The registry's answer about a UA that has payment KEM versions or a PQZ key here.
    fn registry(&self, d: &[u8]) -> Option<Vec<u8>> {
        let ua: W = d.get(4..36).unwrap_or(&[0; 32]).try_into().unwrap();
        let of = || self.kems.iter().filter(|k| k.0 == ua);
        let ptr = self.keys.iter().find(|k| k.0 == ua).map(|k| k.1);
        Some(match <[u8; 4]>::try_from(d.get(..4)?).unwrap() {
            paymentKemCountCall::SELECTOR => be(of().count() as u64).to_vec(),
            paymentKemVersionsCall::SELECTOR => {
                let c = paymentKemVersionsCall::abi_decode(d).ok()?;
                let all: Vec<u64> = of().map(|k| k.1).collect();
                let (from, n) = (c.from.to::<u64>(), c.n.to::<u64>());
                paymentKemVersionsCall::abi_encode_returns(&page(&all, from, n))
            }
            paymentKemAtCall::SELECTOR => {
                let c = paymentKemAtCall::abi_decode(d).ok()?;
                let k = of().find(|k| k.1 == c.version && c.family == 2)?;
                paymentKemAtCall::abi_encode_returns(&paymentKemAtReturn {
                    kem: KemKey {
                        scheme: 1,
                        mlkemEk: Default::default(),
                        x25519: Default::default(),
                    },
                    kemPkHash: k.2.into(),
                    sig: Default::default(),
                })
            }
            // a scope's views return alike, the UA their first word too; every record here is of whichever scope the token has
            pqzKeyLatestCall::SELECTOR | pqzScopedKeyLatestCall::SELECTOR => be(0).to_vec(),
            pqzKeyAtCall::SELECTOR | pqzScopedKeyAtCall::SELECTOR => {
                pqzKeyAtCall::abi_encode_returns(&pqzKeyAtReturn {
                    ptr: ptr.unwrap_or_default().into(),
                    pqzPopHash: Default::default(),
                    proven: ptr.is_some(),
                })
            }
            s if s == selector("pqzKeyOf(bytes32)")
                || s == selector("pqzScopedKeyOf(bytes32,address)") =>
            {
                self.key_word(&ua)
            }
            s if s == selector("pqzRotationCount()")
                || s == selector("pqzScopedRotationCount(address)") =>
            {
                be(0).to_vec()
            }
            _ => return None,
        })
    }

    /// The current-key word of `ua`: the version, the pointer, no hash, that a proof of possession was given.
    fn key_word(&self, ua: &[u8]) -> Vec<u8> {
        let ptr = self.keys.iter().find(|k| k.0 == ua).map(|k| k.1);
        let own = ptr.map(|p| [be(0), word_of(&p), be(0), be(1)].concat());
        own.unwrap_or(vec![0; 128])
    }

    /// A batch of current-key words, asked by code that is never deployed (PKR-0004), the UAs its last words.
    fn key_words(&self, code: &[u8]) -> Option<Vec<u8>> {
        let at = code.windows(3).position(|w| w == [0x5b, 0x80, 0x61])?;
        let n = u16::from_be_bytes([code[at + 3], code[at + 4]]);
        let uas = code[code.len() - 32 * usize::from(n)..].chunks(32);
        let words: Vec<u8> = uas.flat_map(|ua| self.key_word(ua)).collect();
        let whole = [0x60, 1, 0x01, 0x60, 0x5f, 0xf3];
        let out = match code.windows(6).any(|w| w == whole) {
            true => words,
            false => scaas_ua::keccak256(&words).to_vec(),
        };
        Some([&[0][..], &out].concat())
    }

    /// The public deposit of a struct, or of a gateway's job, as the contract writes it: its record, its leaf, and its delivery where
    /// it has one. Its number and leaf index.
    pub fn land(&mut self, args: &Value) -> (u64, u32) {
        let n = args.get("n").or(args.get("d")).unwrap_or(args);
        let word = word_at;
        let num = |v: &Value| match v.as_u64() {
            Some(n) => n,
            None => u64::from_be_bytes(word(v)[24..].try_into().unwrap()),
        };
        let c = &n["precommitment"];
        let c = digest(&[word(&c["w0"]), word(&c["w1"])].concat());
        let (no, at) = (self.deposits.len() as u64, self.leaves.len() as u32);
        let v = num(&n["denomination"]);
        let passed = num(&n["passed"]) == 1;
        let leaf = self.hash().leaf(v, passed, no as u32, &elem(&c));
        self.leaves.push(of_elem(&leaf));
        let salt = unhex(n["salt"].as_str().unwrap());
        self.deposits.push(PqzPoolDepositRecord {
            depositor: word(&n["depositor"]).into(),
            commitment: c,
            salt: alloy::primitives::FixedBytes::from_slice(&salt[..16]),
            denomination: v,
            leafIndex: at,
            source: 2,
            status: 2,
            ..Default::default()
        });
        let d = args.get("delivery").unwrap_or(&n["delivery"]);
        let raw = |k: &str| unhex(d[k].as_str().unwrap_or("0x"));
        if !raw("kemCt").is_empty() {
            self.deliveries.push(PqzPoolDeliveryRecord {
                leafIndex: at,
                depositNo: no,
                delivery: PqzPoolDelivery {
                    kemScheme: num(&d["kemScheme"]) as u8,
                    kemCt: raw("kemCt").into(),
                    sealedNote: raw("sealedNote").into(),
                    creatorMemo: raw("creatorMemo").into(),
                },
            });
        }
        self.nonce += 1;
        (no, at)
    }
}

/// A word, as hex or as a decimal number.
pub fn word_at(v: &Value) -> W {
    let s = v.as_str().unwrap();
    match s.strip_prefix("0x") {
        Some(h) => unhex(&format!("0x{h:0>64}")).try_into().unwrap(),
        None => s.parse::<alloy::primitives::U256>().unwrap().to_be_bytes(),
    }
}

pub fn selector(sig: &str) -> [u8; 4] {
    scaas_ua::keccak256(sig.as_bytes())[..4].try_into().unwrap()
}

/// `token`'s pool is served from here on, before what `w`'s chain answered: an empty one under `CREATOR` and `CHAIN_DERIVED`, its hidden
/// withdraw in two steps.
pub fn pool(w: &World, at: &str) -> std::sync::Arc<std::sync::Mutex<Served>> {
    use std::sync::{Arc, Mutex};
    token(w, at);
    let s = Arc::new(Mutex::new(Served {
        token: at.into(),
        creator: true,
        association: 1,
        step: 1,
        form: 2,
        ..Default::default()
    }));
    let (served, at) = (s.clone(), at.to_ascii_lowercase());
    let mut c = w.chain.lock().unwrap();
    let before = c.on_rpc.take();
    c.on_rpc = Some(Arc::new(move |c, q| {
        let mine = || {
            if q["method"] != "eth_call" {
                return None;
            }
            let p = &q["params"][0];
            let d = unhex(p["input"].as_str().or(p["data"].as_str())?);
            let s = served.lock().unwrap();
            let out = match p["to"].as_str() {
                None => s.key_words(&d),
                Some(to) if to.eq_ignore_ascii_case(&at) => s.pool(&d),
                Some(to) if to.eq_ignore_ascii_case(World::REGISTRY) => s.registry(&d),
                _ => None,
            };
            out.map(|o| json!({"result": hex(&o)}))
        };
        mine().or_else(|| before.as_ref().and_then(|f| f(c, q)))
    }));
    drop(c);
    s
}

/// The chain's final block is a later one.
pub fn later(w: &World) {
    let mut c = w.chain.lock().unwrap();
    (c.finalized, c.head) = (c.finalized + 2, c.finalized + 4);
}

/// The slot and the byte of `label` in the pinned layout of the token's own words, and of its pool's.
pub fn token_row(label: &str) -> (W, usize) {
    row("pqz", label)
}

fn pool_row(label: &str) -> (W, usize) {
    row("pqzPool", label)
}

fn row(space: &str, label: &str) -> (W, usize) {
    let p = "../../smartcontracts/evm/test/v2/layout/namespaces.json";
    let p = format!("{}/{p}", env!("CARGO_MANIFEST_DIR"));
    let pins: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
    let pins = &pins[space];
    let mut l = pins["labels"].as_array().unwrap().iter();
    let i = l.position(|l| l == label).unwrap();
    let root: W = unhex(pins["root"].as_str().unwrap()).try_into().unwrap();
    let at = |k: &str| pins[k][i].as_u64().unwrap();
    (add(&root, at("slots")), at("bytes") as usize)
}

/// `token` takes no proof but by the verdict of the native account `by`.
pub fn offchain(w: &World, token: &str, by: [u8; 20]) {
    let (slot, byte) = token_row("pqzVerifyMode");
    let mut mode = [0u8; 32];
    mode[31 - byte] = 1;
    put(&w.chain, token, &slot, &mode);
    let mut ua = [0u8; 32];
    ua[12..].copy_from_slice(&by);
    put(&w.chain, token, &token_row("pqzVerifierUA").0, &ua);
}

/// `token`, audited in mode 2, takes no proof but by a verdict and has its own key without an opening.
pub fn own_key(w: &World, token: &str) {
    audited_modes(w, token, &[("pqzVerifyMode", 1), ("pqzOwnKey", 1)]);
}

/// `token`, audited in mode 2, takes no proof but by a verdict; its keys are the shared scope's.
pub fn by_verdict(w: &World, token: &str) {
    audited_modes(w, token, &[("pqzVerifyMode", 1)]);
}

fn audited_modes(w: &World, token: &str, more: &[(&str, u8)]) {
    let mut word = [0u8; 32];
    for &(label, v) in [("auditorMode", 2)].iter().chain(more) {
        let (slot, byte) = token_row(label);
        assert_eq!(slot, token_row("auditorMode").0, "one word: {label}");
        word[31 - byte] = v;
    }
    put(&w.chain, token, &token_row("auditorMode").0, &word);
}

/// The pool handle of the seed's UA of `kind`.
pub fn me(kind: u16) -> scaas_ua::facade::pqz_pool::PqzPoolSpend {
    let w = Box::leak(Box::new(super::registry_world::wallet()));
    w.pqz_pool_spend(super::registry_world::ua(kind)).unwrap()
}

pub fn call(h: &scaas_ua::facade::pqz_pool::PqzPoolSpend, cmd: &str, body: &Value) -> Value {
    let keys = scaas_ua::facade::pqz_pool::PqzPoolHandles::default();
    let out = h.pool_call(cmd, body.to_string().as_bytes(), &keys);
    serde_json::from_str(&out.unwrap()).unwrap()
}

/// A request for the token of `s` by the seed's UA of `kind`, at its payment KEM version 1.
pub fn request(s: &Served, kind: u16, k: u32) -> Value {
    let hash = super::registry_world::wallet()
        .payment_kem_key(super::registry_world::ua(kind), 2, 1)
        .unwrap()
        .kem_pk_hash();
    let read = scaas_ua::facade::pqz_pool::PqzPoolIssueRead {
        kem_pk_hash: hash,
        record: None,
        reads_agreed: true,
    };
    me(kind)
        .issue_request(&s.pool_token(), 1, k, &read, None)
        .unwrap()
}

/// A public deposit of `v` by the seed's ML-DSA-65 UA, for itself or for the one of `request`, built and signed by the product, lands
/// on the pool. Its number and leaf index.
pub fn deposited(s: &mut Served, v: u64, request: Option<&Value>) -> (u64, u32) {
    use scaas_ua::facade::pqz_pool::{pqz_pool_call, PqzPoolHandles};
    let kind = super::registry_world::MLDSA65;
    let token = words_of(&s.token);
    let (uid, id) = (fake_chain::uid(), fake_chain::CHAIN_ID);
    let to = request.map(|r| {
        let body = json!({"token": token, "request": r, "origin": "offchain", "payout": "note"});
        let out = pqz_pool_call(
            "poolPayerCheck",
            body.to_string().as_bytes(),
            &PqzPoolHandles::default(),
        );
        let mut v: Value = serde_json::from_str(&out.unwrap()).unwrap();
        v.as_object_mut().unwrap().remove("bundle");
        v
    });
    let lines = match (request.is_some(), s.creator, s.association) {
        (false, ..) => vec![],
        (_, true, _) => vec!["revocable"],
        (_, false, 2) => vec!["noLoneRagequit", "associationLock"],
        _ => vec!["noLoneRagequit"],
    };
    let far = 1u64 << 40;
    let shown = json!({"token": s.token, "chainId": id, "chainUid": uid,
        "depositor": hex(&super::registry_world::ua(kind)), "denomination": v, "creator": s.creator, "payee": to,
        "batch": "0", "nonce": s.nonce.to_string(), "validUntilBlock": far});
    let mut body = json!({"token": token, "domain": {"contract": s.token, "chainId": id, "chainUid": uid},
        "modes": {"creator": s.creator, "namedAsp": s.association == 2, "readsAgreed": true},
        "denomination": v, "batch": "0", "nonce": s.nonce.to_string(), "validUntilBlock": far, "shown": shown, "lines": lines,
        "by": {"ua": 0}});
    if let Some(r) = request {
        body["payee"] = r.clone();
    }
    let w = super::registry_world::wallet();
    let key = w.ua_key(kind, 0, 0).unwrap();
    let signers: [&dyn scaas_ua::wallet::Signer; 1] = [&key];
    let keys = PqzPoolHandles {
        signers: &signers,
        ..Default::default()
    };
    // the handle and the key are of one opened seed
    let h = w.pqz_pool_spend(super::registry_world::ua(kind)).unwrap();
    let out = h.pool_call("poolDepositPublic", body.to_string().as_bytes(), &keys);
    let out: Value = serde_json::from_str(&out.unwrap()).unwrap();
    s.land(&out["deposit"])
}

/// The nullifier of the seed's own public deposit `no`, as its next scan would find it spent.
pub fn nullifier(s: &Served, no: u64) -> Vec<u8> {
    let d = &s.deposits[no as usize];
    let leaf = hex(&bytes_of(&s.leaves[d.leafIndex as usize]));
    let body = json!({"token": words_of(&s.token), "creator": s.creator, "opening": false, "readsAgreed": true,
        "nextIndex": s.leaves.len().to_string(), "depositCount": s.deposits.len().to_string(),
        "deliveryCount": s.deliveries.len().to_string(), "firstDelivery": "0", "deliveries": [],
        "leafPage": {"first": 0, "leaves": []}, "leaves": [{"index": d.leafIndex, "leaf": leaf}],
        "deposits": [{"depositNo": no.to_string(), "commitment": hex(&bytes_of(&d.commitment)), "leafIndex": d.leafIndex,
            "source": d.source, "status": d.status}],
        "sinkCredits": [], "own": [{"depositNo": no.to_string(), "salt": hex(d.salt.as_slice()), "denomination": d.denomination}],
        "spends": [], "carries": [], "entries": []});
    let r = call(&me(super::registry_world::MLDSA65), "poolRecover", &body);
    unhex(r["lines"][0]["nullifier"].as_str().unwrap())
}

/// The pool's next spend is of the nullifier `nf`: a ragequit of `w` (`kind` 2), or a public withdraw of it whose change is at `change`.
pub fn spent(s: &mut Served, nf: &[u8], kind: u8, change: u32, w: u64) {
    s.spends.push(PqzPoolSpendRecord {
        key: scaas_ua::keccak256(nf).into(),
        spendEvent: kind,
        nullifier: PqzPoolNullifierRecord {
            kind,
            changeIndex: change,
            w,
            ..Default::default()
        },
        ..Default::default()
    });
}

/// The label of the deposit `no`, and an ASP's list of `(position, label)` with its root.
pub fn label(s: &Served, no: u64) -> Vec<u8> {
    bytes_of(&of_elem(&s.hash().label(no as u32)))
}

pub fn asp_list(s: &Served, of: &[(u32, &[u8])]) -> (Vec<u8>, PqzPoolDigest) {
    let bytes = of
        .iter()
        .flat_map(|(p, l)| [&p.to_be_bytes()[..], l].concat());
    let one = |(p, l): &(u32, &[u8])| json!({"position": p, "label": hex(l)});
    let list: Vec<Value> = of.iter().map(one).collect();
    (
        bytes.collect(),
        root(&s.token, "poolAspTree", json!({"list": list})),
    )
}

/// A gateway of `w`'s chain takes the entries `e` of `token`'s pool, at no fee.
pub fn lists(w: &World, token: &str, e: &[&str]) {
    let pool = json!([{"token": token, "design": "pqz", "relayers": [], "fee_min": {}, "release_margin_blocks": 8, "fee0_entries": e}]);
    w.chain.lock().unwrap().gw_info["chains"][0]["pool_tokens"] = pool;
}

/// The arguments of the job the gateway was sent last.
pub fn job(w: &World) -> Value {
    let body = w.chain.lock().unwrap().bodies.last().unwrap().clone();
    let v: Value = serde_json::from_str(&body).unwrap();
    super::withdraw_tests::found(&v, "args").unwrap().clone()
}

/// `w`'s chain profile changed by `f`, for the runs after it.
pub fn chain_profile(w: &World, f: impl FnOnce(&mut Value)) {
    let mut v: Value = serde_json::from_slice(&std::fs::read(&w.base[4]).unwrap()).unwrap();
    f(&mut v["chain_profiles"][0]);
    std::fs::write(&w.base[4], v.to_string()).unwrap();
}

/// `w`'s chain checks every post-quantum kind by a precompile, which the reference table's verify rows are of.
pub fn precompile(w: &World) {
    let verifier = [0x5e; 20];
    let at = |sig: &str| selector(sig);
    let to = hex(&verifier);
    answer(
        w,
        World::REGISTRY,
        at("verifierOf(uint16)"),
        &word_of(&verifier),
    );
    answer(w, &to, at("PRECOMPILE()"), &word_of(&[0x12; 20]));
}

/// Where the seed's PQZ key and the blob of the entry `n` are.
const KEY_PTR: [u8; 20] = [0x4b; 20];
fn blob_ptr(no: u64) -> [u8; 20] {
    let mut a = [0xb1; 20];
    a[12..].copy_from_slice(&no.to_be_bytes());
    a
}

pub fn word_of(a: &[u8; 20]) -> W {
    [&[0u8; 12][..], a].concat().try_into().unwrap()
}

/// The seed's UA of `kind` has its PQZ key at version 0 and holds `amount` of the token of `s`: one credit whose amount is public.
pub fn holds(w: &World, s: &mut Served, kind: u16, amount: u64) {
    let ua = super::registry_world::ua(kind);
    s.keys.push((ua, KEY_PTR));
    held(w, &s.token, ua, 0, amount);
}

/// [`holds`] on a token of its own key without the opening, which takes no proof but by a verdict of `by`: the balance and the record at the
/// token's scope are of the key the wallet derives for that token (CTR-PQZ-0037).
pub fn holds_apart(w: &World, s: &mut Served, kind: u16, amount: u64, by: [u8; 20]) {
    holds(w, s, kind, amount);
    offchain(w, &s.token, by);
    let mut mode = [0u8; 32];
    for label in ["pqzVerifyMode", "pqzOwnKey"] {
        mode[31 - token_row(label).1] = 1;
    }
    put(&w.chain, &s.token, &token_row("pqzVerifyMode").0, &mode);
    let (uid, token) = (unhex(&fake_chain::uid()), unhex(&s.token));
    let (uid, token) = (uid.try_into().unwrap(), token.try_into().unwrap());
    let own = super::registry_world::wallet();
    let pk = own.pqz_token_key_without_opening(0, 0, &uid, &token, 0);
    let code = hex(&[&[0u8][..], &pk.unwrap().pk()].concat());
    w.chain.lock().unwrap().code.insert(hex(&KEY_PTR), code);
    let ua = super::registry_world::ua(kind);
    let at = |slot| map_slot(&word_of(&token), &map_slot(&ua, &be(slot)));
    recorded(w, &map_slot(&be(0), &at(20)), &at(24), &KEY_PTR);
}

/// The registry's own words of `ua`'s PQZ key: version 0 at `ptr`, proven.
fn registered(w: &World, ua: &W, ptr: &[u8; 20]) {
    let at = map_slot(&be(0), &map_slot(ua, &be(2)));
    recorded(w, &at, &map_slot(ua, &be(17)), ptr);
}

/// The key at `ptr` in the registry's record `at`, its only version by the word `versions`.
fn recorded(w: &World, at: &W, versions: &W, ptr: &[u8; 20]) {
    let mut record = word_of(ptr);
    record[11] = 1;
    let mut only = [0u8; 32];
    only[15] = 1;
    put(&w.chain, World::REGISTRY, at, &record);
    put(&w.chain, World::REGISTRY, versions, &only);
}

/// `ua` has the seed's PQZ key `index` at version 0 and one credit of `amount` of `token`, public.
pub fn held(w: &World, token: &str, ua: W, index: u32, amount: u64) {
    let pk = super::registry_world::wallet().pqz_key(0, index).unwrap();
    let (pk, ptr) = (pk.pk(), [KEY_PTR[0] + index as u8; 20]);
    let code = |a: [u8; 20], b: &[u8]| {
        let b = hex(&[&[0u8][..], b].concat());
        w.chain.lock().unwrap().code.insert(hex(&a), b);
    };
    code(ptr, &pk);
    registered(w, &ua, &ptr);
    let mut credit = [0u8; 32];
    credit[12..20].copy_from_slice(&amount.to_be_bytes());
    credit[31] = 1;
    put(&w.chain, token, &token_row("psid").0, &PQZL_ID);
    let account = map_slot(
        &be(0),
        &map_slot(&ua, &token_row("acct[U][7].pendingCount").0),
    );
    put(&w.chain, token, &account, &be(1));
    put(
        &w.chain,
        token,
        &map_slot(&be(0), &add(&account, 4)),
        &credit,
    );
}

/// The origin a blob of the payment `counter` of `from`'s balance ends with, before its count (`PqzCore._origin`, PFS-0003).
pub fn from_balance(from: &W, counter: u64) -> Vec<u8> {
    [&from[..], &counter.to_be_bytes(), &[1]].concat()
}

/// Step 1 of a hidden deposit for oneself as the contract writes it, of a job's arguments: the record, and the credit to the sink with
/// its blob. Its number.
pub fn land_hidden(w: &World, s: &mut Served, args: &Value) -> u64 {
    use scaas_ua::facade::pqz_pack::{pack, PKP};
    let t = args.get("t").unwrap_or(&args["args"]);
    let raw = |k: &str| unhex(t[k].as_str().unwrap());
    let packed = |k: &str| pack(&raw(k)).unwrap();
    let from: W = unhex(t["fromUA"].as_str().unwrap()).try_into().unwrap();
    let no = s.deposits.len() as u64;
    // `PqzCore._settleTransfer`: `salt ‖ P(u) ‖ P(v_t) ‖ toUA ‖ P(v_f) ‖ ownTag ‖ keyVersion ‖ origin ‖ u8(1)`
    let salt = raw("salt");
    let blob = [
        &[0u8][..],
        &salt,
        &packed("u"),
        &packed("vTo"),
        &raw("toUA"),
        &packed("vFrom"),
        &raw("ownTag"),
        &0u64.to_be_bytes(),
        &from_balance(&from, 0),
        &[1],
    ]
    .concat();
    let c = &args["commitment"];
    let c = digest(&[word_at(&c["w0"]), word_at(&c["w1"])].concat());
    let id = [
        scaas_ua::keccak256(b"SCAAS-PQZ-ENTRY-V1"),
        be(fake_chain::CHAIN_ID),
        unhex(&fake_chain::uid()).try_into().unwrap(),
        word_of(&unhex(&s.token).try_into().unwrap()),
        from,
        be(0),
    ];
    s.deposits.push(PqzPoolDepositRecord {
        depositor: from.into(),
        entryRef: scaas_ua::keccak256(&id.concat()).into(),
        commitment: c,
        salt: alloy::primitives::FixedBytes::from_slice(&salt),
        source: 1,
        status: 1,
        ..Default::default()
    });
    // `PqzPoolStore.SinkCredit`: the blob lowest, then the places of `P(u)` and `P(v_t)` in it
    let mut sink = word_of(&blob_ptr(no));
    sink[10..12].copy_from_slice(&16u16.to_be_bytes());
    sink[8..10].copy_from_slice(&(16 + PKP as u16).to_be_bytes());
    put(
        &w.chain,
        &s.token,
        &map_slot(&be(no), &pool_row("sinkCredit[7].blob").0),
        &sink,
    );
    let code = &mut w.chain.lock().unwrap().code;
    code.insert(hex(&blob_ptr(no)), hex(&blob));
    no
}

/// Step 2 of the deposit `no`, of a job's arguments: its leaf.
pub fn completes(s: &mut Served, no: u64, args: &Value) {
    let l = &args["n"]["leaf"];
    let at = s.leaves.len() as u32;
    s.leaves
        .push(digest(&[word_at(&l["w0"]), word_at(&l["w1"])].concat()));
    let d = &mut s.deposits[no as usize];
    (d.leafIndex, d.status) = (at, 2);
    s.completions.push(no);
}

/// `token`'s confidential proofs are of the set `id`.
pub fn set_id(w: &World, token: &str, id: &W) {
    put(&w.chain, token, &token_row("psid").0, id);
}

/// Where the auditor's PQZ key is.
const AUDITOR_PTR: [u8; 20] = [0x4c; 20];

/// The auditor of the token of `s` is `ua`, its PQZ key the seed's of account 1; its pool has the auditor link.
pub fn audited(w: &World, s: &mut Served, ua: W) {
    let mut mode = [0u8; 32];
    mode[31 - token_row("auditorMode").1] = 2;
    put(&w.chain, &s.token, &token_row("auditorMode").0, &mode);
    put(&w.chain, &s.token, &token_row("auditorUA").0, &ua);
    let pk = super::registry_world::wallet().pqz_key(1, 0).unwrap().pk();
    let code = hex(&[&[0u8][..], &pk].concat());
    w.chain.lock().unwrap().code.insert(hex(&AUDITOR_PTR), code);
    registered(w, &ua, &AUDITOR_PTR);
    s.keys.push((ua, AUDITOR_PTR));
    s.link = true;
}

/// The entry `from` made at its send counter `n` on `token`: a transfer to `legs`, each a recipient, an amount and the index of the seed's
/// PQZ key the auditor's copy is made to, in the blob `PqzCore` writes.
pub fn transferred(w: &World, token: &str, (from, n): (W, u64), legs: &[(W, u64, u32)]) {
    use pqz_ffi::opening::pack;
    use pqz_ffi::pqzl::enc_win;
    use pqz_ffi::stmt::{PK_BYTES, S_AUD};
    let of = super::registry_world::wallet();
    let pk = |i| -> Box<[u8; PK_BYTES]> {
        let k = of.pqz_key(0, i).unwrap().pk();
        k.into_boxed_slice().try_into().unwrap()
    };
    let (mut us, mut vs, mut own) = (vec![], vec![], vec![]);
    for (g, group) in legs.chunks(S_AUD).enumerate() {
        let to = (0..).zip(group);
        let to: Vec<_> = to
            .flat_map(|(j, l)| [(pk(20 + u32::from(j)), 0u8, l.1), (pk(l.2), j, l.1)])
            .collect();
        let pks: Vec<&[u8; PK_BYTES]> = to.iter().map(|t| &*t.0).collect();
        let win: Vec<u8> = to.iter().map(|t| t.1).collect();
        let digits = |v: u64| core::array::from_fn(|i| ((v >> (4 * i)) & 15) as u8);
        let msgs: Vec<[u8; 16]> = to.iter().map(|t| digits(t.2)).collect();
        let e = enc_win(&pks, Some(&win), &msgs, &[0x31 + g as u8; 32]).unwrap();
        us.extend(pack(&e.u[..]));
        for (two, l) in e.vs.chunks(2).zip(group) {
            for v in two {
                own = pack(&v[..]);
                vs.extend(&own);
            }
            vs.extend(l.0);
        }
    }
    let count = [legs.len() as u8 + 1];
    let versions = vec![0u8; 8 * (legs.len() + 1)];
    let blob = [
        &[0u8][..],
        &[0x5a; 16],
        &us,
        &vs,
        &own,
        &[0x0e; 32],
        &versions,
        &from_balance(&from, n),
        &count,
    ]
    .concat();
    let ptr = blob_ptr(1000 + n);
    w.chain.lock().unwrap().code.insert(hex(&ptr), hex(&blob));
    let id = [
        scaas_ua::keccak256(b"SCAAS-PQZ-ENTRY-V1"),
        be(fake_chain::CHAIN_ID),
        unhex(&fake_chain::uid()).try_into().unwrap(),
        word_of(&unhex(token).try_into().unwrap()),
        from,
        be(n),
    ];
    let entry = scaas_ua::keccak256(&id.concat());
    let at = map_slot(&entry, &token_row("entryPtr[V]").0);
    put(&w.chain, token, &at, &word_of(&ptr));
}

/// [`request`] with the payout-key bundle a hidden payout needs: the seed's PQZ key of account 0, as the UA's own record.
pub fn payout_request(s: &Served, kind: u16, k: u32) -> Value {
    use scaas_ua::facade::pqz_pool::{PqzPoolIssueRead, PqzPoolKeyRecord};
    let w = super::registry_world::wallet();
    let pk = w.pqz_key(0, 0).unwrap().pk();
    let hash = scaas_ua::key_hash_of(0x0142, &pk).unwrap().unwrap();
    let read = PqzPoolIssueRead {
        kem_pk_hash: w
            .payment_kem_key(super::registry_world::ua(kind), 2, 1)
            .unwrap()
            .kem_pk_hash(),
        record: Some(PqzPoolKeyRecord {
            scope: 1,
            version: 0,
            pqz_key_hash: hash,
            open_kem_hash: [0; 32],
        }),
        reads_agreed: true,
    };
    let bundle = json!({"scope": "0x01", "version": "0x0000000000000000", "pqzKey": hex(&pk), "pqzKeyHash": hex(&hash)});
    let h = me(kind);
    h.issue_request(&s.pool_token(), 1, k, &read, Some(&bundle))
        .unwrap()
}

/// What a withdraw's transaction writes, of its job's arguments: a first spend, the auditor link or step B of the spend it names, each a
/// place in the log beside the record's one state.
pub fn spends(w: &World, s: &mut Served, entry: &str, args: &Value) {
    use scaas_ua::facade::pqz_pack::{PKP, VP};
    let op = ["w", "a", "l", "b"]
        .iter()
        .find_map(|k| args.get(*k))
        .unwrap();
    let el = |k: &str| {
        op.get(k)
            .map(|v| digest(&[word_at(&v["w0"]), word_at(&v["w1"])].concat()))
    };
    let num = |k: &str| {
        op.get(k).map_or(0, |v| {
            v.as_u64()
                .unwrap_or_else(|| v.as_str().unwrap().parse().unwrap())
        })
    };
    let raw = |k: &str| unhex(op[k].as_str().unwrap());
    let key: W = scaas_ua::keccak256(&bytes_of(&el("nullifier").unwrap()));
    let mut now = s.spends.iter().rfind(|x| x.key.0 == key).cloned();
    // the blob of a payout, words no wallet here reads and what they end with, or of a link, its ciphertext
    let blob = |n: usize, end: &[u8]| {
        let b = [&vec![0; n][..], end].concat();
        let ptr: [u8; 20] = scaas_ua::keccak256(&[&key[..], &[n as u8]].concat())[12..]
            .try_into()
            .unwrap();
        w.chain.lock().unwrap().code.insert(hex(&ptr), hex(&b));
        ptr
    };
    let r = match entry {
        "mtxPoolLink" => {
            let mut r = now.take().unwrap();
            (r.spendEvent, r.link.linked, r.link.keyVersion) = (4, true, 0);
            let of = |k: &str| unhex(args["link"][k].as_str().unwrap());
            let ct = [of("u"), of("v")].concat();
            assert_eq!(ct.len(), PKP + VP);
            r.link.blob = blob(1, &ct).into();
            r
        }
        "mtxPoolWithdrawStepB" => {
            let mut r = now.take().unwrap();
            (r.spendEvent, r.stepA.consumed) = (5, true);
            // `_payoutBlob`: salt, `u`, a copy each for the payee and the auditor, the payee, 32 + VP zeros, their versions,
            // the spend's nullifier as the origin (PFS-0003), their count
            let n = 1 + 16 + PKP + 2 * VP + 32 + VP + 32 + 16;
            let nf = bytes_of(&el("nullifier").unwrap());
            r.nullifier.outBlob = blob(n, &[&nf[..], &[2, 2]].concat()).into();
            r
        }
        _ => {
            let a = entry == "mtxPoolWithdrawStepA";
            let at = s.leaves.len() as u32;
            s.leaves.push(el("changeLeaf").unwrap());
            let to = |k: &str| word_at(&op[k]).into();
            let link = el("linkCommit").filter(|l| *l != PqzPoolDigest::default());
            let mut r = PqzPoolSpendRecord {
                key: key.into(),
                spendEvent: if a { 3 } else { 1 },
                ..Default::default()
            };
            (r.nullifier.kind, r.nullifier.changeIndex, r.nullifier.fee) =
                (r.spendEvent, at, num("fee"));
            r.nullifier.salt = alloy::primitives::FixedBytes::from_slice(&raw("salt"));
            if s.creator {
                let m = |k: &str| {
                    u64::from_be_bytes(word_at(&op["vMemo"][k])[24..].try_into().unwrap())
                };
                r.nullifier.vMemo = [m("w0"), m("w1")];
            }
            if let Some(l) = link {
                r.nullifier.feeRecipient = to("feeRecipient");
                (r.link.linkCommit, r.link.feeL) = (l, num("feeL"));
            }
            if a {
                (r.stepA.cw, r.stepA.recipient, r.stepA.feeB) =
                    (el("cw").unwrap(), to("recipient"), num("feeB"));
                r.stepA.wMemo = alloy::primitives::FixedBytes::from_slice(&raw("wMemo"));
            } else {
                r.nullifier.w = num("amount");
                if s.link {
                    r.nullifier.recipient = to("recipient");
                }
            }
            r
        }
    };
    for x in s.spends.iter_mut().filter(|x| x.key.0 == key) {
        let event = x.spendEvent;
        *x = PqzPoolSpendRecord {
            spendEvent: event,
            ..r.clone()
        };
    }
    s.spends.push(r);
}

/// Three spends of keys of nobody's here, each a public word of its own: a public withdraw of 30 whose auditor link is owed, a withdraw's
/// step A that is not paid yet, and a public withdraw of 40 whose link landed under a key of another.
pub fn audited_spends(w: &World, s: &mut Served) {
    let blob: [u8; 20] = [0x6c; 20];
    let n = 1 + scaas_ua::facade::pqz_pack::PKP + scaas_ua::facade::pqz_pack::VP;
    w.chain
        .lock()
        .unwrap()
        .code
        .insert(hex(&blob), hex(&vec![0; n]));
    for (i, (kind, amount, linked)) in [(1, 30, false), (3, 0, false), (1, 40, true)]
        .into_iter()
        .enumerate()
    {
        let at = s.leaves.len() as u32;
        s.leaves.push(of_elem(&[at.into(); 8]));
        let mut r = PqzPoolSpendRecord {
            key: [0x51 + i as u8; 32].into(),
            spendEvent: kind,
            ..Default::default()
        };
        (r.nullifier.kind, r.nullifier.changeIndex, r.nullifier.w) = (kind, at, amount);
        r.nullifier.recipient = [0x77; 32].into();
        if kind == 1 {
            r.link.linkCommit = of_elem(&[9; 8]);
        } else {
            (r.stepA.cw, r.stepA.recipient) = (of_elem(&[8; 8]), [0x77; 32].into());
        }
        s.spends.push(r.clone());
        if linked {
            (r.link.blob, r.link.linked, r.link.keyVersion) = (blob.into(), true, 0);
            *s.spends.last_mut().unwrap() = r.clone();
            r.spendEvent = 4;
            s.spends.push(r);
        }
    }
}
