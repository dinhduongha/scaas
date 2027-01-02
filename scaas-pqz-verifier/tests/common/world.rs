// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The fake chain, the set's vector rows and the service over them: what `service.rs` and the lean routes' tests share. A test file
//! that takes it has `#![recursion_limit = "256"]`, for `json!` of the taxed payment's 41 fields.
#![allow(dead_code, unused_imports)] // each test file takes its part

pub use std::collections::{HashMap, HashSet};
pub use std::net::SocketAddr;
use std::path::PathBuf;
pub use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
pub use std::sync::{Arc, LazyLock, Mutex, OnceLock};

pub use alloy::primitives::hex;
pub use alloy::primitives::{address, b256, keccak256, Address, Bytes, Signature, B256, U256};
pub use alloy::signers::local::PrivateKeySigner;
pub use alloy::signers::SignerSync;
pub use alloy::sol_types::{Eip712Domain, SolCall, SolInterface, SolStruct, SolValue};
pub use async_trait::async_trait;
pub use axum::body::Body;
pub use axum::extract::ConnectInfo;
pub use axum::http::Request;
pub use pqz_ffi::stmt;
pub use serde_json::{json, Value};
pub use tower::ServiceExt;

pub use scaas_pqz_verifier::abi::{
    tax_second_statement_call, tax_statement_call, DebitRecordView, IPqzAuditor, IPqzPool as P,
    IPqzSecondAuditor as S, IPqzTaxedPayment as X, IPqzToken as T, IUARegistry as R, KemKey,
    MemberSig, PqzPayWithTaxArgs, PqzPoolDepositRecord, PqzPoolDigest, PqzPoolLinkRecord,
    PqzPoolNullifierRecord, PqzPoolStepARecord, PqzPoolStepASecondAuditorRecord,
    PqzTaxSecondAuditorArgs, PqzVerdict, PqzVerifyConfig, SecondAuditorLeg, SecondAuditorRecord,
    TaxedBlobView, UAAttrs, UASig,
};
pub use scaas_pqz_verifier::chain::{Block, Chain, ChainError, Rpc};
pub use scaas_pqz_verifier::{
    body_limit, check_pins, check_pins_with, http, pqz_key_hash, purpose_pqz_verdict,
    registry_domain, statement_lengths, verdict_auth_digest, verdict_digest, Config, Pqz,
    ProbeRequest, Service, PROBE_STATEMENT, VALID,
};
pub use scaas_pqz_verifier::{PqVerdictKey, VerdictKey, VerdictSigner, MLDSA65};

alloy::sol! {
    /// The registry's view the service used to sign before Fable C-1; the fake answers it with a forged hash.
    function uaAuthDigest(bytes32 ua, bytes32 purposeTag, bytes32 digest) external view returns (bytes32);
}

pub const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../smartcontracts/vectors/pqz/"
);
pub const TOKEN: Address = address!("7A7a7A7a7a7a7a7A7a7a7a7A7a7a7A7A7A7a7A7a");
pub const REGISTRY: Address = address!("5CA5000000000000000000000000000000000001");
/// A registry of the attacker's (Fable C-1): it answers every view as the real one, and a forged `uaAuthDigest`.
pub const ROGUE: Address = address!("BADBAD0000000000000000000000000000000001");
/// What a lying RPC or a rogue registry answers for `uaAuthDigest`.
pub const FORGED: B256 = B256::repeat_byte(0x66);
/// The fee blob of a taxed payment (PTX-0034, the record's `other`).
pub const FEE_BLOB: Address = address!("FEEB000000000000000000000000000000000001");
pub const RELEASE: Address = address!("5CA5000000000000000000000000000000000002");
pub const CHAIN_ID: u64 = 22779;
pub const CHAIN_UID: B256 =
    b256!("24e43dcbfc9624b23bf89409acd104d6e5671e2c41d8c192373d65519321c464");
/// The fixed test scalar of `verdict.json`'s writer (`PqzVerdictVectors.t.sol`, `VKEY = 0xA77E57`): a vector key.
pub const TEST_KEY: B256 =
    b256!("0000000000000000000000000000000000000000000000000000000000a77e57");
pub const PK: usize = stmt::PK_BYTES;
pub const A: B256 = B256::repeat_byte(0xa1);
pub const B: B256 = B256::repeat_byte(0xb2);
pub const C: B256 = B256::repeat_byte(0xc3);
pub const D: B256 = B256::repeat_byte(0xd4);
pub const AUD: B256 = B256::repeat_byte(0xad);
/// An auditor of the token's list beside the shared one (ABS-0003).
pub const LISTED: B256 = B256::repeat_byte(0xae);
/// The second auditor of a payment (SAU-0001).
pub const SECOND: B256 = B256::repeat_byte(0x5c);
pub const EPOCH: u32 = 3;
/// A debit's `ownTag` (group 3h): a named field of every debit's args.
pub const TAG: B256 = B256::repeat_byte(0x7a);
/// cx B-7: the service config at the compiled set (its release labelled with `stmt::SET`), every case at every set.
pub static CONFIG: LazyLock<String> =
    LazyLock::new(|| CONFIG_AT.replace("n2304-kmax4096", stmt::SET));
/// The harness's two switches: the reads a signer makes after an answer, only to keep, would stand among a test's own. `lean_keep.rs`
/// takes them out.
pub const QUIET: &str = "keep_signing_keys = false\nkeep_kem_keys = false\n";
pub const CONFIG_AT: &str = r#"
bind = "127.0.0.1:0"
rpc_urls = ["http://127.0.0.1:1"]
chain_id = 22779
chain_uid = "0x24e43dcbfc9624b23bf89409acd104d6e5671e2c41d8c192373d65519321c464"
registry = "0x5CA5000000000000000000000000000000000001"
registry_generation = 1
keystore = "unused-in-tests.json"
key_kind = "secp256k1"
allow_non_post_quantum_key = true
keystore_password_env = "UNUSED_IN_TESTS"
valid_minutes = 5
concurrency = 2
queue = 8
rate_per_minute = 1000
entries = ["mtxConfidentialTransferSingle", "mtxConfidentialTransferSingleCompact", "mtxConfidentialTransfer",
    "mtxConfidentialTransferCompact", "mtxConfidentialPayWithTax", "mtxUnshield", "mtxUnshieldUnwrap",
    "mtxConfidentialTransferSecondAuditor", "mtxConfidentialPayWithTaxSecondAuditor", "verifyTransferAmountSecondAuditor",
    "verifyTransferAmount"]
valid_max_secs = 1200
sig_max = 7856
record_store = "unused-in-tests.sqlite"
key_claims_max = 1000
list_max = 100
keep_signing_keys = false
keep_kem_keys = false
[releases]
"0x5CA5000000000000000000000000000000000002" = "n2304-kmax4096"
"#;

// ------------------------------------------------------------------ vectors

pub fn json_file(path: &str) -> Value {
    serde_json::from_slice(&std::fs::read(format!("{DIR}{path}")).unwrap()).unwrap()
}

/// `file` in the compiled set's vectors directory (`pqz/` for n2048-kmax1024, `pqz/<set>/` for every other set).
pub fn set_file(file: &str) -> Value {
    if stmt::SET == "n2048-kmax1024" {
        json_file(file)
    } else {
        json_file(&format!("{}/{file}", stmt::SET))
    }
}

pub fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

pub fn word(v: &Value) -> B256 {
    v.as_str().unwrap().parse().unwrap()
}

pub fn uint(v: &Value) -> u64 {
    v.as_u64()
        .unwrap_or_else(|| v.as_str().unwrap().parse().unwrap())
}

/// `(statement, proof)` of `proof_pqzl.json`'s row `form` (op 7: `case`), the statement from its file under the PQZL id.
pub fn vector(form: &str, case: Option<&str>) -> (Vec<u8>, Vec<u8>) {
    static PROOFS: OnceLock<Value> = OnceLock::new();
    let p = PROOFS.get_or_init(|| set_file("proof_pqzl.json"));
    let row = p["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["form"] == form && case.is_none_or(|c| r["statement"]["case"] == c))
        .unwrap();
    let f = set_file(row["statement"]["file"].as_str().unwrap());
    let s = f["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["form"] == form && case.is_none_or(|c| s["case"] == c))
        .unwrap();
    let st = bytes(&s["stmt"]);
    assert_eq!(
        hex::encode(keccak256(&st)),
        row["stmt_keccak"].as_str().unwrap(),
        "the PQZL-id statement of {form}"
    );
    (st, bytes(&row["proof"]))
}

// ------------------------------------------------------------------ the fake chain

#[derive(Clone, Default)]
pub struct Key {
    pub pk: Vec<u8>,
    pub pop: Vec<u8>,
    pub pop_hash: B256,
    pub sig: Vec<u8>,
}

pub fn key(pk: &[u8], pop: &[u8]) -> Key {
    Key {
        pk: pk.to_vec(),
        pop: pop.to_vec(),
        pop_hash: keccak256(pop),
        sig: vec![],
    }
}

#[derive(Default)]
pub struct World {
    pub release: Address,
    /// the registry and `chainUid` the token's code names
    pub named: (Address, B256),
    /// what the registry answers for `generation()` and `chainUid()`
    pub pins: (u8, B256),
    pub mode: u8,
    pub verifier: B256,
    pub epoch: u32,
    pub auditor: B256,
    /// the enabled entries of the token's auditor list, and the auditor assigned to a UA (ABS-0002, ABS-0003)
    pub listed: HashSet<B256>,
    pub assigned: HashMap<B256, B256>,
    /// what every statement view of the token answers
    pub statement: Vec<u8>,
    pub keys: HashMap<(B256, u64), Key>,
    pub current: HashMap<B256, u64>,
    /// a UA's kind and stored key; its KEM record by family (0: the registry's own), the payment ones each the last published; the
    /// families the release lists
    pub signing: HashMap<B256, (u16, Vec<u8>)>,
    pub kem: HashMap<(B256, u8), (u64, KemKey)>,
    pub families: U256,
    /// node → what it answers for every `keyOf`
    pub odd_keys: HashMap<usize, Vec<u8>>,
    /// a call of this selector waits for a permit
    pub held: HashMap<[u8; 4], Arc<tokio::sync::Semaphore>>,
    /// the pointer a version's record gives where it is not [`ptr`]'s; no code stands there
    pub moved: HashMap<(B256, u64), Address>,
    pub owner: HashMap<B256, B256>,
    /// the chain a scoped key's digest names in place of the one asked for (nodes that lie on it)
    pub other_chain: Option<B256>,
    /// `uaMessage(0x0142, purpose, digest)` answers set by a test (the real `R_REG` row's message)
    pub message: HashMap<(B256, B256), B256>,
    /// what `pqzEntryBlob` answers
    pub blob: Vec<u8>,
    /// what `auditorUAOf(entryRef)` answers (CTR-PQZ-0043: the auditor of the entry's epoch); absent: `auditor`
    pub auditor_of: HashMap<B256, B256>,
    /// the token's key class (CTR-PQZ-0037): `pqzOwnKey`, `pqzOpening`; its `proofSystemId()` (zero: `PQZL_ID`)
    pub own: bool,
    pub opening: bool,
    pub psid: B256,
    /// what `poolPsid()` and `poolTaxPsid()` answer (`None`: a kind without that view, whose call reverts without data)
    pub pool_psid: Option<B256>,
    pub pool_tax_psid: Option<B256>,
    /// the pool's records, by deposit number and by nullifier (`nf_key`); absent: all zero, as the views answer
    pub deposits: HashMap<u64, PqzPoolDepositRecord>,
    pub spends: HashMap<B256, PqzPoolNullifierRecord>,
    pub steps: HashMap<B256, PqzPoolStepARecord>,
    pub links: HashMap<B256, PqzPoolLinkRecord>,
    /// the token's mode of audit, its shared auditor's epoch and the auditors of the epochs before it, in its storage alone
    pub audits: u8,
    pub auditor_epoch: u32,
    pub auditors: HashMap<u32, B256>,
    /// what the token keeps of a second auditor: by entry, by entry and leg, and by nullifier (`nf_key`); absent: all zero, as the
    /// views answer
    pub seconds: HashMap<B256, SecondAuditorRecord>,
    pub second_legs: HashMap<(B256, u64), SecondAuditorLeg>,
    pub second_steps: HashMap<B256, PqzPoolStepASecondAuditorRecord>,
    /// what `secondAuditorPsid()` answers (`None`: the id of `opening`), and its twins of the pool
    pub second_psid: Option<B256>,
    pub pool_second_psid: Option<B256>,
    pub pool_tax_second_psid: Option<B256>,
    /// what `proofSystemIdTax()` answers (`None`: the tax id of `opening`)
    pub tax_psid: Option<B256>,
    /// `taxedEntry`'s record; `None`: the view reverts
    pub record: Option<TaxedBlobView>,
    /// that revert's data (a kind without the view: none)
    pub record_revert: Vec<u8>,
    /// what `kind()` answers (`None`: 12 with a `record`, else 4, a kind without the taxed payment)
    pub kind: Option<u8>,
    /// `kind()` reverts with this data
    pub kind_revert: Option<Vec<u8>>,
    /// the code at `FEE_BLOB`, after its first byte
    pub fee_blob: Vec<u8>,
    /// the token's disclosure view refuses a leg or a copy the record lacks (`PqzCore._taxedLeg`)
    pub view_refuses: bool,
    /// how many nodes the chain has (at least one); node `n` is at block `100 + n`
    pub nodes: usize,
    /// node → how many reads it answers before it stops answering (0: down, its head too)
    pub down: HashMap<usize, usize>,
    /// every read as `(node, block)`, in order
    pub seen: Vec<(usize, u64)>,
    /// each read's target and selector, in order; the selector zero for a code
    pub calls: Vec<(Address, [u8; 4])>,
    /// how many times a node was asked for its head
    pub heads: usize,
    /// blocks every node's head has grown by
    pub grown: u64,
    /// plan T9: a read by number alone refused (the strict-majority path reads by hash only)
    pub by_hash: bool,
    /// node → the UA its registry answers as every key's `keyOwner` (a node lying on a key record)
    pub lie: HashMap<usize, B256>,
    /// how many reads had been made when the proof runner ran, per run
    pub proof_at: Vec<usize>,
    /// nodes whose registry takes no signature; nodes on which `requireAuthorized` ends with `UAVerifyGas`
    pub rejects: HashSet<usize>,
    pub starved: HashSet<usize>,
    /// selector → the nodes on which that view reverts, and those that answer it with bytes of no type
    pub reverts: HashMap<[u8; 4], Vec<usize>>,
    pub revert_data: Vec<u8>,
    pub garbles: HashMap<[u8; 4], Vec<usize>>,
    /// what `pqzProofCarry` answers; the proof's hash of each debit's record, which reverts where there is none
    pub carry: u8,
    pub debits: HashMap<(B256, u64), B256>,
    /// other addresses that answer as `TOKEN`
    pub twins: HashSet<Address>,
    /// the timestamp of every block
    pub time: u64,
    /// what the `finalized` tag gives (`None`: ten blocks behind the head); `Err`: no block
    pub tag: Option<Result<u64, &'static str>>,
    /// the first block the nodes still hold
    pub oldest: u64,
    /// node 0 leaves its fork after so many reads: its block `n` is then another one under the same number
    pub fork_after: Option<usize>,
}

pub struct Fake(pub Mutex<World>);

/// `abi.encodeWithSelector` of an error of static words.
pub fn reverted(error: &str, words: &[B256]) -> ChainError {
    let sel = &keccak256(error)[..4];
    ChainError::Revert([sel, &words.concat()].concat().into())
}

impl World {
    /// `PqzCore._auditor` and `PqzAuditorLib.landing` (ABS-0001, ABS-0015) of a payment's statement view, in their order: without the
    /// copies no auditor is named; with them the named one is on the list, at its current key version, and under flag 1 or 2 the
    /// auditor of `from` or of every UA of `to`.
    pub fn landing(
        &self,
        named: (B256, u64, u8),
        from: B256,
        to: &[B256],
    ) -> Result<(), ChainError> {
        let (ua, signed, check) = named;
        let word = |v: u64| B256::from(U256::from(v));
        if st_word(&self.statement, stmt::H_AUDITOR_ON).is_zero() {
            return match named {
                (B256::ZERO, 0, 0) => Ok(()),
                _ => Err(reverted("AuditorForbidden()", &[])),
            };
        }
        if ua != self.auditor && !self.listed.contains(&ua) {
            return Err(reverted("AuditorNotListed(bytes32)", &[ua]));
        }
        let current = self.current.get(&ua).copied().unwrap_or(0);
        if signed != current {
            let words = [ua, word(signed), word(current)];
            return Err(reverted("AuditorKeyMoved(bytes32,uint64,uint64)", &words));
        }
        let side = match check {
            0 => &[][..],
            1 => &[from][..],
            2 => to,
            _ => return Err(reverted("BadAuditorCheck(uint8)", &[word(check.into())])),
        };
        for x in side {
            let a = self.assigned.get(x).filter(|a| self.listed.contains(*a));
            let resolved = *a.unwrap_or(&self.auditor);
            if resolved != ua {
                return Err(reverted(
                    "AuditorNotAssigned(bytes32,bytes32)",
                    &[ua, resolved],
                ));
            }
        }
        Ok(())
    }

    /// What the landing holds of the second auditor `ua` named at `signed` (SAU-0004, SAU-0050): a key, at its current version.
    pub fn second_named(&self, ua: B256, signed: u64) -> Result<(), ChainError> {
        let current = self.current.get(&ua).copied().unwrap_or(0);
        if !self.keys.contains_key(&(ua, current)) {
            return Err(reverted("SecondAuditorKeyMissing(bytes32)", &[ua]));
        }
        if signed != current {
            let words = [ua, U256::from(signed).into(), U256::from(current).into()];
            return Err(reverted(
                "SecondAuditorKeyMoved(bytes32,uint64,uint64)",
                &words,
            ));
        }
        Ok(())
    }
}

/// What the fake registry takes as the signature of `digest` under `purpose` by `ua`, in every leaf of a `UASig`.
pub fn seal(ua: B256, purpose: B256, digest: B256) -> B256 {
    keccak256((ua, purpose, digest).abi_encode())
}

/// The leaf signatures of a `UASig`.
fn leaves(s: &UASig) -> Vec<Bytes> {
    let inner = |m: &MemberSig| match &m.members[..] {
        [] => vec![m.sig.clone()],
        x => x.iter().map(|i| i.sig.clone()).collect(),
    };
    match &s.members[..] {
        [] => vec![s.signature.clone()],
        m => m.iter().flat_map(inner).collect(),
    }
}

/// The key of a nullifier's records.
pub fn nf_key(nf: &PqzPoolDigest) -> B256 {
    keccak256(nf.abi_encode())
}

/// The storage slot of the shared auditor of past epoch `e`, from the token's pinned layout.
pub fn auditor_slot(e: u32) -> B256 {
    static AT: LazyLock<U256> = LazyLock::new(|| {
        let dir = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../smartcontracts/evm/test/v2/layout/"
        );
        let f = std::fs::read(format!("{dir}namespaces.json")).unwrap();
        let f: Value = serde_json::from_slice(&f).unwrap();
        let ns = &f["pqz"];
        assert_eq!(ns["id"], "scaas.pqz");
        let mut labels = ns["labels"].as_array().unwrap().iter();
        let i = labels.position(|l| l == "auditorUAs[E]").unwrap();
        assert_eq!(
            [&ns["inner"][i], &ns["bytes"][i], &ns["widths"][i]],
            [&json!(0), &json!(0), &json!(32)]
        );
        U256::from_be_bytes(word(&ns["root"]).0) + U256::from(ns["slots"][i].as_u64().unwrap())
    });
    keccak256((U256::from(e), *AT).abi_encode())
}

pub fn ptr(ua: B256, v: u64) -> Address {
    Address::from_word(keccak256((ua, v).abi_encode()))
}

/// A fake pure view: the hash of its name and arguments, so another path or argument gives another answer.
pub fn tagged(name: &str, args: Vec<u8>) -> B256 {
    keccak256([name.as_bytes(), &args].concat())
}

pub fn no_kem() -> KemKey {
    KemKey {
        scheme: 0,
        mlkemEk: Bytes::new(),
        x25519: B256::ZERO,
    }
}

/// `keccak256(UAKinds.kemPk(k))`.
pub fn kem_pk_hash(k: &KemKey) -> B256 {
    keccak256([&[k.scheme], &k.mlkemEk[..], &k.x25519[..]].concat())
}

pub fn registry_separator() -> B256 {
    Eip712Domain::new(
        Some("SCaaS UARegistry".into()),
        Some("1".into()),
        Some(U256::from(CHAIN_ID)),
        Some(REGISTRY),
        Some(CHAIN_UID),
    )
    .separator()
}

/// `UAKinds.uaAuthDigest(sep, ua, purpose, digest)`.
pub fn ua_auth_digest_at(sep: B256, ua: B256, purpose: B256, digest: B256) -> B256 {
    let th = keccak256("UAAuth(bytes32 ua,bytes32 purpose,bytes32 digest)");
    keccak256(
        [
            &[0x19, 0x01][..],
            sep.as_slice(),
            keccak256((th, ua, purpose, digest).abi_encode()).as_slice(),
        ]
        .concat(),
    )
}

macro_rules! answer {
    ($sel:ident, $data:ident; $($c:ty => |$x:pat_param| $e:expr),* $(,)?) => {
        $(if $sel == <$c>::SELECTOR {
            let $x = <$c>::abi_decode(&$data).unwrap();
            return Ok(<$c>::abi_encode_returns(&$e).into());
        })*
    };
}

impl Fake {
    /// One read by `node` at `block`: recorded, then refused when the node has stopped answering.
    pub fn reach(&self, node: usize, block: Block) -> Result<(), ChainError> {
        let mut w = self.0.lock().unwrap();
        let block = match block {
            Block::Number(_) if w.by_hash => {
                return Err(ChainError::Rpc("a read by number alone".into()))
            }
            Block::Number(n) => n,
            Block::Hash(h) => U256::from_be_bytes(h.0).to::<u64>(),
        };
        let forked = node == 0 && w.fork_after.is_some_and(|n| w.seen.len() >= n);
        let before = w.seen.iter().filter(|s| s.0 == node).count();
        w.seen.push((node, block));
        if forked && block >> 32 == 0 {
            return Err(ChainError::Rpc("the block is not canonical".into()));
        }
        match w.down.get(&node) {
            Some(&n) if before >= n => Err(ChainError::Rpc(format!("node {node} down"))),
            _ => Ok(()),
        }
    }
}

#[async_trait]
impl Chain for Fake {
    fn nodes(&self) -> usize {
        self.0.lock().unwrap().nodes.max(1)
    }

    async fn head(&self, node: usize) -> Result<u64, ChainError> {
        let mut w = self.0.lock().unwrap();
        w.heads += 1;
        match w.down.get(&node) {
            Some(0) => Err(ChainError::Rpc(format!("node {node} down"))),
            _ => Ok(100 + node as u64 + w.grown),
        }
    }

    /// Block `n`'s hash is `n` as a word, on every node; on the fork node 0 changed to, with bit 32 set.
    async fn header(&self, node: usize, number: u64) -> Result<B256, ChainError> {
        let w = self.0.lock().unwrap();
        if number < w.oldest {
            return Err(ChainError::Rpc(format!("no block {number}")));
        }
        let forked = node == 0 && w.fork_after.is_some_and(|n| w.seen.len() >= n);
        let number = number | u64::from(forked) << 32;
        Ok(B256::from(U256::from(number)))
    }

    /// Ten blocks behind the head, or what the test says.
    async fn finalized(&self, node: usize) -> Result<u64, ChainError> {
        let tag = self.0.lock().unwrap().tag;
        match tag {
            Some(n) => n.map_err(|e| ChainError::Rpc(e.into())),
            None => self.head(node).await.map(|h| h - 10),
        }
    }

    async fn time(&self, node: usize, block: Block) -> Result<u64, ChainError> {
        self.reach(node, block)?;
        Ok(self.0.lock().unwrap().time)
    }

    async fn code(&self, node: usize, block: Block, at: Address) -> Result<Bytes, ChainError> {
        self.reach(node, block)?;
        let mut w = self.0.lock().unwrap();
        w.calls.push((at, [0; 4]));
        let at = if w.twins.contains(&at) { TOKEN } else { at };
        if at == TOKEN {
            // ChainEnvCode: proxy(release) ‖ chainUid ‖ registry ‖ govRouter ‖ ska ‖ hedera ‖ counts
            let mut c = hex!("363d3d373d3d3d363d73").to_vec();
            c.extend(w.release);
            c.extend(hex!("5af43d82803e903d91602b57fd5bf3"));
            c.extend(w.named.1);
            c.extend(w.named.0);
            c.extend([0u8; 43]);
            return Ok(c.into());
        }
        if at == FEE_BLOB && !w.fee_blob.is_empty() {
            return Ok([&[0u8][..], &w.fee_blob].concat().into());
        }
        let k = w.keys.iter().find(|((u, v), _)| ptr(*u, *v) == at);
        Ok(k.map(|(_, k)| [&[0u8][..], &k.pk].concat().into())
            .unwrap_or_default())
    }

    async fn storage(
        &self,
        node: usize,
        block: Block,
        at: Address,
        slot: B256,
    ) -> Result<B256, ChainError> {
        self.reach(node, block)?;
        let w = self.0.lock().unwrap();
        let mut past = w.auditors.iter();
        let ua = past.find(|(e, _)| at == TOKEN && auditor_slot(**e) == slot);
        Ok(ua.map(|x| *x.1).unwrap_or_default())
    }

    async fn call(
        &self,
        node: usize,
        block: Block,
        to: Address,
        data: Bytes,
    ) -> Result<Bytes, ChainError> {
        self.reach(node, block)?;
        let sel: [u8; 4] = data[..4].try_into().unwrap();
        let held = self.0.lock().unwrap().held.get(&sel).cloned();
        if let Some(permits) = held {
            permits.acquire().await.unwrap().forget();
        }
        let mut w = self.0.lock().unwrap();
        w.calls.push((to, sel));
        let to = if w.twins.contains(&to) { TOKEN } else { to };
        let on = |m: &HashMap<[u8; 4], Vec<usize>>| m.get(&sel).is_some_and(|n| n.contains(&node));
        if on(&w.reverts) {
            return Err(ChainError::Revert(w.revert_data.clone().into()));
        }
        if on(&w.garbles) {
            return Ok(hex!("77").into());
        }
        let st = || Bytes::from(w.statement.clone());
        let at = |ua: B256, v: u64| w.keys.get(&(ua, v)).cloned().unwrap_or_default();
        let to_key = |ua, v| w.moved.get(&(ua, v)).copied().unwrap_or(ptr(ua, v));
        if to == TOKEN {
            if let (Some(r), true) = (
                &w.record,
                w.view_refuses && sel == T::disclosureStatementCall::SELECTOR,
            ) {
                let c = T::disclosureStatementCall::abi_decode(&data).unwrap();
                let lacks = c.leg > U256::from(2)
                    || (c.leg == U256::from(2) && !r.feeLeg)
                    || (c.kind == 2 && !r.auditorOn);
                if r.part == 1 && lacks {
                    return Err(ChainError::Revert(hex!("baadf00d").into()));
                }
            }
            // `taxStatement(PqzPayWithTaxArgs,bytes32,uint64,uint8,bytes32)`, as the token: the header and block words an argument (field `f` of the
            // struct's head) or the binding gives are the call's, the rest state
            if sel == hex!("08a51b58") {
                let at = |i: usize| &data[4 + 32 * i..4 + 32 * (i + 1)];
                let n = |i: usize| U256::from_be_slice(at(i)).to::<u64>();
                let ua = |i: usize| B256::from_slice(at(i));
                // the sender (field 3); the payee (field 11), never the tax account or the fee payee
                w.landing((ua(1), n(2), n(3) as u8), ua(5 + 3), &[ua(5 + 11)])?;
                let mut s = w.statement.clone();
                s[32 * stmt::H_ENVELOPE..32 * (stmt::H_ENVELOPE + 1)].copy_from_slice(at(4));
                for (word, f) in [
                    (stmt::H_P, 0),
                    (stmt::H_VALID_UNTIL, 1),
                    (stmt::H_SHIELD_IN, 2),
                    (stmt::H_FROM, 3),
                    (stmt::H_BENEFICIARY, 5),
                ]
                .into_iter()
                .chain((20..23).zip(11..14)) // the payee, the tax account, the fee payee
                .chain((23..31).zip(15..23))
                // `taxRateLo` to `payId` (field 14, the class, is no word)
                {
                    s[32 * word..32 * (word + 1)].copy_from_slice(at(5 + f));
                }
                return Ok(<(Bytes,)>::abi_encode_params(&(s.into(),)).into());
            }
            // `taxSecondAuditorStatement(PqzPayWithTaxArgs,PqzTaxSecondAuditorArgs,bytes32)`: the same checks, then C's
            static TAX_2: LazyLock<[u8; 4]> = LazyLock::new(|| {
                let c = tax_second_statement_call(&tax_args(), &Default::default(), B256::ZERO);
                c[..4].try_into().unwrap()
            });
            if sel == *TAX_2 {
                let (t, a) = (word_of(&data[4..], 0), word_of(&data[4..], 1));
                let ua = |i: usize| B256::from_slice(&data[4 + t + 32 * i..][..32]);
                let a = [&U256::from(32).to_be_bytes::<32>()[..], &data[4 + a..]].concat();
                let a = PqzTaxSecondAuditorArgs::abi_decode(&a).unwrap();
                let named = (a.auditorUA, a.auditorKeyVersion, a.auditorCheck);
                w.landing(named, ua(3), &[ua(11)])?;
                w.second_named(a.secondAuditorUA, a.secondAuditorKeyVersion)?;
                return Ok(st().abi_encode().into());
            }
            if sel == S::transferSecondAuditorStatementCall::SELECTOR {
                let c = S::transferSecondAuditorStatementCall::abi_decode(&data).unwrap();
                let to: Vec<B256> = c.t.legs.iter().map(|l| l.ua).collect();
                let a = c.a;
                let named = (a.auditorUA, a.auditorKeyVersion, a.auditorCheck);
                w.landing(named, c.t.fromUA, &to)?;
                w.second_named(a.secondAuditorUA, a.secondAuditorKeyVersion)?;
                return Ok(st().abi_encode().into());
            }
            if sel == T::pqzProofCarryCall::SELECTOR {
                return Ok(T::pqzProofCarryCall::abi_encode_returns(&w.carry).into());
            }
            if sel == T::pqzDebitRecordCall::SELECTOR {
                let c = T::pqzDebitRecordCall::abi_decode(&data).unwrap();
                let Some(hash) = w.debits.get(&(c.ua, c.counter)) else {
                    let words = [c.ua, U256::from(c.counter).into()];
                    return Err(reverted("DebitRecordUnknown(bytes32,uint64)", &words));
                };
                let record = DebitRecordView {
                    proofHash: *hash,
                    ..Default::default()
                };
                return Ok(T::pqzDebitRecordCall::abi_encode_returns(&record).into());
            }
            if let Some(d) = w
                .kind_revert
                .clone()
                .filter(|_| sel == T::kindCall::SELECTOR)
            {
                return Err(ChainError::Revert(d.into()));
            }
            if sel == X::taxedEntryCall::SELECTOR && w.record.is_none() {
                return Err(ChainError::Revert(w.record_revert.clone().into()));
            }
            if sel == T::transferSingleStatementCall::SELECTOR {
                let c = T::transferSingleStatementCall::abi_decode(&data).unwrap();
                let named = (c.auditorUA, c.auditorKeyVersion, c.auditorCheck);
                w.landing(named, c.t.fromUA, &[c.t.toUA])?;
            }
            if sel == T::transferStatementCall::SELECTOR {
                let c = T::transferStatementCall::abi_decode(&data).unwrap();
                let to: Vec<B256> = c.t.legs.iter().map(|l| l.ua).collect();
                let named = (c.auditorUA, c.auditorKeyVersion, c.auditorCheck);
                w.landing(named, c.t.fromUA, &to)?;
            }
            if let Some(id) = w.pool_psid {
                answer! { sel, data;
                    P::poolPsidCall => |_| id,
                    P::poolDepositCall => |c| w.deposits.get(&c.n).cloned().unwrap_or_default(),
                    P::poolNullifierCall => |c| w.spends.get(&nf_key(&c.nf)).cloned().unwrap_or_default(),
                    P::poolStepACall => |c| w.steps.get(&nf_key(&c.nf)).cloned().unwrap_or_default(),
                    P::poolLinkCall => |c| w.links.get(&nf_key(&c.nf)).cloned().unwrap_or_default(),
                    P::poolDepositHiddenStatementCall => |_| st(),
                    P::poolNoteInStatementCall => |_| st(),
                    P::poolWithdrawStatementCall => |_| st(),
                    P::poolStepAStatementCall => |_| st(),
                    P::poolWithdrawHiddenStatementCall => |_| st(),
                    P::poolStepBStatementCall => |_| st(),
                    P::poolRagequitStatementCall => |_| st(),
                    P::poolLinkStatementCall => |_| st(),
                }
            }
            if let Some(id) = w.pool_tax_psid {
                answer! { sel, data;
                    P::poolTaxPsidCall => |_| id,
                    P::poolPayWithTaxStatementCall => |_| st(),
                }
            }
            // a pool payout with C: no state check, and `pk_c` from C's key at the version named, whatever is current (`_keyAtOf`)
            let second = |op: u8, ua: B256, version: u64| {
                let mut s = w.statement.clone();
                let tag = s[..32].try_into().unwrap();
                if let Some((n, f)) = stmt::pool::from_op_tag(op, tag) {
                    let l = stmt::pool::layout(n, f);
                    let i = l.iter().position(|x| x.0 == "pk_c").unwrap();
                    let o: usize = l[..i].iter().map(|x| x.1).sum();
                    match w.keys.get(&(ua, version)) {
                        Some(k) if k.pk.len() == PK => s[o..o + PK].copy_from_slice(&k.pk),
                        _ => return Err(ChainError::Revert(hex!("baadf00d").into())),
                    }
                }
                Ok(Bytes::from(s).abi_encode().into())
            };
            let record = |nf| {
                let r = w.second_steps.get(&nf_key(nf));
                r.map(|r| r.secondAuditorUA).unwrap_or_default()
            };
            if w.pool_second_psid.is_some() {
                if sel == S::poolWithdrawHiddenSecondAuditorStatementCall::SELECTOR {
                    let c = S::poolWithdrawHiddenSecondAuditorStatementCall::abi_decode(&data);
                    let a = c.unwrap().a;
                    return second(21, a.secondAuditorUA, a.secondAuditorKeyVersion);
                }
                if sel == S::poolStepBSecondAuditorStatementCall::SELECTOR {
                    let c = S::poolStepBSecondAuditorStatementCall::abi_decode(&data).unwrap();
                    let version = c.a.secondAuditorKeyVersion;
                    return second(20, record(&c.b.nullifier), version);
                }
            }
            if w.pool_tax_second_psid.is_some()
                && sel == S::poolPayWithTaxSecondAuditorStatementCall::SELECTOR
            {
                let c = S::poolPayWithTaxSecondAuditorStatementCall::abi_decode(&data);
                let b = c.unwrap().b;
                return second(22, record(&b.nullifier), b.secondAuditorKeyVersion);
            }
            if let Some(id) = w.pool_second_psid {
                answer! { sel, data;
                    S::poolSecondAuditorPsidCall => |_| id,
                    S::poolStepASecondAuditorCall => |c| w.second_steps.get(&nf_key(&c.nullifier)).cloned()
                        .unwrap_or_default(),
                    S::poolStepASecondAuditorStatementCall => |_| st(),
                }
            }
            if let Some(id) = w.pool_tax_second_psid {
                answer! { sel, data;
                    S::poolTaxSecondAuditorPsidCall => |_| id,
                }
            }
            answer! { sel, data;
                S::secondAuditorPsidCall => |_| w.second_psid.unwrap_or(second_id(w.opening)),
                S::secondAuditorOfCall => |c| w.seconds.get(&c.r#ref).cloned().unwrap_or_default(),
                S::secondAuditorLegCall => |c| w.second_legs.get(&(c.r#ref, c.leg.to())).cloned().unwrap_or_default(),
                S::disclosureSecondAuditorStatementCall => |c| {
                    let mut s = w.statement.clone();
                    s[9 * 32 - 1] = c.kind;
                    Bytes::from(s)
                },
            }
            answer! { sel, data;
                X::proofSystemIdTaxCall => |_| w.tax_psid.unwrap_or(tax_id(w.opening)),
                X::taxedEntryCall => |_| {
                    let record = w.record.clone().unwrap();
                    let blob = if record.part == 0 { Address::ZERO } else { ROGUE };
                    X::taxedEntryReturn {
                        blob,
                        record,
                        landing: Default::default(),
                    }
                },
                T::transferStatementCall => |_| st(),
                T::transferSingleStatementCall => |_| st(),
                T::burnStatementCall => |_| st(),
                T::unshieldUnwrapStatementCall => |_| st(),
                // cx B-8: as the token, the statement of the requested kind (the kind word's low byte, T-36); a test whose
                // statement is of another kind than its request then fails its positive control
                T::disclosureStatementCall => |c| {
                    let mut s = w.statement.clone();
                    if s.len() >= stmt::DISC_WORDS * 32 {
                        s[9 * 32 - 1] = c.kind;
                    }
                    Bytes::from(s)
                },
                T::kindCall => |_| w.kind.unwrap_or(if w.record.is_some() { 12 } else { 4 }),
                T::proofSystemIdCall => |_| if w.psid.is_zero() { B256::from(stmt::PQZL_ID) } else { w.psid },
                T::auditorUAOfCall => |c| w.auditor_of.get(&c.entryRef).copied().unwrap_or(w.auditor),
                T::auditorUACall => |_| w.auditor,
                T::auditorModeCall => |_| w.audits,
                T::auditorStateCall => |_| T::auditorStateReturn { epoch: w.auditor_epoch, pending: B256::ZERO, eta: 0,
                    proposer: B256::ZERO, status: 0 },
                T::pqzEntryBlobCall => |_| Bytes::from(w.blob.clone()),
                T::pqzVerifyConfigCall => |_| PqzVerifyConfig { pqzVerifyMode: w.mode, verifier: w.verifier, fixed_: false,
                    pqzVerifierEpoch: w.epoch, pending: B256::ZERO, eta: 0, noticePeriod: 0, verifierFee: 0, verifierFeeMax: 0,
                    verifierFeePending: 0, verifierFeeEta: 0, pqzOwnKey: w.own, pqzOpening: w.opening },
            }
        }
        if to == REGISTRY && sel == R::requireAuthorizedCall::SELECTOR {
            let c = R::requireAuthorizedCall::abi_decode(&data).unwrap();
            if w.starved.contains(&node) {
                return Err(reverted("UAVerifyGas()", &[]));
            }
            let want = seal(c.ua, c.purposeTag, c.digest);
            if w.rejects.contains(&node) || leaves(&c.auth).iter().any(|s| s[..] != want[..]) {
                return Err(reverted("UAUnauthorized(bytes32)", &[c.ua]));
            }
            return Ok(Bytes::new());
        }
        if to == REGISTRY || to == ROGUE {
            answer! { sel, data;
                uaAuthDigestCall => |_| FORGED,
                R::generationCall => |_| w.pins.0,
                R::chainUidCall => |_| w.pins.1,
                R::pqzKeyOfCall => |c| {
                    let v = w.current.get(&c.ua).copied().unwrap_or(0);
                    R::pqzKeyOfReturn { version: v, ptr: ptr(c.ua, v), pqzPopHash: at(c.ua, v).pop_hash, proven: false }
                },
                R::pqzKeyAtCall => |c| match w.keys.get(&(c.ua, c.version)) {
                    Some(k) => R::pqzKeyAtReturn { ptr: to_key(c.ua, c.version), pqzPopHash: k.pop_hash, proven: false },
                    None => R::pqzKeyAtReturn { ptr: Address::ZERO, pqzPopHash: B256::ZERO, proven: false },
                },
                R::pqzPopOfCall => |c| Bytes::from(at(c.ua, c.version).pop),
                // the scoped records (K3-0003) from the same map: one token, one scope per test
                R::pqzScopedKeyOfCall => |c| {
                    let v = w.current.get(&c.ua).copied().unwrap_or(0);
                    R::pqzScopedKeyOfReturn { version: v, ptr: ptr(c.ua, v), pqzPopHash: at(c.ua, v).pop_hash, proven: false }
                },
                R::pqzScopedKeyAtCall => |c| match w.keys.get(&(c.ua, c.version)) {
                    Some(k) => R::pqzScopedKeyAtReturn { ptr: to_key(c.ua, c.version), pqzPopHash: k.pop_hash, proven: false },
                    None => R::pqzScopedKeyAtReturn { ptr: Address::ZERO, pqzPopHash: B256::ZERO, proven: false },
                },
                R::pqzScopedPopOfCall => |c| Bytes::from(at(c.ua, c.version).pop),
                R::pqzScopedKeyDigestCall => |c| tagged("scoped", (c.ua, u16::from(c.keyClass), w.other_chain.unwrap_or(c.chainUid), c.token, c.version, c.pqzKeyHash)
                    .abi_encode()),
                R::pqzKeySigOfCall => |c| Bytes::from(at(c.ua, c.version).sig),
                R::keyOwnerCall => |c| w.lie.get(&node).copied().or(w.owner.get(&c.keyHash).copied()).unwrap_or_default(),
                R::kindOfCall => |c| w.signing.get(&c.ua).map_or(0x0130u16, |k| k.0),
                R::keyOfCall => |c| Bytes::from(w.odd_keys.get(&node).cloned().or(w.signing.get(&c.ua).map(|k| k.1.clone()))
                    .unwrap_or_default()),
                R::kemKeyOfCall => |c| {
                    let (version, kem) = w.kem.get(&(c.ua, 0)).cloned().unwrap_or((0, no_kem()));
                    R::kemKeyOfReturn { version, kem, sig: Bytes::new() }
                },
                R::paymentKemFamiliesCall => |_| w.families,
                R::paymentKemLatestCall => |c| w.kem.get(&(c.ua, c.family)).map_or(0, |k| k.0),
                R::paymentKemAtCall => |c| match w.kem.get(&(c.ua, c.family)).filter(|k| k.0 == c.version) {
                    Some((_, k)) => R::paymentKemAtReturn { kem: k.clone(), kemPkHash: kem_pk_hash(k), sig: Bytes::new() },
                    None => R::paymentKemAtReturn { kem: no_kem(), kemPkHash: B256::ZERO, sig: Bytes::new() },
                },
                R::registrationOfCall => |_| R::registrationOfReturn { kind: 0x0130, keyData: Bytes::new(),
                    attrs: UAAttrs { pqzKey: Bytes::new(), pqzPopHash: B256::ZERO,
                        kem: KemKey { scheme: 0, mlkemEk: Bytes::new(), x25519: B256::ZERO }, kemPkHash: B256::ZERO,
                        paymentKems: vec![] },
                    pop: Bytes::new(), pqzPop: Bytes::new() },
                R::kemRecordHashCall => |c| tagged("kem", (c.ua, c.version).abi_encode()),
                R::portableRecordDigestCall => |c| tagged("portable", (c.ua, c.kind, c.pqzKeyHash, c.kemRecordHash).abi_encode()),
                R::pqzKeyDigestCall => |c| tagged("key", (c.ua, c.pqzKeyHash).abi_encode()),
                R::pqzKeyVersionDigestCall => |c| tagged("version", (c.ua, c.version, c.pqzKeyHash).abi_encode()),
                R::uaMessageCall => |c| w.message.get(&(c.purposeTag, c.digest)).copied()
                    .unwrap_or_else(|| tagged("message", (c.kind, c.purposeTag, c.digest).abi_encode())),
            }
        }
        Err(ChainError::Revert(Bytes::new()))
    }
}

// ------------------------------------------------------------------ the service under test

pub fn signer() -> VerdictKey {
    VerdictKey::from_secret(zeroize::Zeroizing::new(TEST_KEY.to_vec())).unwrap()
}

/// An OFFCHAIN token naming this verifier at `EPOCH`; `uas[i]` holds the statement's key `i` (at `640 + i·PK`) as
/// version 0 with stored proof bytes `[i + 1; 8]`.
pub fn world(st: &[u8], uas: &[B256]) -> World {
    let mut w = World {
        release: RELEASE,
        named: (REGISTRY, CHAIN_UID),
        pins: (1, CHAIN_UID),
        mode: 1,
        verifier: signer().address().into_word(),
        epoch: EPOCH,
        auditor: AUD,
        statement: st.to_vec(),
        ..Default::default()
    };
    for (i, &u) in uas.iter().enumerate() {
        w.keys.insert(
            (u, 0),
            key(&st[640 + i * PK..640 + (i + 1) * PK], &[i as u8 + 1; 8]),
        );
    }
    w
}

/// pqz-ffi on the operation; `R_REG` accepted (the vectors hold no `R_REG` proof of the statement rows' keys)
pub fn real_op() -> Pqz {
    Arc::new(|i: &[u8]| {
        if i[0] == stmt::OP_REGISTER {
            Ok(VALID)
        } else {
            pqz_ffi::precompile(i)
        }
    })
}

pub fn all_valid() -> Pqz {
    Arc::new(|_: &[u8]| Ok(VALID))
}

/// A directory of the test's own, gone with it.
pub struct Dir(pub PathBuf);

impl Dir {
    pub fn new() -> Self {
        static MADE: AtomicUsize = AtomicUsize::new(0);
        let name = format!(
            "pqzv-lean-{}-{}",
            std::process::id(),
            MADE.fetch_add(1, SeqCst)
        );
        let d = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub struct Svc {
    pub app: axum::Router,
    pub fake: Arc<Fake>,
    pub svc: Arc<Service>,
    /// its store's
    pub dir: Arc<Dir>,
}

impl Svc {
    pub fn world(&self) -> std::sync::MutexGuard<'_, World> {
        self.fake.0.lock().unwrap()
    }
}

pub fn service(w: World, pqz: Pqz) -> Svc {
    service_with(w, pqz, signer())
}

/// [`service`] with the verdict key `key` (the signing seam, VS-0014).
pub fn service_with(w: World, pqz: Pqz, key: impl VerdictSigner + 'static) -> Svc {
    service_at(&Arc::new(Dir::new()), w, pqz, key, &CONFIG)
}

/// [`service`] on the store in `dir`.
pub fn service_in(dir: &Arc<Dir>, w: World, pqz: Pqz) -> Svc {
    service_at(dir, w, pqz, signer(), &CONFIG)
}

pub fn service_at(
    dir: &Arc<Dir>,
    w: World,
    pqz: Pqz,
    key: impl VerdictSigner + 'static,
    config: &str,
) -> Svc {
    let fake = Arc::new(Fake(Mutex::new(w)));
    let mut cfg = Config::parse(config).unwrap();
    cfg.record_store = dir.0.join("records.sqlite");
    let svc = Arc::new(Service::new(fake.clone(), pqz, key, &cfg).unwrap());
    Svc {
        app: http::router(svc.clone(), &cfg),
        fake,
        svc,
        dir: dir.clone(),
    }
}

pub async fn post(s: &Svc, path: &str, body: impl Into<Body>) -> (u16, Value) {
    let req = Request::post(path)
        .header("content-type", "application/json")
        .extension(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 9))))
        .body(body.into())
        .unwrap();
    let res = s.app.clone().oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let b = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, serde_json::from_slice(&b).unwrap_or(Value::Null))
}

pub async fn verdict(s: &Svc, req: &Value) -> (u16, Value) {
    post(s, "/v1/pqz-verdict", req.to_string()).await
}

/// The empty `PqzOpening` (a token without the opening).
pub static NO_OPENING: std::sync::LazyLock<Value> = std::sync::LazyLock::new(
    || json!({"mlkemCt": "0x", "x25519Eph": B256::ZERO, "sealedSeed": "0x"}),
);

pub fn hx(b: &[u8]) -> String {
    hex::encode_prefixed(b)
}

pub fn request(op: Value, st: &[u8], proof: &[u8]) -> Value {
    json!({"token": TOKEN, "chainId": CHAIN_ID, "op": op, "statement": hx(st), "proof": hx(proof), "pqzVerifierEpoch": EPOCH})
}

/// `op` with the auditor a payment names (ABS-0001): the shared one at key version 0, or none (all 0).
pub fn naming(mut op: Value, aud: bool) -> Value {
    op["auditorUA"] = json!(if aud { AUD } else { B256::ZERO });
    op["auditorKeyVersion"] = json!(0);
    op["auditorCheck"] = json!(0);
    op
}

/// op 1 as the TRANSFER row's statement holds it: with the auditor's copy, the shared auditor named.
pub fn single(from: B256, kv: u64, to: B256) -> Value {
    let op = json!({"entry": "mtxConfidentialTransferSingle", "args": {"p": 0, "validUntilBlock": "100", "shieldIn": "0",
        "fromUA": from, "keyVersion": kv, "toUA": to, "beneficiaryUA": B256::ZERO, "salt": hx(&[0; 16]), "ownTag": TAG, "u": "0x",
        "vTo": "0x", "vFrom": "0x", "vAuditor": "0x", "uFrom": "0x", "sealedMemo": "0x", "openingTo": NO_OPENING.clone(),
        "openingAuditor": NO_OPENING.clone()}});
    naming(op, true)
}

/// op 7 to `legs`, the parts at their real sizes (`G` groups of `u`, a `v` and `vAuditor` per leg, the memo)
pub fn multi(from: B256, legs: &[B256], aud: bool) -> Value {
    let g = stmt::groups(legs.len(), aud);
    let v = hx(&[0; stmt::V_BYTES]);
    let va = if aud { v.clone() } else { "0x".into() };
    let op = json!({"entry": "mtxConfidentialTransfer", "args": {"p": 0, "validUntilBlock": "100", "shieldIn": "0", "fromUA": from,
        "keyVersion": 0, "beneficiaryUA": B256::ZERO, "decoyFee": "0", "salt": hx(&[0; 16]), "ownTag": TAG,
        "u": vec![hx(&[0; PK]); g], "legs": legs.iter().map(|l| json!({"ua": l, "v": v, "vAuditor": va})).collect::<Vec<_>>(),
        "vFrom": v, "sealedMemo": hx(&vec![0; 2 + 40 * legs.len()])}});
    naming(op, aud)
}

pub fn unshield(from: B256, kv: u64) -> Value {
    json!({"entry": "mtxUnshield", "args": {"p": 0, "validUntilBlock": "100", "shieldIn": "0", "fromUA": from,
        "keyVersion": kv, "beneficiaryUA": B256::ZERO, "ownTag": TAG, "u": "0x", "vFrom": "0x"}, "amount": "5", "recipient": C})
}

/// Signed by this verifier: the verdict exactly the expected one, the signature over the registry's `uaAuthDigest` of
/// its digest in the token's domain, `validUntil` within the configured minutes.
pub fn assert_signed(r: &(u16, Value), statement_hash: B256, proof_hash: B256) {
    assert_signed_as(r, statement_hash, proof_hash, stmt::PQZL_ID.into());
}

/// `assert_signed` under the token's `proofSystemId` `psid` (K3-0004: `PQZL_SPLIT_ID` on an opening token).
pub fn assert_signed_as(r: &(u16, Value), statement_hash: B256, proof_hash: B256, psid: B256) {
    assert_eq!(r.0, 200, "{}", r.1);
    let valid_until = r.1["pqzVerdict"]["validUntil"].as_u64().unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        valid_until > now && valid_until <= now + 5 * 60,
        "validUntil {valid_until}"
    );
    let v = PqzVerdict {
        token: TOKEN,
        chainId: U256::from(CHAIN_ID),
        proofSystemId: psid,
        statementHash: statement_hash,
        proofHash: proof_hash,
        pqzVerifierEpoch: EPOCH,
        validUntil: valid_until,
    };
    assert_eq!(r.1["pqzVerdict"], serde_json::to_value(&v).unwrap());
    let sig = &r.1["pqzVerdictSig"];
    assert_eq!(
        (
            sig["keyData"].as_str(),
            sig["members"].as_array().map(Vec::len)
        ),
        (Some("0x"), Some(0))
    );
    let auth = ua_auth_digest_at(
        registry_separator(),
        signer().address().into_word(),
        purpose_pqz_verdict(),
        verdict_digest(&v, CHAIN_UID),
    );
    let s = Signature::from_raw(&bytes(&sig["signature"])).unwrap();
    assert_eq!(
        s.recover_address_from_prehash(&auth).unwrap(),
        signer().address()
    );
    assert_ne!(
        s.recover_address_from_prehash(&FORGED).ok(),
        Some(signer().address()),
        "the RPC's uaAuthDigest signed"
    );
}

pub fn assert_refused(r: &(u16, Value), error: &str) {
    assert_eq!(r.1["error"], error, "{} {}", r.0, r.1);
    assert_ne!(r.0, 200);
    assert!(r.1.get("pqzVerdictSig").is_none() && r.1.get("pqzVerdict").is_none());
}

/// The service over three fake nodes that answer by hash only, under `strict_majority`.
pub fn strict_service(w: World, pqz: Pqz) -> Svc {
    let w = World {
        nodes: 3,
        by_hash: true,
        ..w
    };
    let dir = Arc::new(Dir::new());
    service_at(&dir, w, pqz, signer(), &strict_config())
}

pub fn strict_config() -> String {
    CONFIG.replace(r#"rpc_urls = ["http://127.0.0.1:1"]"#,
        "rpc_urls = [\"http://127.0.0.1:1\", \"http://127.0.0.1:2\", \"http://127.0.0.1:3\"]\nrpc_policy = \"strict_majority\"")
}

/// The word `i` of `b`, an offset.
fn word_of(b: &[u8], i: usize) -> usize {
    U256::from_be_slice(&b[32 * i..][..32]).to()
}

/// Some `PqzPayWithTaxArgs`: what a selector needs of them.
pub fn tax_args() -> PqzPayWithTaxArgs {
    serde_json::from_value(tax_op(&vec![0; 1_024], false)["args"].take()).unwrap()
}

/// The set's id with a second auditor of a token by its opening flag (SAU-0021).
pub fn second_id(opening: bool) -> B256 {
    B256::from(if opening {
        stmt::aud2::PQZL_AUD2_SPLIT_ID
    } else {
        stmt::aud2::PQZL_AUD2_ID
    })
}

/// `(statement, proof)` of the row `case` of `proof_pqzl_aud2.json`: a payment's form, or `DISCLOSE-AUD2-w<window>`.
pub fn second_vector(case: &str) -> (Vec<u8>, Vec<u8>) {
    static FILE: OnceLock<Value> = OnceLock::new();
    let f = FILE.get_or_init(|| set_file("proof_pqzl_aud2.json"));
    let rows = ["rows", "disclosures"].map(|k| f[k].as_array().unwrap());
    let r = rows.into_iter().flatten().find(|r| r["case"] == case);
    let r = r.unwrap();
    (bytes(&r["stmt"]), bytes(&r["proof"]))
}

/// The set's tax id of a token by its opening flag (PTX-0021).
pub fn tax_id(opening: bool) -> B256 {
    B256::from(if opening {
        stmt::tax::PQZL_TAX_SPLIT_ID
    } else {
        stmt::tax::PQZL_TAX_ID
    })
}

/// `(statement, proof)` of `proof_pqzl_tax.json`'s row `S<s>F<f>A<a>`.
pub fn tax_vector(case: &str) -> (Vec<u8>, Vec<u8>) {
    static FILE: OnceLock<Value> = OnceLock::new();
    let f = FILE.get_or_init(|| set_file("proof_pqzl_tax.json"));
    let rows = f["rows"].as_array().unwrap();
    let r = rows.iter().find(|r| r["case"] == case).unwrap();
    (bytes(&r["stmt"]), bytes(&r["proof"]))
}

pub fn st_word(st: &[u8], i: usize) -> B256 {
    B256::from_slice(&st[32 * i..32 * (i + 1)])
}

/// The parties of a taxed statement in its keys' order: the sender, the payee, the tax account, [the fee payee], [the auditor].
pub fn tax_parties(st: &[u8]) -> Vec<B256> {
    let mut v = vec![
        st_word(st, stmt::H_FROM),
        st_word(st, 20),
        st_word(st, 21),
        st_word(st, 22),
        AUD,
    ];
    if st_word(st, stmt::H_AUDITOR_ON).is_zero() {
        v.pop();
    }
    v.retain(|u| !u.is_zero());
    v
}

/// [`world`] for a taxed statement: key `i` at `1024 + i·PK`; the sender's at version 1 with a version 2 beside it, every other
/// party's current one at version 3.
pub fn tax_world(st: &[u8], opening: bool) -> World {
    let mut w = world(st, &[]);
    (w.opening, w.own) = (opening, opening);
    if opening {
        w.psid = stmt::PQZL_SPLIT_ID.into();
    }
    for (i, u) in tax_parties(st).into_iter().enumerate() {
        let v = if i == 0 { 1 } else { 3 };
        w.current.insert(u, if i == 0 { 2 } else { 3 });
        w.keys.insert(
            (u, v),
            key(&st[1024 + i * PK..1024 + (i + 1) * PK], &[i as u8 + 1; 8]),
        );
    }
    w
}

/// The entry's `op` for `st`: every argument the statement's words name, every ciphertext part and opening of its form at its size.
pub fn tax_op(st: &[u8], opening: bool) -> Value {
    let (fee, aud) = (
        !st_word(st, 22).is_zero(),
        !st_word(st, stmt::H_AUDITOR_ON).is_zero(),
    );
    let n = |i: usize| U256::from_be_bytes(st_word(st, i).0).to::<u64>();
    let part = |on: bool, len: usize| if on { hx(&vec![0; len]) } else { "0x".into() };
    let open = |on: bool| {
        if on {
            json!({"mlkemCt": hx(&[0; 1568]), "x25519Eph": TAG, "sealedSeed": hx(&[0; 48])})
        } else {
            NO_OPENING.clone()
        }
    };
    let v = stmt::V_BYTES;
    let op = json!({"entry": "mtxConfidentialPayWithTax", "binding": st_word(st, stmt::H_ENVELOPE), "args": {
        "p": n(stmt::H_P), "validUntilBlock": n(stmt::H_VALID_UNTIL).to_string(),
        "shieldIn": n(stmt::H_SHIELD_IN).to_string(), "fromUA": st_word(st, stmt::H_FROM), "keyVersion": 1,
        "beneficiaryUA": st_word(st, stmt::H_BENEFICIARY), "salt": hx(&[0; 16]), "ownTag": TAG, "vFrom": part(true, v),
        "uFrom": part(opening, PK), "sealedMemo": hx(&vec![0; if fee { 122 } else { 82 }]), "payee": st_word(st, 20),
        "taxAccount": st_word(st, 21), "feePayee": st_word(st, 22), "taxClass": 1, "taxRateLo": n(23), "taxFloor": n(24),
        "taxRateHi": n(25), "taxCap": n(26), "minAmt": n(27), "feeRateLo": n(28), "feeFloor": n(29),
        "payId": st_word(st, 30), "envelopePayee": "0x", "kemVersionPayee": 0, "envelopeTax": "0x", "kemVersionTax": 0,
        "sealedRef": part(opening, 80), "uPay": part(true, PK), "vNet": part(true, v), "vTax": part(true, v),
        "vNetAuditor": part(aud, v), "vTaxAuditor": part(aud, v), "uFee": part(fee, PK), "vFee": part(fee, v),
        "vFeeAuditor": part(fee && aud, v), "openingPayee": open(opening), "openingTax": open(opening),
        "openingAuditor": open(opening && aud), "openingFeePayee": open(opening && fee),
        "openingFeeAuditor": open(opening && fee && aud)}});
    let mut op = naming(op, aud);
    op["auditorKeyVersion"] = json!(if aud { 3 } else { 0 }); // the current one in `tax_world`
    op
}

/// The production entry (the split id is served there only), `R_REG` accepted.
pub fn real_offchain() -> Pqz {
    Arc::new(|i: &[u8]| {
        if i[0] == stmt::OP_REGISTER {
            Ok(VALID)
        } else {
            scaas_pqz_verifier::offchain(i)
        }
    })
}

/// A payment of `op` (1, 7 or 16) by real vectors that names `LISTED` at key version 4 with flag 0: the request's `op`, the statement, the
/// proof, the verdict's `proofSystemId`, and a world where the statement's auditor key is `LISTED`'s and the shared auditor holds
/// another key at the same version.
pub fn audited(op: u8) -> (Value, Vec<u8>, Vec<u8>, B256, World) {
    let (mut o, (st, proof), psid, mut w, held) = match op {
        1 => {
            let v = vector("TRANSFER", None);
            let w = world(&v.0, &[A, B, AUD]);
            (single(A, 0, B), v, stmt::PQZL_ID.into(), w, 0)
        }
        7 => {
            let v = vector("TRANSFER-MULTI", Some("M2-on"));
            let w = world(&v.0, &[A, C, D, AUD]);
            (multi(A, &[C, D], true), v, stmt::PQZL_ID.into(), w, 0)
        }
        _ => {
            let v = tax_vector("S0F1A1");
            let w = tax_world(&v.0, false);
            (tax_op(&v.0, false), v, tax_id(false), w, 3)
        }
    };
    let k = w.keys.remove(&(AUD, held)).unwrap();
    w.keys.insert((LISTED, 4), k);
    w.keys.insert((AUD, 4), key(&[5; PK], &[0x5a; 8]));
    w.current.extend([(LISTED, 4), (AUD, 4)]);
    w.listed.insert(LISTED);
    o["auditorUA"] = json!(LISTED);
    o["auditorKeyVersion"] = json!(4);
    (o, st, proof, psid, w)
}

/// `w` under one of the two read policies.
pub fn under(strict: bool, w: World, pqz: Pqz) -> Svc {
    if strict {
        strict_service(w, pqz)
    } else {
        service(w, pqz)
    }
}

/// The legs' owners in [`tax_entry`], leg order.
pub const LEGS: [B256; 3] = [C, D, B];

/// The origin of an op blob before its count (PFS-0003): `kind` 1, a payment from a balance, `fromUA ‖ sendCounter`; 2, a pool payout,
/// its nullifier's two words.
pub fn origin(kind: u8) -> Vec<u8> {
    let mut o = vec![0xF0; if kind == 1 { 40 } else { 64 }];
    o.push(kind);
    o
}

/// A landed taxed payment by PTX-0034's layout: its record, its main blob and, with a fee leg, its fee blob. Without the opening
/// one envelope to the payee, with it the sealed reference; every byte that is no owner is 0x5e.
pub fn tax_entry(opening: bool, fee: bool, aud: bool) -> (TaxedBlobView, Vec<u8>, Vec<u8>) {
    let group = (u64::BITS - stmt::Q.leading_zeros()) as usize / 2;
    let (pkp, vp) = (PK / 32 * group, stmt::V_BYTES / 32 * group);
    let (a, s) = (usize::from(aud), usize::from(opening));
    let x = |n: usize| vec![0x5e; n];
    let main = [
        &x(16 + pkp + (1 + a) * vp)[..],
        LEGS[0].as_slice(),
        &x((1 + a) * vp),
        LEGS[1].as_slice(),
        &x(32 + if opening { 80 } else { 1688 }),
        &x(s * pkp + vp + s * 1648 * (2 + a)),
        TAG.as_slice(),
        &x(8 * (2 + a)),
        &origin(1),
        &[2 + a as u8],
    ]
    .concat();
    let fee_blob = [
        &x(pkp + (1 + a) * vp)[..],
        LEGS[2].as_slice(),
        &x(s * 1648 * (1 + a) + 8 * (1 + a)),
        &origin(1),
        &[1 + a as u8],
    ]
    .concat();
    let r = TaxedBlobView {
        part: 1,
        opening,
        auditorOn: aud,
        feeLeg: fee,
        envelope0: !opening,
        sealedRef: opening,
        taxClass: 1,
        auditorUA: if aud { AUD } else { B256::ZERO },
        other: if fee { FEE_BLOB } else { Address::ZERO },
        ..Default::default()
    };
    (r, main, if fee { fee_blob } else { vec![] })
}

/// A disclosure of `leg` under `kind`.
pub fn disclose(leg: U256, kind: u8) -> Value {
    json!({"entry": "verifyTransferAmount",
        "args": {"entryRef": B256::repeat_byte(0xee), "leg": leg.to_string(), "amount": "5", "kind": kind, "keyVersion": 0}})
}

/// A token holding `entry`, on which only `owner`'s record holds the key the disclosure statement `st` names.
pub fn disclosing(st: &[u8], entry: (TaxedBlobView, Vec<u8>, Vec<u8>), owner: B256) -> World {
    let at = stmt::DISC_WORDS * 32;
    let mut w = world(st, &[]);
    for u in [A, B, C, D, AUD] {
        w.keys.insert((u, 0), key(&[7; PK], &[8; 8]));
    }
    w.keys.insert((owner, 0), key(&st[at..at + PK], &[7; 8]));
    (w.opening, w.own) = (entry.0.opening, entry.0.opening);
    if w.opening {
        w.psid = stmt::PQZL_SPLIT_ID.into();
    }
    (w.record, w.blob, w.fee_blob) = (Some(entry.0), entry.1, entry.2);
    w
}
