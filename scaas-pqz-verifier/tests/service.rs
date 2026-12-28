// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! T48 (3f spec §11.2, §15's Service row): the service through its HTTP door against a fake chain that answers fixed
//! views, with pqz-ffi real (the set's vector rows: real statements, real proofs, the real `R_REG` row) or faked where
//! a negative path must not depend on the proof. Positive control first, then one change at a time.

#![recursion_limit = "256"] // `json!` of the taxed payment's 41 fields

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};

use alloy::primitives::hex;
use alloy::primitives::{address, b256, keccak256, Address, Bytes, Signature, B256, U256};
use alloy::signers::local::PrivateKeySigner;
use alloy::signers::SignerSync;
use alloy::sol_types::{Eip712Domain, SolCall, SolInterface, SolStruct, SolValue};
use async_trait::async_trait;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use pqz_ffi::stmt;
use serde_json::{json, Value};
use tower::ServiceExt;

use scaas_pqz_verifier::abi::{
    tax_statement_call, IPqzAuditor, IPqzTaxedPayment as X, IPqzToken as T, IUARegistry as R,
    KemKey, PqzPayWithTaxArgs, PqzVerdict, PqzVerifyConfig, TaxedBlobView, UAAttrs,
};
use scaas_pqz_verifier::chain::{Block, Chain, ChainError, Rpc};
use scaas_pqz_verifier::{
    body_limit, check_pins, check_pins_with, http, pqz_key_hash, purpose_pqz_verdict,
    registry_domain, statement_lengths, verdict_auth_digest, verdict_digest, Config, Pqz,
    ProbeRequest, Service, PROBE_STATEMENT, VALID,
};
use scaas_pqz_verifier::{PqVerdictKey, VerdictKey, VerdictSigner, MLDSA65};

alloy::sol! {
    /// The registry's view the service used to sign before Fable C-1; the fake answers it with a forged hash.
    function uaAuthDigest(bytes32 ua, bytes32 purposeTag, bytes32 digest) external view returns (bytes32);
}

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../smartcontracts/vectors/pqz/"
);
const TOKEN: Address = address!("7A7a7A7a7a7a7a7A7a7a7a7A7a7a7A7A7A7a7A7a");
const REGISTRY: Address = address!("5CA5000000000000000000000000000000000001");
/// A registry of the attacker's (Fable C-1): it answers every view as the real one, and a forged `uaAuthDigest`.
const ROGUE: Address = address!("BADBAD0000000000000000000000000000000001");
/// What a lying RPC or a rogue registry answers for `uaAuthDigest`.
const FORGED: B256 = B256::repeat_byte(0x66);
/// The fee blob of a taxed payment (PTX-0034, the record's `other`).
const FEE_BLOB: Address = address!("FEEB000000000000000000000000000000000001");
const RELEASE: Address = address!("5CA5000000000000000000000000000000000002");
const CHAIN_ID: u64 = 22779;
const CHAIN_UID: B256 = b256!("24e43dcbfc9624b23bf89409acd104d6e5671e2c41d8c192373d65519321c464");
/// The fixed test scalar of `verdict.json`'s writer (`PqzVerdictVectors.t.sol`, `VKEY = 0xA77E57`): a vector key.
const TEST_KEY: B256 = b256!("0000000000000000000000000000000000000000000000000000000000a77e57");
const PK: usize = stmt::PK_BYTES;
const A: B256 = B256::repeat_byte(0xa1);
const B: B256 = B256::repeat_byte(0xb2);
const C: B256 = B256::repeat_byte(0xc3);
const D: B256 = B256::repeat_byte(0xd4);
const AUD: B256 = B256::repeat_byte(0xad);
/// An auditor of the token's list beside the shared one (ABS-0003).
const LISTED: B256 = B256::repeat_byte(0xae);
const EPOCH: u32 = 3;
/// A debit's `ownTag` (group 3h): a named field of every debit's args.
const TAG: B256 = B256::repeat_byte(0x7a);
/// cx B-7: the service config at the compiled set (its release labelled with `stmt::SET`), every case at every set.
static CONFIG: LazyLock<String> = LazyLock::new(|| CONFIG_AT.replace("n2304-kmax4096", stmt::SET));
const CONFIG_AT: &str = r#"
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
[releases]
"0x5CA5000000000000000000000000000000000002" = "n2304-kmax4096"
"#;

// ------------------------------------------------------------------ vectors

fn json_file(path: &str) -> Value {
    serde_json::from_slice(&std::fs::read(format!("{DIR}{path}")).unwrap()).unwrap()
}

/// `file` in the compiled set's vectors directory (`pqz/` for n2048-kmax1024, `pqz/<set>/` for every other set).
fn set_file(file: &str) -> Value {
    if stmt::SET == "n2048-kmax1024" {
        json_file(file)
    } else {
        json_file(&format!("{}/{file}", stmt::SET))
    }
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn word(v: &Value) -> B256 {
    v.as_str().unwrap().parse().unwrap()
}

fn uint(v: &Value) -> u64 {
    v.as_u64()
        .unwrap_or_else(|| v.as_str().unwrap().parse().unwrap())
}

/// `(statement, proof)` of `proof_pqzl.json`'s row `form` (op 7: `case`), the statement from its file under the PQZL id.
fn vector(form: &str, case: Option<&str>) -> (Vec<u8>, Vec<u8>) {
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
struct Key {
    pk: Vec<u8>,
    pop: Vec<u8>,
    pop_hash: B256,
    sig: Vec<u8>,
}

fn key(pk: &[u8], pop: &[u8]) -> Key {
    Key {
        pk: pk.to_vec(),
        pop: pop.to_vec(),
        pop_hash: keccak256(pop),
        sig: vec![],
    }
}

#[derive(Default)]
struct World {
    release: Address,
    /// the registry and `chainUid` the token's code names
    named: (Address, B256),
    /// what the registry answers for `generation()` and `chainUid()`
    pins: (u8, B256),
    mode: u8,
    verifier: B256,
    epoch: u32,
    auditor: B256,
    /// the enabled entries of the token's auditor list, and the auditor assigned to a UA (ABS-0002, ABS-0003)
    listed: HashSet<B256>,
    assigned: HashMap<B256, B256>,
    /// what every statement view of the token answers
    statement: Vec<u8>,
    keys: HashMap<(B256, u64), Key>,
    current: HashMap<B256, u64>,
    owner: HashMap<B256, B256>,
    /// `uaMessage(0x0142, purpose, digest)` answers set by a test (the real `R_REG` row's message)
    message: HashMap<(B256, B256), B256>,
    /// what `pqzEntryBlob` answers
    blob: Vec<u8>,
    /// what `auditorUAOf(entryRef)` answers (CTR-PQZ-0043: the auditor of the entry's epoch); absent: `auditor`
    auditor_of: HashMap<B256, B256>,
    /// the token's key class (CTR-PQZ-0037): `pqzOwnKey`, `pqzOpening`; its `proofSystemId()` (zero: `PQZL_ID`)
    own: bool,
    opening: bool,
    psid: B256,
    /// what `proofSystemIdTax()` answers (`None`: the tax id of `opening`)
    tax_psid: Option<B256>,
    /// `taxedEntry`'s record; `None`: the view reverts
    record: Option<TaxedBlobView>,
    /// that revert's data (a kind without the view: none)
    record_revert: Vec<u8>,
    /// what `kind()` answers (`None`: 12 with a `record`, else 4, a kind without the taxed payment)
    kind: Option<u8>,
    /// `kind()` reverts with this data
    kind_revert: Option<Vec<u8>>,
    /// the code at `FEE_BLOB`, after its first byte
    fee_blob: Vec<u8>,
    /// the token's disclosure view refuses a leg or a copy the record lacks (`PqzCore._taxedLeg`)
    view_refuses: bool,
    /// how many nodes the chain has (at least one); node `n` is at block `100 + n`
    nodes: usize,
    /// node → how many reads it answers before it stops answering (0: down, its head too)
    down: HashMap<usize, usize>,
    /// every read as `(node, block)`, in order
    seen: Vec<(usize, u64)>,
    /// plan T9: a read by number alone refused (the strict-majority path reads by hash only)
    by_hash: bool,
    /// node → the UA its registry answers as every key's `keyOwner` (a node lying on a key record)
    lie: HashMap<usize, B256>,
    /// how many reads had been made when the proof runner ran, per run
    proof_at: Vec<usize>,
}

struct Fake(Mutex<World>);

/// `abi.encodeWithSelector` of an error of static words.
fn reverted(error: &str, words: &[B256]) -> ChainError {
    let sel = &keccak256(error)[..4];
    ChainError::Revert([sel, &words.concat()].concat().into())
}

impl World {
    /// `PqzCore._auditor` and `PqzAuditorLib.landing` (ABS-0001, ABS-0015) of a payment's statement view, in their order: without the
    /// copies no auditor is named; with them the named one is on the list, at its current key version, and under flag 1 or 2 the
    /// auditor of `from` or of every UA of `to`.
    fn landing(&self, named: (B256, u64, u8), from: B256, to: &[B256]) -> Result<(), ChainError> {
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
}

fn ptr(ua: B256, v: u64) -> Address {
    Address::from_word(keccak256((ua, v).abi_encode()))
}

/// A fake pure view: the hash of its name and arguments, so another path or argument gives another answer.
fn tagged(name: &str, args: Vec<u8>) -> B256 {
    keccak256([name.as_bytes(), &args].concat())
}

fn registry_separator() -> B256 {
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
fn ua_auth_digest_at(sep: B256, ua: B256, purpose: B256, digest: B256) -> B256 {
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
    fn reach(&self, node: usize, block: Block) -> Result<(), ChainError> {
        let mut w = self.0.lock().unwrap();
        let block = match block {
            Block::Number(_) if w.by_hash => {
                return Err(ChainError::Rpc("a read by number alone".into()))
            }
            Block::Number(n) => n,
            Block::Hash(h) => U256::from_be_bytes(h.0).to::<u64>(),
        };
        let before = w.seen.iter().filter(|s| s.0 == node).count();
        w.seen.push((node, block));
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
        match self.0.lock().unwrap().down.get(&node) {
            Some(0) => Err(ChainError::Rpc(format!("node {node} down"))),
            _ => Ok(100 + node as u64),
        }
    }

    /// Block `n`'s hash is `n` as a word, on every node.
    async fn header(&self, _node: usize, number: u64) -> Result<B256, ChainError> {
        Ok(B256::from(U256::from(number)))
    }

    async fn code(&self, node: usize, block: Block, at: Address) -> Result<Bytes, ChainError> {
        self.reach(node, block)?;
        let w = self.0.lock().unwrap();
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

    async fn call(
        &self,
        node: usize,
        block: Block,
        to: Address,
        data: Bytes,
    ) -> Result<Bytes, ChainError> {
        self.reach(node, block)?;
        let w = self.0.lock().unwrap();
        let sel: [u8; 4] = data[..4].try_into().unwrap();
        let st = || Bytes::from(w.statement.clone());
        let at = |ua: B256, v: u64| w.keys.get(&(ua, v)).cloned().unwrap_or_default();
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
                T::pqzEntryBlobCall => |_| Bytes::from(w.blob.clone()),
                T::pqzVerifyConfigCall => |_| PqzVerifyConfig { pqzVerifyMode: w.mode, verifier: w.verifier, fixed_: false,
                    pqzVerifierEpoch: w.epoch, pending: B256::ZERO, eta: 0, noticePeriod: 0, verifierFee: 0, verifierFeeMax: 0,
                    verifierFeePending: 0, verifierFeeEta: 0, pqzOwnKey: w.own, pqzOpening: w.opening },
            }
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
                    Some(k) => R::pqzKeyAtReturn { ptr: ptr(c.ua, c.version), pqzPopHash: k.pop_hash, proven: false },
                    None => R::pqzKeyAtReturn { ptr: Address::ZERO, pqzPopHash: B256::ZERO, proven: false },
                },
                R::pqzPopOfCall => |c| Bytes::from(at(c.ua, c.version).pop),
                // the scoped records (K3-0003) from the same map: one token, one scope per test
                R::pqzScopedKeyOfCall => |c| {
                    let v = w.current.get(&c.ua).copied().unwrap_or(0);
                    R::pqzScopedKeyOfReturn { version: v, ptr: ptr(c.ua, v), pqzPopHash: at(c.ua, v).pop_hash, proven: false }
                },
                R::pqzScopedKeyAtCall => |c| match w.keys.get(&(c.ua, c.version)) {
                    Some(k) => R::pqzScopedKeyAtReturn { ptr: ptr(c.ua, c.version), pqzPopHash: k.pop_hash, proven: false },
                    None => R::pqzScopedKeyAtReturn { ptr: Address::ZERO, pqzPopHash: B256::ZERO, proven: false },
                },
                R::pqzScopedPopOfCall => |c| Bytes::from(at(c.ua, c.version).pop),
                R::pqzScopedKeyDigestCall => |c| tagged("scoped", (c.ua, u16::from(c.keyClass), c.chainUid, c.token, c.version, c.pqzKeyHash)
                    .abi_encode()),
                R::pqzKeySigOfCall => |c| Bytes::from(at(c.ua, c.version).sig),
                R::keyOwnerCall => |c| w.lie.get(&node).copied().or(w.owner.get(&c.keyHash).copied()).unwrap_or_default(),
                R::kindOfCall => |_| 0x0130u16,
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

fn signer() -> VerdictKey {
    VerdictKey::from_secret(zeroize::Zeroizing::new(TEST_KEY.to_vec())).unwrap()
}

/// An OFFCHAIN token naming this verifier at `EPOCH`; `uas[i]` holds the statement's key `i` (at `640 + i·PK`) as
/// version 0 with stored proof bytes `[i + 1; 8]`.
fn world(st: &[u8], uas: &[B256]) -> World {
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
fn real_op() -> Pqz {
    Arc::new(|i: &[u8]| {
        if i[0] == stmt::OP_REGISTER {
            Ok(VALID)
        } else {
            pqz_ffi::precompile(i)
        }
    })
}

fn all_valid() -> Pqz {
    Arc::new(|_: &[u8]| Ok(VALID))
}

struct Svc {
    app: axum::Router,
    fake: Arc<Fake>,
}

impl Svc {
    fn world(&self) -> std::sync::MutexGuard<'_, World> {
        self.fake.0.lock().unwrap()
    }
}

fn service(w: World, pqz: Pqz) -> Svc {
    service_with(w, pqz, signer())
}

/// [`service`] with the verdict key `key` (the signing seam, VS-0014).
fn service_with(w: World, pqz: Pqz, key: impl VerdictSigner + 'static) -> Svc {
    let fake = Arc::new(Fake(Mutex::new(w)));
    let cfg = Config::parse(&CONFIG).unwrap();
    let svc = Arc::new(Service::new(fake.clone(), pqz, key, &cfg).unwrap());
    Svc {
        app: http::router(svc, &cfg),
        fake,
    }
}

async fn post(s: &Svc, path: &str, body: impl Into<Body>) -> (u16, Value) {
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

async fn verdict(s: &Svc, req: &Value) -> (u16, Value) {
    post(s, "/v1/pqz-verdict", req.to_string()).await
}

/// The empty `PqzOpening` (a token without the opening).
static NO_OPENING: std::sync::LazyLock<Value> = std::sync::LazyLock::new(
    || json!({"mlkemCt": "0x", "x25519Eph": B256::ZERO, "sealedSeed": "0x"}),
);

fn hx(b: &[u8]) -> String {
    hex::encode_prefixed(b)
}

fn request(op: Value, st: &[u8], proof: &[u8]) -> Value {
    json!({"token": TOKEN, "chainId": CHAIN_ID, "op": op, "statement": hx(st), "proof": hx(proof), "pqzVerifierEpoch": EPOCH})
}

/// `op` with the auditor a payment names (ABS-0001): the shared one at key version 0, or none (all 0).
fn naming(mut op: Value, aud: bool) -> Value {
    op["auditorUA"] = json!(if aud { AUD } else { B256::ZERO });
    op["auditorKeyVersion"] = json!(0);
    op["auditorCheck"] = json!(0);
    op
}

/// op 1 as the TRANSFER row's statement holds it: with the auditor's copy, the shared auditor named.
fn single(from: B256, kv: u64, to: B256) -> Value {
    let op = json!({"entry": "mtxConfidentialTransferSingle", "args": {"p": 0, "validUntilBlock": "100", "shieldIn": "0",
        "fromUA": from, "keyVersion": kv, "toUA": to, "beneficiaryUA": B256::ZERO, "salt": hx(&[0; 16]), "ownTag": TAG, "u": "0x",
        "vTo": "0x", "vFrom": "0x", "vAuditor": "0x", "uFrom": "0x", "sealedMemo": "0x", "openingTo": NO_OPENING.clone(),
        "openingAuditor": NO_OPENING.clone()}});
    naming(op, true)
}

/// op 7 to `legs`, the parts at their real sizes (`G` groups of `u`, a `v` and `vAuditor` per leg, the memo)
fn multi(from: B256, legs: &[B256], aud: bool) -> Value {
    let g = stmt::groups(legs.len(), aud);
    let v = hx(&[0; stmt::V_BYTES]);
    let va = if aud { v.clone() } else { "0x".into() };
    let op = json!({"entry": "mtxConfidentialTransfer", "args": {"p": 0, "validUntilBlock": "100", "shieldIn": "0", "fromUA": from,
        "keyVersion": 0, "beneficiaryUA": B256::ZERO, "decoyFee": "0", "salt": hx(&[0; 16]), "ownTag": TAG,
        "u": vec![hx(&[0; PK]); g], "legs": legs.iter().map(|l| json!({"ua": l, "v": v, "vAuditor": va})).collect::<Vec<_>>(),
        "vFrom": v, "sealedMemo": hx(&vec![0; 2 + 40 * legs.len()])}});
    naming(op, aud)
}

fn unshield(from: B256, kv: u64) -> Value {
    json!({"entry": "mtxUnshield", "args": {"p": 0, "validUntilBlock": "100", "shieldIn": "0", "fromUA": from,
        "keyVersion": kv, "beneficiaryUA": B256::ZERO, "ownTag": TAG, "u": "0x", "vFrom": "0x"}, "amount": "5", "recipient": C})
}

/// Signed by this verifier: the verdict exactly the expected one, the signature over the registry's `uaAuthDigest` of
/// its digest in the token's domain, `validUntil` within the configured minutes.
fn assert_signed(r: &(u16, Value), statement_hash: B256, proof_hash: B256) {
    assert_signed_as(r, statement_hash, proof_hash, stmt::PQZL_ID.into());
}

/// `assert_signed` under the token's `proofSystemId` `psid` (K3-0004: `PQZL_SPLIT_ID` on an opening token).
fn assert_signed_as(r: &(u16, Value), statement_hash: B256, proof_hash: B256, psid: B256) {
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

fn assert_refused(r: &(u16, Value), error: &str) {
    assert_eq!(r.1["error"], error, "{} {}", r.0, r.1);
    assert_ne!(r.0, 200);
    assert!(r.1.get("pqzVerdictSig").is_none() && r.1.get("pqzVerdict").is_none());
}

// ------------------------------------------------------------------ tests

#[tokio::test]
async fn signs_valid_statement() {
    // op 1 with the auditor (the TRANSFER row) and op 7 to two legs without (M2-off), through pqz-ffi
    let (st, proof) = vector("TRANSFER", None);
    let s = service(world(&st, &[A, B, AUD]), real_op());
    assert_signed(
        &verdict(&s, &request(single(A, 0, B), &st, &proof)).await,
        keccak256(&st),
        keccak256(&proof),
    );
    let (st, proof) = vector("TRANSFER-MULTI", Some("M2-off"));
    let s = service(world(&st, &[A, C, D]), real_op());
    assert_signed(
        &verdict(&s, &request(multi(A, &[C, D], false), &st, &proof)).await,
        keccak256(&st),
        keccak256(&proof),
    );
}

/// verifier-pq-sign Task 1 (Q1, Q12): an `mldsa65` verdict key signs through `ua-rs`: the answer's `UASig` has empty
/// `keyData`, no `members`, a 3,309-byte signature that `ua-rs`'s verifier accepts as `uaMessage(mldsa65,
/// PURPOSE_PQZ_VERDICT, digest)` over the verdict's digest, and refuses with one byte changed.
#[tokio::test]
async fn signs_with_an_mldsa65_key() {
    let (st, proof) = vector("TRANSFER", None);
    let key = PqVerdictKey::from_secret(MLDSA65, zeroize::Zeroizing::new(vec![0x5d; 32])).unwrap();
    let (ua, pk) = (key.ua(), key.key_data());
    let mut w = world(&st, &[A, B, AUD]);
    w.verifier = ua;
    let s = service_with(w, real_op(), key);
    let r = verdict(&s, &request(single(A, 0, B), &st, &proof)).await;
    assert_eq!(r.0, 200, "{}", r.1);
    let v = PqzVerdict {
        token: TOKEN,
        chainId: U256::from(CHAIN_ID),
        proofSystemId: stmt::PQZL_ID.into(),
        statementHash: keccak256(&st),
        proofHash: keccak256(&proof),
        pqzVerifierEpoch: EPOCH,
        validUntil: r.1["pqzVerdict"]["validUntil"].as_u64().unwrap(),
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
    let mut sig = bytes(&sig["signature"]);
    assert_eq!(sig.len(), 3309);
    let msg = scaas_ua::ua_message(
        0x0131,
        &purpose_pqz_verdict().0,
        &verdict_digest(&v, CHAIN_UID).0,
    )
    .unwrap();
    assert!(scaas_ua::verify::verify(
        0x0131, &pk, &msg, &sig, false, false
    ));
    sig[7] ^= 1;
    assert!(!scaas_ua::verify::verify(
        0x0131, &pk, &msg, &sig, false, false
    ));
}

/// A verdict key whose signature fails (`ua-rs`'s `Error::Rng`: its randomness).
struct FailingKey(B256);
impl VerdictSigner for FailingKey {
    fn ua(&self) -> B256 {
        self.0
    }
    fn kind(&self) -> u16 {
        MLDSA65
    }
    fn sign_verdict(
        &self,
        _: &Eip712Domain,
        _: B256,
    ) -> anyhow::Result<scaas_pqz_verifier::WireSig> {
        anyhow::bail!("the verifier key: Rng (nothing signed)")
    }
}

/// Q13: a signing failure at request time answers `VERIFIER_FAULT` with no signature and no other key; the positive control
/// (the same request, the same world, a working key) signs.
#[tokio::test]
async fn signing_failure_fails_closed() {
    let (st, proof) = vector("TRANSFER", None);
    let ua = B256::repeat_byte(0x31);
    let key = PqVerdictKey::from_secret(MLDSA65, zeroize::Zeroizing::new(vec![0x5d; 32])).unwrap();
    let mut w = world(&st, &[A, B, AUD]);
    w.verifier = key.ua();
    let ok = verdict(
        &service_with(w, real_op(), key),
        &request(single(A, 0, B), &st, &proof),
    )
    .await;
    assert_eq!(ok.0, 200, "control: {}", ok.1);
    let mut w = world(&st, &[A, B, AUD]);
    w.verifier = ua;
    let r = verdict(
        &service_with(w, real_op(), FailingKey(ua)),
        &request(single(A, 0, B), &st, &proof),
    )
    .await;
    assert_refused(&r, "VERIFIER_FAULT");
}

#[tokio::test]
async fn refuses_verdict_zero() {
    let (st, mut proof) = vector("TRANSFER", None);
    let n = proof.len() / 2;
    proof[n] ^= 1;
    let s = service(world(&st, &[A, B, AUD]), real_op());
    assert_refused(
        &verdict(&s, &request(single(A, 0, B), &st, &proof)).await,
        "VERDICT_ZERO",
    );
}

#[tokio::test]
async fn refuses_tampered_statement() {
    let (st, proof) = vector("TRANSFER", None);
    let s = service(world(&st, &[A, B, AUD]), all_valid());
    assert_signed(
        &verdict(&s, &request(single(A, 0, B), &st, &proof)).await,
        keccak256(&st),
        keccak256(&proof),
    );
    // one byte of the outputs: the token's view still builds the original
    let mut bad = st.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_refused(
        &verdict(&s, &request(single(A, 0, B), &bad, &proof)).await,
        "STATEMENT_MISMATCH",
    );
}

/// Round 3t (CTR-PQZ-0036, V1): a statement proved at another fee word than the token's (a fee change since) is refused by name,
/// `FEE_WORD_MISMATCH`, before the byte compare; the control at the token's word is signed (`refuses_tampered_statement`).
#[tokio::test]
async fn refuses_stale_fee_word() {
    let (st, proof) = vector("TRANSFER", None);
    let s = service(world(&st, &[A, B, AUD]), all_valid());
    assert_signed(
        &verdict(&s, &request(single(A, 0, B), &st, &proof)).await,
        keccak256(&st),
        keccak256(&proof),
    );
    let mut stale = st.clone();
    stale[256 + 31] ^= 1;
    assert_refused(
        &verdict(&s, &request(single(A, 0, B), &stale, &proof)).await,
        "FEE_WORD_MISMATCH",
    );
}

#[tokio::test]
async fn refuses_key_without_stored_pop() {
    let (st, proof) = vector("TRANSFER", None);
    let req = request(single(A, 0, B), &st, &proof);
    let s = service(world(&st, &[A, B, AUD]), all_valid());
    // the receiver's record keeps only the proof's hash
    s.world().keys.get_mut(&(B, 0)).unwrap().pop.clear();
    assert_refused(&verdict(&s, &req).await, "POP_NOT_STORED");
    // bytes that do not hash to its pqzPopHash
    s.world().keys.get_mut(&(B, 0)).unwrap().pop = vec![9; 8];
    assert_refused(&verdict(&s, &req).await, "POP_HASH");
    // the stored bytes
    s.world().keys.get_mut(&(B, 0)).unwrap().pop = vec![2; 8];
    assert_signed(&verdict(&s, &req).await, keccak256(&st), keccak256(&proof));
}

#[tokio::test]
async fn refuses_key_owned_by_other_ua() {
    let (st, proof) = vector("TRANSFER", None);
    let h = pqz_key_hash(&st[640 + PK..640 + 2 * PK]);
    let s = service(world(&st, &[A, B, AUD]), all_valid());
    // the receiver's key proven by another UA on chain
    s.world().owner.insert(h, C);
    assert_refused(
        &verdict(&s, &request(single(A, 0, B), &st, &proof)).await,
        "KEY_OWNED_ELSEWHERE",
    );
    // proven by the receiver itself
    s.world().owner.insert(h, B);
    assert_signed(
        &verdict(&s, &request(single(A, 0, B), &st, &proof)).await,
        keccak256(&st),
        keccak256(&proof),
    );
    // the same key bytes under another UA, unproven on chain: this verifier holds them for (B, 0)
    {
        let mut w = s.world();
        w.owner.clear();
        let k = w.keys[&(B, 0)].clone();
        w.keys.insert((D, 0), k);
    }
    assert_refused(
        &verdict(&s, &request(single(A, 0, D), &st, &proof)).await,
        "KEY_OWNED_ELSEWHERE",
    );
}

#[tokio::test]
async fn cache_keyed_by_ua_and_keyhash() {
    let (st, proof) = vector("TRANSFER", None);
    let runs = Arc::new(AtomicUsize::new(0));
    let r = runs.clone();
    let pqz: Pqz = Arc::new(move |i: &[u8]| {
        if i[0] == stmt::OP_REGISTER {
            r.fetch_add(1, SeqCst);
        }
        Ok(VALID)
    });
    let s = service(world(&st, &[A, B, AUD]), pqz);
    let req = request(single(A, 0, B), &st, &proof);
    assert_signed(&verdict(&s, &req).await, keccak256(&st), keccak256(&proof));
    assert_eq!(runs.load(SeqCst), 3, "R_REG of the three keys");
    assert_signed(&verdict(&s, &req).await, keccak256(&st), keccak256(&proof));
    assert_eq!(runs.load(SeqCst), 3, "cached by (ua, version, pqzKeyHash)");
    // (B, 0) now names other key bytes without stored proof bytes (and the statement holds them): (B, 0) is cached,
    // (B, 0, keyHash of the new key) is not
    let mut st2 = st.clone();
    st2[640 + PK] ^= 1;
    {
        let mut w = s.world();
        w.statement = st2.clone();
        let k = w.keys.get_mut(&(B, 0)).unwrap();
        k.pk = st2[640 + PK..640 + 2 * PK].to_vec();
        k.pop.clear();
    }
    assert_refused(
        &verdict(&s, &request(single(A, 0, B), &st2, &proof)).await,
        "POP_NOT_STORED",
    );
}

#[tokio::test]
async fn refuses_oversized_and_deep_body() {
    let s = service(World::default(), all_valid());
    let limit = body_limit();
    assert_refused(
        &post(&s, "/v1/pqz-verdict", vec![b'x'; limit + 1]).await,
        "BODY_TOO_LARGE",
    );
    // at the limit: read, then refused as JSON (so the larger one was refused before decoding)
    assert_refused(
        &post(&s, "/v1/pqz-verdict", vec![b'x'; limit]).await,
        "BAD_REQUEST",
    );
    let nest = |n: usize| format!("{}1{}", "{\"a\":".repeat(n), "}".repeat(n));
    assert_refused(&post(&s, "/v1/pqz-verdict", nest(5)).await, "BAD_REQUEST");
    assert_refused(&post(&s, "/v1/pqz-verdict", nest(6)).await, "JSON_TOO_DEEP");
    assert_refused(
        &post(&s, "/v1/pqz-verdict/probe", nest(6)).await,
        "JSON_TOO_DEEP",
    );
    // brackets inside a string, escaped quotes included, do not nest
    assert_refused(
        &post(
            &s,
            "/v1/pqz-verdict",
            format!("{{\"a\":\"\\\"{}\"}}", "[".repeat(50)),
        )
        .await,
        "BAD_REQUEST",
    );
    // the largest operation fits: op 7, eight legs, the auditor, every part at its size
    let (st, proof) = vector("TRANSFER-MULTI", Some("M8-on"));
    let legs = [
        C,
        D,
        B256::repeat_byte(1),
        B256::repeat_byte(2),
        B256::repeat_byte(3),
        B256::repeat_byte(4),
        B256::repeat_byte(5),
        B256::repeat_byte(6),
    ];
    let uas: Vec<B256> = [A].into_iter().chain(legs).chain([AUD]).collect();
    *s.world() = world(&st, &uas);
    let body = request(multi(A, &legs, true), &st, &proof).to_string();
    let largest = *statement_lengths().iter().max().unwrap();
    assert!(
        body.len() > 2 * (largest + stmt::MAX_PROOF_PQZL) + 4096,
        "op.args repeats the statement's parts"
    );
    assert_signed(
        &post(&s, "/v1/pqz-verdict", body).await,
        keccak256(&st),
        keccak256(&proof),
    );
}

#[tokio::test]
async fn refuses_wrong_set_length() {
    let (st, proof) = vector("TRANSFER", None);
    let s = service(world(&st, &[A, B, AUD]), all_valid());
    // the view builds the same bytes each time: only the set's lengths refuse. A word more; R_REG's length (no token
    // builds it); op 1's length at another set (n2048-kmax1024's, or n2304-kmax4096's at n2048-kmax1024)
    let other = if stmt::SET == "n2048-kmax1024" {
        93_312
    } else {
        83_072
    };
    for bad in [
        [&st[..], &[0; 32]].concat(),
        st[..stmt::Form::Register.stmt_len()].to_vec(),
        {
            let mut b = st.clone();
            b.resize(other, 0);
            b
        },
    ] {
        s.world().statement = bad.clone();
        assert_refused(
            &verdict(&s, &request(single(A, 0, B), &bad, &proof)).await,
            "STATEMENT_LENGTH",
        );
    }
    s.world().statement = st.clone();
    assert_signed(
        &verdict(&s, &request(single(A, 0, B), &st, &proof)).await,
        keccak256(&st),
        keccak256(&proof),
    );
}

/// VS-0003: a proof over the set's bound is refused before any read of a chain, whatever the entry; one at the bound is read.
#[tokio::test]
async fn oversized_proof_refused_before_any_read() {
    let max = stmt::MAX_PROOF_PQZL;
    let (s1, _) = vector("TRANSFER", None);
    let (s7, _) = vector("TRANSFER-MULTI", Some("M2-on"));
    let (sd, _) = vector("DISCLOSE-RECEIVER", None);
    let (st, _) = tax_vector("S0F1A1");
    let (b, _) = vector("BURN", None);
    let ops = [
        ("op 1", single(A, 0, B), s1),
        ("op 7", multi(A, &[C, D], true), s7),
        ("a burn", unshield(A, 0), b),
        ("a disclosure", disclose(U256::ZERO, 1), sd),
        ("op 16", tax_op(&st, false), st.clone()),
    ];
    for (what, op, st) in ops {
        let s = service(world(&st, &[]), all_valid());
        let r = verdict(&s, &request(op.clone(), &st, &vec![1; max + 1])).await;
        assert_refused(&r, "PROOF_TOO_LARGE");
        assert_eq!(r.0, 422, "{what}");
        assert!(s.world().seen.is_empty(), "{what}: no read");
        let r = verdict(&s, &request(op, &st, &vec![1; max])).await;
        assert_ne!(r.1["error"], "PROOF_TOO_LARGE", "{what}: at the bound");
        assert!(!s.world().seen.is_empty(), "{what}: at the bound, read");
    }
}

#[tokio::test]
async fn refuses_statement_proof_system_not_the_sets() {
    // word 32 the set's PQZH id while the token's proofSystemId() (a field outside the statement) is its PQZL id
    let (mut st, proof) = vector("TRANSFER", None);
    st[32..64].copy_from_slice(&stmt::PQZH_ID);
    let s = service(world(&st, &[A, B, AUD]), all_valid());
    assert_refused(
        &verdict(&s, &request(single(A, 0, B), &st, &proof)).await,
        "STATEMENT_PROOF_SYSTEM",
    );
}

#[tokio::test]
async fn refuses_token_config_mismatch() {
    let (st, proof) = vector("TRANSFER", None);
    let s = service(world(&st, &[A, B, AUD]), all_valid());
    let req = request(single(A, 0, B), &st, &proof);
    s.world().epoch = EPOCH + 1;
    assert_refused(&verdict(&s, &req).await, "EPOCH_MISMATCH");
    s.world().epoch = EPOCH;
    s.world().verifier = C;
    assert_refused(&verdict(&s, &req).await, "NOT_THIS_VERIFIER");
    s.world().verifier = signer().address().into_word();
    s.world().mode = 0;
    assert_refused(&verdict(&s, &req).await, "NOT_OFFCHAIN");
    s.world().mode = 1;
    let mut other = req.clone();
    other["chainId"] = json!(1);
    assert_refused(&verdict(&s, &other).await, "CHAIN_MISMATCH");
    other = req.clone();
    other["op"]["proofSystemId"] = json!(B256::from(stmt::PQZL_ID));
    assert_refused(&verdict(&s, &other).await, "BAD_REQUEST");
    assert_signed(&verdict(&s, &req).await, keccak256(&st), keccak256(&proof));
}

/// The three-key model (K3-0003, CTR-PQZ-0030 per scope): an `OFFCHAIN` token's key is a scoped record, and its stored `R_REG`
/// proves over `uaMessage(0x0142, PURPOSE_PQZ_SCOPED_KEY, pqzScopedKeyDigest(ua, keyClass, chainUid, scope, version, keyHash))`:
/// the register row's real proof verifies under class 2 (scope 0); the same record read as class 3 (scope the token), at
/// version 1, or with another `chainUid` gives another message, `POP_INVALID`.
#[tokio::test]
async fn rreg_message_scoped_real_vector() {
    // the register row's key, message and real proof; the burn's own proof faked (no burn by this key in the vectors)
    let reg = &set_file("statement_register.json")["rows"][0];
    let rst = bytes(&reg["stmt"]);
    let (message, pk) = (B256::from_slice(&rst[64..96]), rst[96..].to_vec());
    let (_, rproof) = vector("REGISTER", None);
    let (mut st, proof) = vector("BURN", None);
    st[640..640 + PK].copy_from_slice(&pk);
    let pqz: Pqz = Arc::new(|i: &[u8]| {
        if i[0] == stmt::OP_REGISTER {
            pqz_ffi::precompile(i)
        } else {
            Ok(VALID)
        }
    });
    let h = pqz_key_hash(&pk);
    let purpose = keccak256("scaas.ua.purpose.pqz-scoped-key.v1");
    let scoped = |class: u8, token: Address, v: u64| {
        tagged(
            "scoped",
            (A, u16::from(class), CHAIN_UID, token, v, h).abi_encode(),
        )
    };
    let w = |own: bool, version: u64| {
        let mut w = world(&st, &[]);
        w.own = own;
        w.keys.insert((A, version), key(&pk, &rproof));
        w.message
            .insert((purpose, scoped(2, Address::ZERO, 0)), message);
        w
    };
    let s = service(w(false, 0), pqz.clone());
    assert_signed(
        &verdict(&s, &request(unshield(A, 0), &st, &proof)).await,
        keccak256(&st),
        keccak256(&proof),
    );
    // class 3: the token's scope, another digest
    let s = service(w(true, 0), pqz.clone());
    assert_refused(
        &verdict(&s, &request(unshield(A, 0), &st, &proof)).await,
        "POP_INVALID",
    );
    // version 1 of the same scope
    let s = service(w(false, 1), pqz);
    assert_refused(
        &verdict(&s, &request(unshield(A, 1), &st, &proof)).await,
        "POP_INVALID",
    );
}

/// K3-0004: the verdict signs the token's own `proofSystemId`: `PQZL_SPLIT_ID` on an opening token (its split statement, `u_f`
/// appended), `PQZL_ID` without; a statement of the other id is refused before anything is signed.
#[tokio::test]
async fn split_id_follows_the_opening() {
    let (st0, proof) = vector("TRANSFER", None);
    let mut st = [st0.clone(), vec![0u8; PK]].concat();
    st[32..64].copy_from_slice(&stmt::PQZL_SPLIT_ID);
    let open = |opening: bool, st: &[u8]| {
        let mut w = world(st, &[A, C, AUD]); // the TRANSFER row names the auditor's key too
        (w.opening, w.own) = (opening, true);
        w.psid = B256::from(if opening {
            stmt::PQZL_SPLIT_ID
        } else {
            stmt::PQZL_ID
        });
        w
    };
    let s = service(open(true, &st), all_valid());
    let r = verdict(&s, &request(single(A, 0, C), &st, &proof)).await;
    assert_signed_as(
        &r,
        keccak256(&st),
        keccak256(&proof),
        stmt::PQZL_SPLIT_ID.into(),
    );
    // the split statement on a token without the opening, the plain one on an opening token: refused
    let s = service(open(false, &st), all_valid());
    assert_refused(
        &verdict(&s, &request(single(A, 0, C), &st, &proof)).await,
        "PROOF_SYSTEM",
    );
    let s = service(open(true, &st0), all_valid());
    assert_refused(
        &verdict(&s, &request(single(A, 0, C), &st0, &proof)).await,
        "PROOF_SYSTEM",
    );
}

/// K3-0004 with a real proof: the TRANSFER-SPLIT row of `proof_pqzl_split.json` verifies through the production entry
/// [`scaas_pqz_verifier::offchain`] (pqz-offchain) and is signed under `PQZL_SPLIT_ID`; the precompile's entry alone answers
/// `…00` on the same input (why the service runs pqz-offchain); one flipped proof byte → `VERDICT_ZERO`.
#[tokio::test]
async fn signs_real_split_proof() {
    let f = set_file("proof_pqzl_split.json");
    let row = f["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["form"] == "TRANSFER-SPLIT")
        .unwrap();
    let (st, mut proof) = (bytes(&row["stmt"]), bytes(&row["proof"]));
    assert_eq!(st[32..64], stmt::PQZL_SPLIT_ID);
    let input = stmt::input(stmt::OP_TRANSFER, &st, &proof);
    assert_eq!(scaas_pqz_verifier::offchain(&input).unwrap(), VALID);
    assert_eq!(pqz_ffi::precompile(&input).unwrap(), pqz_ffi::INVALID);
    let real: Pqz = Arc::new(|i: &[u8]| {
        if i[0] == stmt::OP_REGISTER {
            Ok(VALID)
        } else {
            scaas_pqz_verifier::offchain(i)
        }
    });
    let w = |st: &[u8]| {
        let mut w = world(st, &[A, B, AUD]);
        (w.opening, w.own, w.psid) = (true, true, B256::from(stmt::PQZL_SPLIT_ID));
        w
    };
    let s = service(w(&st), real.clone());
    assert_signed_as(
        &verdict(&s, &request(single(A, 0, B), &st, &proof)).await,
        keccak256(&st),
        keccak256(&proof),
        stmt::PQZL_SPLIT_ID.into(),
    );
    let n = proof.len() / 2;
    proof[n] ^= 1;
    let s = service(w(&st), real);
    assert_refused(
        &verdict(&s, &request(single(A, 0, B), &st, &proof)).await,
        "VERDICT_ZERO",
    );
}

#[tokio::test]
async fn disclosure_names_the_leg_owner() {
    // an op blob `salt ‖ u_0 ‖ (v_j ‖ UA_j)_{j<2} ‖ P(v_f) ‖ ownTag ‖ kv(8·2) ‖ origin ‖ u8(2)`, packed at PACK_BITS = q's bit length
    // (group 3h: PqzCore.rOf, _legOf)
    let group = (u64::BITS - stmt::Q.leading_zeros()) as usize / 2;
    let (pkp, vp) = (PK / 32 * group, stmt::V_BYTES / 32 * group);
    let blob = [
        &[0u8; 16][..],
        &vec![0; pkp],
        &vec![0; vp],
        C.as_slice(),
        &vec![0; vp],
        D.as_slice(),
        &vec![0; vp],
        TAG.as_slice(),
        &[0; 16],
        &[&[0xF0; 40][..], &[1]].concat(), // the origin of a payment from a balance (PFS-0003)
        &[2],
    ]
    .concat();
    let (st, proof) = vector("DISCLOSE-RECEIVER", None);
    let mut w = world(&st, &[]);
    w.blob = blob;
    let disclosed = key(
        &st[stmt::DISC_WORDS * 32..stmt::DISC_WORDS * 32 + PK],
        &[7; 8],
    );
    let op = |leg: u64, kind: u8| {
        json!({"entry": "verifyTransferAmount",
        "args": {"entryRef": B256::repeat_byte(0xee), "leg": leg.to_string(), "amount": "5", "kind": kind, "keyVersion": 0}})
    };
    // leg 1's owner is D, leg 0's is C (whose record holds another key), kind 2's the auditor; each its own service, so
    // the verifier's ownership record of one does not answer for another
    w.keys.insert((D, 0), disclosed.clone());
    w.keys.insert((C, 0), key(&st[640..640 + PK], &[8; 8]));
    let (blob, keys) = (w.blob.clone(), w.keys.clone());
    let s = service(w, real_op());
    assert_signed(
        &verdict(&s, &request(op(1, 1), &st, &proof)).await,
        keccak256(&st),
        keccak256(&proof),
    );
    assert_refused(
        &verdict(&s, &request(op(2, 1), &st, &proof)).await,
        "UNKNOWN_ENTRY",
    );
    let mut w = world(&st, &[]);
    (w.blob, w.keys) = (blob.clone(), keys);
    w.keys.remove(&(D, 0));
    let s2 = service(w, real_op());
    assert_refused(
        &verdict(&s2, &request(op(0, 1), &st, &proof)).await,
        "KEY_MISMATCH",
    );
    // kind 2 with the auditor's own vector (cx B-8: a statement of the requested kind), the auditor's key
    let (sta, proofa) = vector("DISCLOSE-AUDITOR", None);
    let mut w = world(&sta, &[]);
    w.blob = blob.clone();
    w.keys.insert(
        (AUD, 0),
        key(
            &sta[stmt::DISC_WORDS * 32..stmt::DISC_WORDS * 32 + PK],
            &[7; 8],
        ),
    );
    let s3 = service(w, real_op());
    assert_signed(
        &verdict(&s3, &request(op(1, 2), &sta, &proofa)).await,
        keccak256(&sta),
        keccak256(&proofa),
    );
    // PFS-0003: a pool payout's origin beside; a blob of the built layout, which had none, and an unknown kind name no leg
    let end = blob.len() - 42;
    let with = |origin: &[u8]| [&blob[..end], origin, &[2]].concat();
    let (pool, unknown) = (
        [&[0xF0; 64][..], &[2]].concat(),
        [&[0xF0; 40][..], &[3]].concat(),
    );
    for (origin, known) in [(&pool[..], true), (&[], false), (&unknown, false)] {
        let mut w = world(&st, &[]);
        w.blob = with(origin);
        w.keys.insert((D, 0), disclosed.clone());
        let v = verdict(&service(w, real_op()), &request(op(1, 1), &st, &proof)).await;
        match known {
            true => assert_signed(&v, keccak256(&st), keccak256(&proof)),
            false => assert_refused(&v, "UNKNOWN_ENTRY"),
        }
    }
    // a disclosure is direct: a binding is not its field
    let mut bad = request(op(1, 1), &st, &proof);
    bad["op"]["binding"] = json!(B256::repeat_byte(1));
    assert_refused(&verdict(&s, &bad).await, "BAD_REQUEST");
}

/// CPZ-3 (CTR-PQZ-0043): a kind-2 disclosure names the auditor of the entry's epoch, `auditorUAOf(entryRef)` as `_legOf`
/// reads it, not the current `auditorUA()`: A audited the entry at epoch 0, B replaced A, A's key discloses the entry.
/// Control: an entry of B's epoch with B's key. Each its own service (one key, one owner).
#[tokio::test]
async fn auditor_disclosure_names_the_entrys_auditor() {
    let (st, proof) = vector("DISCLOSE-AUDITOR", None);
    let disclosed = key(
        &st[stmt::DISC_WORDS * 32..stmt::DISC_WORDS * 32 + PK],
        &[7; 8],
    );
    let (old, new) = (B256::repeat_byte(0xe0), B256::repeat_byte(0xe1));
    let op = |entry: B256| {
        json!({"entry": "verifyTransferAmount",
        "args": {"entryRef": entry, "leg": "0", "amount": "5", "kind": 2, "keyVersion": 0}})
    };
    let at = |entry: B256, auditor: B256| {
        let mut w = world(&st, &[]);
        w.auditor = B;
        w.auditor_of.insert(entry, auditor);
        w.keys.insert((auditor, 0), disclosed.clone());
        service(w, real_op())
    };
    assert_signed(
        &verdict(&at(old, A), &request(op(old), &st, &proof)).await,
        keccak256(&st),
        keccak256(&proof),
    );
    assert_signed(
        &verdict(&at(new, B), &request(op(new), &st, &proof)).await,
        keccak256(&st),
        keccak256(&proof),
    );
}

/// CPZ-4 (CTR-PQZ-0040): on an opening token the entry's op blob is `R ‖ P(u_f) ‖ P(v_f) ‖ O_t ‖ [O_a] ‖ tail`
/// (`PqzCore._transferBlob`); the leg owner is read from `R` as `rOf` cuts it, with one reader and with two. Kind 0
/// (`SENDER_S`, the one kind an opening token serves). The non-opening blob: `disclosure_names_the_leg_owner`.
#[tokio::test]
async fn disclosure_names_the_leg_owner_on_an_opening_token() {
    // one opening `mlkemCt(1568) ‖ x25519Eph(32) ‖ sealedSeed(48)` (`PqzCore.OPEN`)
    const OPEN: usize = 1568 + 32 + 48;
    let group = (u64::BITS - stmt::Q.leading_zeros()) as usize / 2;
    let (pkp, vp) = (PK / 32 * group, stmt::V_BYTES / 32 * group);
    // kind 0 with a sender statement (cx B-8), relabelled with the split id: the tree has no split `R_DS` vector, so the
    // proof check is `all_valid` here; the statement's kind is the request's
    let (mut st, proof) = vector("DISCLOSE-SENDER", None);
    st[32..64].copy_from_slice(&stmt::PQZL_SPLIT_ID);
    for auditor_on in [false, true] {
        let n = 1 + usize::from(auditor_on);
        let blob = [
            &[0u8; 16][..],
            &vec![0; pkp],
            &vec![0; vp * n],
            C.as_slice(),
            &vec![0; pkp],
            &vec![0; vp],
            &vec![0; n * OPEN],
            TAG.as_slice(),
            &vec![0; 8 * n],
            &[&[0xF0; 40][..], &[1]].concat(), // the origin of a payment from a balance (PFS-0003)
            &[n as u8],
        ]
        .concat();
        let mut w = world(&st, &[]);
        (w.blob, w.opening, w.own) = (blob, true, true);
        w.psid = B256::from(stmt::PQZL_SPLIT_ID);
        w.keys.insert(
            (C, 0),
            key(
                &st[stmt::DISC_WORDS * 32..stmt::DISC_WORDS * 32 + PK],
                &[7; 8],
            ),
        );
        let s = service(w, all_valid());
        let op = json!({"entry": "verifyTransferAmount",
            "args": {"entryRef": B256::repeat_byte(0xee), "leg": "0", "amount": "5", "kind": 0, "keyVersion": 0}});
        assert_signed_as(
            &verdict(&s, &request(op, &st, &proof)).await,
            keccak256(&st),
            keccak256(&proof),
            stmt::PQZL_SPLIT_ID.into(),
        );
    }
}

#[tokio::test]
async fn probe_signature() {
    let s = service(world(&[], &[]), all_valid());
    let req = json!({"token": TOKEN, "chainId": CHAIN_ID}).to_string();
    assert_signed(
        &post(&s, "/v1/pqz-verdict/probe", req.clone()).await,
        keccak256(PROBE_STATEMENT),
        keccak256(b""),
    );
    s.world().release = Address::repeat_byte(9);
    assert_refused(
        &post(&s, "/v1/pqz-verdict/probe", req).await,
        "UNKNOWN_RELEASE",
    );
}

/// Fable C-1: the probe signs only for an `OFFCHAIN` token that names this verifier (one change at a time, then back);
/// a proposal probe (spec §4.2's typo guard of the proposed `next`) also while the token names another verifier or none,
/// never for a token not `OFFCHAIN` or of another chain.
#[tokio::test]
async fn probe_refuses_token_not_served() {
    let s = service(world(&[], &[]), all_valid());
    let req = json!({"token": TOKEN, "chainId": CHAIN_ID}).to_string();
    let proposal = json!({"token": TOKEN, "chainId": CHAIN_ID, "proposal": true}).to_string();
    let probe = |b: &str| post(&s, "/v1/pqz-verdict/probe", b.to_string());
    s.world().mode = 0;
    assert_refused(&probe(&req).await, "NOT_OFFCHAIN");
    assert_refused(&probe(&proposal).await, "NOT_OFFCHAIN");
    s.world().mode = 1;
    for other in [C, B256::ZERO] {
        s.world().verifier = other;
        assert_refused(&probe(&req).await, "NOT_THIS_VERIFIER");
        assert_signed(
            &probe(&proposal).await,
            keccak256(PROBE_STATEMENT),
            keccak256(b""),
        );
    }
    let wrong_chain = json!({"token": TOKEN, "chainId": 1, "proposal": true}).to_string();
    assert_refused(&probe(&wrong_chain).await, "CHAIN_MISMATCH");
    s.world().verifier = signer().address().into_word();
    assert_signed(
        &probe(&req).await,
        keccak256(PROBE_STATEMENT),
        keccak256(b""),
    );
    assert_signed(
        &probe(&proposal).await,
        keccak256(PROBE_STATEMENT),
        keccak256(b""),
    );
}

/// cx B-4: the probe checks the token's `proofSystemId` as a verdict does (its class's PQZL id: `PQZL_SPLIT_ID` with the
/// opening, `PQZL_ID` without), on both probes: an allowed release whose token holds another set's id, or the other class's,
/// is refused `PROOF_SYSTEM`, never signed. Controls: the plain id on a plain token, the split id on an opening token.
#[tokio::test]
async fn probe_checks_the_proof_system_id() {
    let req = json!({"token": TOKEN, "chainId": CHAIN_ID}).to_string();
    let proposal = json!({"token": TOKEN, "chainId": CHAIN_ID, "proposal": true}).to_string();
    let foreign = B256::repeat_byte(0x5e);
    for (opening, psid, ok) in [
        (false, B256::from(stmt::PQZL_ID), true),
        (true, B256::from(stmt::PQZL_SPLIT_ID), true),
        (false, foreign, false),
        (true, foreign, false),
        (false, B256::from(stmt::PQZL_SPLIT_ID), false),
        (true, B256::from(stmt::PQZL_ID), false),
    ] {
        let mut w = world(&[], &[]);
        (w.opening, w.psid) = (opening, psid);
        let s = service(w, all_valid());
        for body in [&req, &proposal] {
            let r = post(&s, "/v1/pqz-verdict/probe", body.clone()).await;
            if ok {
                assert_signed_as(&r, keccak256(PROBE_STATEMENT), keccak256(b""), psid);
            } else {
                assert_refused(&r, "PROOF_SYSTEM");
            }
        }
    }
}

/// The probe's `statementHash` is no real op statement's: its 27 bytes are shorter than every statement length of the
/// set, each at least 640 bytes, and its keccak is none of the
/// vector rows' (every form). A real debit's `_check` refuses a probe verdict on chain: `tests/anvil.rs`.
#[test]
fn probe_statement_is_no_op_statement() {
    assert!(PROBE_STATEMENT.len() < stmt::HEADER_BYTES && PROBE_STATEMENT.len() < 32);
    assert!(statement_lengths()
        .iter()
        .all(|&n| n >= stmt::HEADER_BYTES && n != PROBE_STATEMENT.len()));
    let rows = set_file("proof_pqzl.json");
    let ours = hex::encode(keccak256(PROBE_STATEMENT));
    let rows = rows["rows"].as_array().unwrap();
    assert!(
        rows.len() > 10
            && rows
                .iter()
                .all(|r| r["stmt_keccak"].as_str().unwrap() != ours)
    );
}

/// Fable C-1 (P0): a clone-shaped contract (proxy of the configured release) whose code names a registry or a `chainUid`
/// other than the pinned ones is refused on both routes, though that registry answers every view; the control is signed.
#[tokio::test]
async fn refuses_clone_naming_rogue_registry() {
    let (st, proof) = vector("TRANSFER", None);
    let s = service(world(&st, &[A, B, AUD]), all_valid());
    let req = request(single(A, 0, B), &st, &proof);
    let probe = json!({"token": TOKEN, "chainId": CHAIN_ID}).to_string();
    for (named, error) in [
        ((ROGUE, CHAIN_UID), "FOREIGN_REGISTRY"),
        ((REGISTRY, B256::repeat_byte(7)), "FOREIGN_CHAIN_UID"),
    ] {
        s.world().named = named;
        assert_refused(&verdict(&s, &req).await, error);
        assert_refused(
            &post(&s, "/v1/pqz-verdict/probe", probe.clone()).await,
            error,
        );
        let proposal = json!({"token": TOKEN, "chainId": CHAIN_ID, "proposal": true}).to_string();
        assert_refused(&post(&s, "/v1/pqz-verdict/probe", proposal).await, error);
    }
    s.world().named = (REGISTRY, CHAIN_UID);
    assert_signed(&verdict(&s, &req).await, keccak256(&st), keccak256(&proof));
    assert_signed(
        &post(&s, "/v1/pqz-verdict/probe", probe).await,
        keccak256(PROBE_STATEMENT),
        keccak256(b""),
    );
}

/// Fable C-1 (P0): the registry (or the RPC) answers `uaAuthDigest` with a forged hash; the service signs the digest it
/// builds itself from the pinned values (`assert_signed` recovers over the test's own `UAAuth`, never over `FORGED`).
#[tokio::test]
async fn ignores_forged_rpc_digest() {
    let s = service(world(&[], &[]), all_valid());
    let r = post(
        &s,
        "/v1/pqz-verdict/probe",
        json!({"token": TOKEN, "chainId": CHAIN_ID}).to_string(),
    )
    .await;
    assert_signed(&r, keccak256(PROBE_STATEMENT), keccak256(b""));
    let sig = Signature::from_raw(&bytes(&r.1["pqzVerdictSig"]["signature"])).unwrap();
    assert_ne!(
        sig.recover_address_from_prehash(&FORGED).ok(),
        Some(signer().address())
    );
}

/// Fable C-3 (ARCH-POS-0015): a list of nodes, failover per request, one node and one block for every read of a request.
#[tokio::test]
async fn fails_over_one_node_one_block() {
    let (st, proof) = vector("TRANSFER", None);
    let s = service(world(&st, &[A, B, AUD]), all_valid());
    let req = request(single(A, 0, B), &st, &proof);
    // node 0 down from the start: node 1 answers every read, at its block 101
    (s.world().nodes, s.world().down) = (3, HashMap::from([(0, 0)]));
    assert_signed(&verdict(&s, &req).await, keccak256(&st), keccak256(&proof));
    assert!(
        s.world().seen.iter().all(|&r| r == (1, 101)),
        "{:?}",
        s.world().seen
    );
    // node 0 answers four reads, then stops: the request starts over on node 1, never mixing its answers with node 0's
    (s.world().down, s.world().seen) = (HashMap::from([(0, 4)]), vec![]);
    assert_signed(&verdict(&s, &req).await, keccak256(&st), keccak256(&proof));
    let seen = s.world().seen.clone();
    assert_eq!(seen[..5], [(0, 100); 5], "four answered, the fifth refused");
    assert!(
        seen[5..].iter().all(|&r| r == (1, 101)) && seen.len() > 5,
        "{seen:?}"
    );
    // a refusal on what node 0 answered is final: no failover (only an RPC that does not answer moves on)
    (s.world().down, s.world().seen, s.world().epoch) = (HashMap::new(), vec![], EPOCH + 1);
    assert_refused(&verdict(&s, &req).await, "EPOCH_MISMATCH");
    assert!(s.world().seen.iter().all(|r| r.0 == 0));
    s.world().epoch = EPOCH;
    // every node down
    s.world().down = HashMap::from([(0, 0), (1, 0), (2, 0)]);
    assert_refused(&verdict(&s, &req).await, "RPC_UNAVAILABLE");
    assert_refused(
        &post(
            &s,
            "/v1/pqz-verdict/probe",
            json!({"token": TOKEN, "chainId": CHAIN_ID}).to_string(),
        )
        .await,
        "RPC_UNAVAILABLE",
    );
}

/// Fable C-4: a client that sends its headers and then no body holds no queue place: with every place's worth of such
/// clients connected, a whole request is still served; each slow one is refused `BODY_TIMEOUT` (408) after `BODY_TIMEOUT`.
/// The clock runs while the slow clients reach their handlers, then is paused, so the timeout passes at once when nothing
/// else runs.
#[tokio::test]
async fn slow_body_holds_no_queue_place() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let s = service(world(&[], &[]), all_valid());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = l.local_addr().unwrap();
    let app = s
        .app
        .clone()
        .into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let mut slow = Vec::new();
    for _ in 0..Config::parse(&CONFIG).unwrap().queue {
        let mut c = tokio::net::TcpStream::connect(at).await.unwrap();
        c.write_all(b"POST /v1/pqz-verdict/probe HTTP/1.1\r\nhost: v\r\ncontent-type: application/json\r\ncontent-length: 64\r\n\r\n{")
            .await.unwrap();
        slow.push(c);
    }
    // real time for the server to accept them and enter each handler (reading its body), then the paused clock
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    tokio::time::pause();
    let probe = json!({"token": TOKEN, "chainId": CHAIN_ID}).to_string();
    assert_signed(
        &post(&s, "/v1/pqz-verdict/probe", probe).await,
        keccak256(PROBE_STATEMENT),
        keccak256(b""),
    );
    let start = tokio::time::Instant::now();
    for mut c in slow {
        let mut b = vec![0; 4096];
        let n = c.read(&mut b).await.unwrap();
        let answer = String::from_utf8_lossy(&b[..n]);
        assert!(
            answer.starts_with("HTTP/1.1 408") && answer.contains("BODY_TIMEOUT"),
            "{answer}"
        );
    }
    assert!(start.elapsed() + std::time::Duration::from_secs(1) >= http::BODY_TIMEOUT);
}

/// A JSON-RPC endpoint: `answer(request)` is the response's `result` or `error` member; `None` accepts and never answers.
type Answer = Arc<dyn Fn(&Value) -> Option<Value> + Send + Sync>;

async fn rpc_server(answer: Answer) -> String {
    let app = axum::Router::new().route(
        "/",
        axum::routing::post(move |axum::Json(r): axum::Json<Value>| {
            let answer = answer.clone();
            async move {
                let Some(mut a) = answer(&r) else {
                    return std::future::pending().await;
                };
                (a["jsonrpc"], a["id"]) = (json!("2.0"), r["id"].clone());
                axum::Json(a)
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    url
}

/// A JSON-RPC endpoint that answers `eth_chainId` with `chain_id` (and nothing else).
async fn rpc_answering(chain_id: u64) -> String {
    rpc_server(Arc::new(move |r| {
        (r["method"] == "eth_chainId").then(|| json!({"result": format!("{chain_id:#x}")}))
    }))
    .await
}

/// Fable R-1: a node that accepts and never answers times out (`ChainError::Rpc`) and the request fails over: node 0 silent
/// after `eth_chainId`, node 1 answering (the token has no code there), the probe comes back refused by what node 1 said.
#[tokio::test]
async fn silent_node_times_out_and_fails_over() {
    let chain_id = json!({"result": format!("{CHAIN_ID:#x}")});
    let c = chain_id.clone();
    let silent = rpc_server(Arc::new(move |r| {
        (r["method"] == "eth_chainId").then(|| c.clone())
    }))
    .await;
    let serving = rpc_server(Arc::new(move |r| {
        Some(match r["method"].as_str().unwrap() {
            "eth_chainId" => chain_id.clone(),
            "eth_blockNumber" => json!({"result": "0x65"}),
            "eth_getCode" => json!({"result": "0x"}),
            _ => json!({"error": {"code": -32601, "message": "no such method"}}),
        })
    }))
    .await;
    let rpc = Rpc::connect_within(
        &[silent, serving],
        CHAIN_ID,
        std::time::Duration::from_millis(300),
    )
    .await
    .unwrap();
    // the outer bound turns a hang into this test's failure
    let bound = std::time::Duration::from_secs(5);
    let head = tokio::time::timeout(bound, rpc.head(0))
        .await
        .expect("a silent node times out");
    assert!(matches!(head, Err(ChainError::Rpc(_))), "{head:?}");
    let svc = Service::new(
        Arc::new(rpc),
        all_valid(),
        signer(),
        &Config::parse(&CONFIG).unwrap(),
    )
    .unwrap();
    let r = tokio::time::timeout(
        bound,
        svc.probe(ProbeRequest {
            token: TOKEN,
            chain_id: CHAIN_ID,
            proposal: false,
        }),
    )
    .await
    .expect("the request fails over, never hangs");
    assert_eq!(r.unwrap_err().error, "NOT_A_TOKEN", "node 1's answer");
}

/// Fable R-2: an `eth_call` error is a revert only with revert data or an `execution reverted` message; `header not found`
/// or a rate limit is the node's (`ChainError::Rpc`, so the request fails over).
#[tokio::test]
async fn only_a_revert_is_a_revert() {
    let node = rpc_server(Arc::new(|r| Some(match r["method"].as_str().unwrap() {
        "eth_chainId" => json!({"result": format!("{CHAIN_ID:#x}")}),
        _ => match r["params"][0]["to"].as_str().unwrap().chars().last().unwrap() {
            '1' => json!({"error": {"code": 3, "message": "execution reverted: no", "data": "0x08c379a0"}}),
            '2' => json!({"error": {"code": -32000, "message": "execution reverted"}}),
            '3' => json!({"error": {"code": -32000, "message": "header not found"}}),
            _ => json!({"error": {"code": -32005, "message": "rate limit exceeded"}}),
        },
    }))).await;
    let rpc = Rpc::connect(&[node], CHAIN_ID).await.unwrap();
    let call = |n: u8| {
        rpc.call(
            0,
            Block::Number(1),
            Address::with_last_byte(n),
            Bytes::from_static(b"\x01\x02\x03\x04"),
        )
    };
    assert!(
        matches!(call(1).await, Err(ChainError::Revert(d)) if d[..] == [0x08, 0xc3, 0x79, 0xa0])
    );
    assert!(matches!(call(2).await, Err(ChainError::Revert(d)) if d.is_empty()));
    assert!(matches!(call(3).await, Err(ChainError::Rpc(_))));
    assert!(matches!(call(4).await, Err(ChainError::Rpc(_))));
}

/// Fable R-4: at start, the registry's `generation()` and `chainUid()` on every node equal the configured ones.
#[tokio::test]
async fn start_pins_generation_and_chain_uid() {
    let s = service(world(&[], &[]), all_valid());
    let cfg = Config::parse(&CONFIG).unwrap();
    check_pins(&*s.fake, &cfg).await.unwrap();
    s.world().pins.0 = 2;
    let e = check_pins(&*s.fake, &cfg).await.unwrap_err().to_string();
    assert!(e.contains("is generation 2, the config pins 1"), "{e}");
    s.world().pins = (1, B256::repeat_byte(7));
    let e = check_pins(&*s.fake, &cfg).await.unwrap_err().to_string();
    assert!(e.contains("has chainUid"), "{e}");
}

/// CPZ-6 (CTR-UA-0070, `UARegistry.MAX_GENERATION` = 16): `registry_generation` is 1 to 16; a pin that differs from the
/// registry's `generation()` is still refused at start.
#[tokio::test]
async fn registry_generation_is_1_to_16() {
    let with = |g: u32| {
        CONFIG.replace(
            "registry_generation = 1\n",
            &format!("registry_generation = {g}\n"),
        )
    };
    for g in [1, 2, 3, 16] {
        assert!(Config::parse(&with(g)).is_ok(), "generation {g}");
    }
    for g in [0, 17] {
        assert!(Config::parse(&with(g)).is_err(), "generation {g}");
    }
    let s = service(world(&[], &[]), all_valid());
    s.world().pins.0 = 3;
    let e = check_pins(&*s.fake, &Config::parse(&with(16)).unwrap())
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("is generation 3, the config pins 16"), "{e}");
    check_pins(&*s.fake, &Config::parse(&with(3)).unwrap())
        .await
        .unwrap();
}

/// Fable F-4 (F-CPZ-2's class): the start-up checks run `OP_SELFTEST` (every relation's specialised-verifier setup, the KAT,
/// the `R_REG` proofs) and refuse to start unless it gives the set's `selftest.json` hash; the control: that hash starts.
#[tokio::test]
async fn start_runs_the_self_test() {
    let s = service(world(&[], &[]), all_valid());
    let cfg = Config::parse(&CONFIG).unwrap();
    let want = set_file("selftest.json")["hash"]
        .as_str()
        .unwrap()
        .to_string();
    check_pins_with(&*s.fake, &cfg, &want).await.unwrap();
    let mut other = want.into_bytes();
    other[0] = if other[0] == b'0' { b'1' } else { b'0' };
    let e = check_pins_with(&*s.fake, &cfg, std::str::from_utf8(&other).unwrap())
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("PQZ self-test"), "{e}");
    assert_eq!(
        scaas_pqz_verifier::selftest_hash(),
        set_file("selftest.json")["hash"].as_str().unwrap(),
        "the compiled-in expectation is the set's vector"
    );
}

/// A node of chain `CHAIN_ID` whose block 0 has hash `zero` (`None`: a node without block 0).
async fn rpc_with_block_0(zero: Option<B256>) -> String {
    rpc_server(Arc::new(move |r| Some(match r["method"].as_str().unwrap() {
        "eth_chainId" => json!({"result": format!("{CHAIN_ID:#x}")}),
        "eth_getBlockByNumber" => json!({"result": zero.map(|h| json!({"timestamp": "0x1", "difficulty": "0x0", "extraData": "0x",
            "gasLimit": "0x1c9c380", "gasUsed": "0x0", "logsBloom": format!("0x{}", "00".repeat(256)),
            "miner": format!("{:#x}", Address::ZERO), "mixHash": format!("{:#x}", B256::ZERO), "nonce": "0x0000000000000000",
            "receiptsRoot": format!("{:#x}", B256::ZERO), "sha3Uncles": format!("{:#x}", B256::ZERO), "size": "0x200",
            "stateRoot": format!("{:#x}", B256::ZERO), "transactions": [], "transactionsRoot": format!("{:#x}", B256::ZERO),
            "uncles": [], "number": "0x0", "hash": format!("{h:#x}"), "parentHash": format!("{:#x}", B256::ZERO)}))}),
        _ => json!({"error": {"code": -32601, "message": "no such method"}}),
    }))).await
}

/// Fable code review T13 S11 (CLI-RPC-0003): the service starts with `Rpc::connect_pinned`: every node's block 0 derives the
/// pinned `chain_uid` with the chain id (NET-ALL-0022); a node of another genesis, or one without block 0, and it does not start;
/// a pin that is the raw block 0 hash neither. Control: two nodes of the pin. A free word: the nodes serve genesis `g`, the
/// pin is its word.
#[tokio::test]
async fn start_pins_block_0() {
    let g = B256::repeat_byte(0x5c);
    // keccak256("scaas.chain-uid.v1" || genesisHash || uint256(chainId)), as scaas_ua::chain_uid
    let uid = keccak256(
        [
            b"scaas.chain-uid.v1".as_slice(),
            g.as_slice(),
            &U256::from(CHAIN_ID).to_be_bytes::<32>(),
        ]
        .concat(),
    );
    let ours = rpc_with_block_0(Some(g)).await;
    let e = Rpc::connect_pinned(std::slice::from_ref(&ours), CHAIN_ID, g)
        .await
        .err()
        .expect("a raw pin");
    assert!(e.to_string().contains("rpc_urls[0]: chain identity"), "{e}");
    // review B-2: the operator is told why (the pin is the raw block 0 hash) and the word to pin
    assert!(
        e.to_string().contains("the pin is the raw block 0 hash")
            && e.to_string().contains(&format!("{uid:#x}")),
        "{e}"
    );
    assert_eq!(
        Rpc::connect_pinned(
            &[ours.clone(), rpc_with_block_0(Some(g)).await],
            CHAIN_ID,
            uid
        )
        .await
        .unwrap()
        .nodes(),
        2
    );
    let e = Rpc::connect_pinned(
        &[
            ours.clone(),
            rpc_with_block_0(Some(B256::repeat_byte(7))).await,
        ],
        CHAIN_ID,
        uid,
    )
    .await
    .err()
    .expect("another genesis");
    assert!(e.to_string().contains("rpc_urls[1]: chain identity"), "{e}");
    assert!(
        e.to_string().contains("derives") && !e.to_string().contains("raw block 0"),
        "{e}"
    );
    let e = Rpc::connect_pinned(
        &[rpc_with_block_0(Some(B256::repeat_byte(7))).await],
        CHAIN_ID,
        uid,
    )
    .await
    .err()
    .expect("every node of another genesis");
    assert!(e.to_string().contains("rpc_urls[0]: chain identity"), "{e}");
    let e = Rpc::connect_pinned(&[ours, rpc_with_block_0(None).await], CHAIN_ID, uid)
        .await
        .err()
        .expect("no block 0");
    assert!(e.to_string().contains("serves no block 0"), "{e}");
}

/// Fable C-6: the configured `chain_id` is compared with every endpoint's `eth_chainId` at start; one other chain, or one
/// endpoint that does not answer, and the service does not start.
#[tokio::test]
async fn start_pins_chain_id() {
    let (ours, other) = (rpc_answering(CHAIN_ID).await, rpc_answering(1).await);
    assert_eq!(
        Rpc::connect(std::slice::from_ref(&ours), CHAIN_ID)
            .await
            .unwrap()
            .nodes(),
        1
    );
    let e = Rpc::connect(&[ours.clone(), other], CHAIN_ID)
        .await
        .err()
        .expect("another chain");
    assert!(
        e.to_string()
            .contains("rpc_urls[1] answers chain 1, the config pins 22779"),
        "{e}"
    );
    assert!(
        Rpc::connect(&[ours, "http://127.0.0.1:1".into()], CHAIN_ID)
            .await
            .is_err(),
        "an endpoint that does not answer"
    );
    assert!(
        Config::parse(&CONFIG.replace("chain_id = 22779\n", "")).is_err(),
        "chain_id is required"
    );
}

/// Fable C-2: the views the service calls are the contract's after group 3h (`ownTag` in the three args tuples): the
/// selectors of the forge artifact `out/IPqzToken.sol/IPqzToken.json` (`methodIdentifiers`, the same pins as the node's
/// `views_are_the_contracts`); the opt-in anvil test reads the artifact itself.
#[test]
fn views_are_the_contracts() {
    // the three-key round: `uFrom` and the two `PqzOpening`s in `PqzTransferArgs`, 0x931415ee -> 0x50f9be2f (the node's pin too);
    // ABS-0010, the named auditor: 0x50f9be2f -> 0x422d9eb6, 0x8a2161ba -> 0xd70229ff, `taxStatement` 0x44df76d2 -> 0x08a51b58
    assert_eq!(T::transferSingleStatementCall::SELECTOR, hex!("422d9eb6"));
    assert_eq!(T::transferStatementCall::SELECTOR, hex!("d70229ff"));
    assert_eq!(T::burnStatementCall::SELECTOR, hex!("da8c9eed"));
    assert_eq!(T::unshieldUnwrapStatementCall::SELECTOR, hex!("8e4ccf2e"));
    assert_eq!(T::pqzVerifyConfigCall::SELECTOR, hex!("dc59c66e"));
    assert_eq!(T::proofSystemIdCall::SELECTOR, hex!("1f3b28f2"));
    // the taxed payment's, from `out/IPqzTaxedPayment.sol/IPqzTaxedPayment.json`
    let args = &tax_op(&tax_vector("S0F0A0").0, false)["args"];
    let args: PqzPayWithTaxArgs = serde_json::from_value(args.clone()).unwrap();
    assert_eq!(
        tax_statement_call(&args, AUD, 7, 2, TAG)[..4],
        hex!("08a51b58")
    );
    assert_eq!(X::proofSystemIdTaxCall::SELECTOR, hex!("d4fe0b9b"));
    assert_eq!(X::taxedEntryCall::SELECTOR, hex!("568eda34"));
    // a selector holds neither a field's name nor a returned struct: both structs by name and order, from the interface's source
    let ours: Vec<String> = format!("{args:#?}")
        .lines()
        .filter_map(|l| l.strip_prefix("    ")?.split_once(": "))
        .filter(|(name, _)| !name.starts_with([' ', '}']))
        .map(|(name, _)| name.into())
        .collect();
    let theirs = solidity_fields("PqzPayWithTaxArgs");
    assert_eq!(theirs.len(), 41);
    assert_eq!(ours, theirs.iter().map(|f| &f.1[..]).collect::<Vec<_>>());
    let record: Vec<String> = solidity_fields("TaxedBlobView")
        .into_iter()
        .map(|(ty, name)| format!("{ty} {name}"))
        .collect();
    assert_eq!(
        TaxedBlobView::eip712_root_type(),
        format!("TaxedBlobView({})", record.join(","))
    );
}

/// The fields `(type, name)` of `IPqzTaxedPayment.sol`'s struct `name`, in order (what the ABI JSON's `components` list).
fn solidity_fields(name: &str) -> Vec<(String, String)> {
    let src =
        std::fs::read_to_string(format!("{DIR}../../evm/src/pqz/IPqzTaxedPayment.sol")).unwrap();
    let body = src.split_once(&format!("struct {name} {{")).unwrap().1;
    let body = body.split_once('}').unwrap().0;
    body.split_terminator(';')
        .filter_map(|f| f.trim().split_once(' '))
        .map(|(ty, name)| (ty.into(), name.into()))
        .collect()
}

/// `smartcontracts/vectors/pqz/<set>/verdict.json` (the contracts' forge writer; T-05: the set's own directory, `pqz/` for
/// n2048-kmax1024): the verifier's digest and signature.
#[test]
fn verdict_vectors() {
    let dir = if stmt::SET == "n2048-kmax1024" {
        String::new()
    } else {
        format!("{}/", stmt::SET)
    };
    // the contracts' writer has committed the default set's file only; every other set without one says so (cx B-7)
    if !std::path::Path::new(&format!("{DIR}{dir}verdict.json")).exists() {
        assert_ne!(
            stmt::SET,
            "n2304-kmax4096",
            "the default set's verdict.json"
        );
        eprintln!("verdict_vectors: no verdict.json at {}", stmt::SET);
        return;
    }
    let v = json_file(&format!("{dir}verdict.json"));
    assert_eq!(v["set"], stmt::SET);
    assert_eq!(
        word(&v["typehash"]),
        keccak256(PqzVerdict::eip712_encode_type().as_bytes())
    );
    assert_eq!(word(&v["purposeTag"]), purpose_pqz_verdict());
    assert_eq!(word(&v["proofSystemId"]), B256::from(stmt::PQZL_ID));
    let (d, g) = (&v["domain"], &v["registryDomain"]);
    assert_eq!(
        (d["name"].as_str(), d["version"].as_str()),
        (Some("SCaaS PqzToken"), Some("1"))
    );
    let (token, chain_id, salt) = (
        d["verifyingContract"]
            .as_str()
            .unwrap()
            .parse::<Address>()
            .unwrap(),
        U256::from(uint(&d["chainId"])),
        word(&d["salt"]),
    );
    let reg = Eip712Domain::new(
        Some("SCaaS UARegistry".into()),
        Some("1".into()),
        Some(U256::from(uint(&g["chainId"]))),
        Some(g["verifyingContract"].as_str().unwrap().parse().unwrap()),
        Some(word(&g["salt"])),
    );
    assert_eq!(reg.separator(), word(&g["separator"]));
    let k = PrivateKeySigner::from_bytes(&B256::from(U256::from(uint(&v["verifierKey"])))).unwrap();
    assert_eq!(k.address().into_word(), word(&v["verifierUA"]));
    let rows = v["rows"].as_array().unwrap();
    assert!(rows.len() > 10);
    for r in rows {
        let pv = PqzVerdict {
            token,
            chainId: chain_id,
            proofSystemId: word(&v["proofSystemId"]),
            statementHash: word(&r["statementHash"]),
            proofHash: word(&r["proofHash"]),
            pqzVerifierEpoch: uint(&r["pqzVerifierEpoch"]) as u32,
            validUntil: uint(&r["validUntil"]),
        };
        assert_eq!(pv.eip712_hash_struct(), word(&r["structHash"]), "{r}");
        let digest = verdict_digest(&pv, salt);
        assert_eq!(digest, word(&r["digest"]), "{r}");
        let auth = ua_auth_digest_at(
            reg.separator(),
            k.address().into_word(),
            purpose_pqz_verdict(),
            digest,
        );
        assert_eq!(auth, word(&r["uaAuthDigest"]), "{r}");
        // the service's own builder, from the configured values
        let mine = registry_domain(
            g["version"].as_str().unwrap().parse().unwrap(),
            uint(&g["chainId"]),
            g["verifyingContract"].as_str().unwrap().parse().unwrap(),
            word(&g["salt"]),
        );
        assert_eq!(
            verdict_auth_digest(&mine, k.address().into_word(), digest),
            auth,
            "{r}"
        );
        assert_eq!(
            k.sign_hash_sync(&auth).unwrap().as_bytes().to_vec(),
            bytes(&r["signature"]),
            "{r}"
        );
    }
}

// ------------------------------------------------------------------ plan T9: rpc_policy = "strict_majority" (CLI-RPC-0012)

/// The service over three fake nodes that answer by hash only, under `strict_majority`.
fn strict_service(w: World, pqz: Pqz) -> Svc {
    let fake = Arc::new(Fake(Mutex::new(World {
        nodes: 3,
        by_hash: true,
        ..w
    })));
    let cfg = Config::parse(&strict_config()).unwrap();
    let svc = Arc::new(Service::new(fake.clone(), pqz, signer(), &cfg).unwrap());
    Svc {
        app: http::router(svc, &cfg),
        fake,
    }
}

fn strict_config() -> String {
    CONFIG.replace(r#"rpc_urls = ["http://127.0.0.1:1"]"#,
        "rpc_urls = [\"http://127.0.0.1:1\", \"http://127.0.0.1:2\", \"http://127.0.0.1:3\"]\nrpc_policy = \"strict_majority\"")
}

#[tokio::test]
async fn strict_majority_signs_the_honest_answer() {
    let (st, proof) = vector("TRANSFER", None);
    let s = strict_service(world(&st, &[A, B, AUD]), all_valid());
    s.world().lie.insert(2, C);
    assert_signed(
        &verdict(&s, &request(single(A, 0, B), &st, &proof)).await,
        keccak256(&st),
        keccak256(&proof),
    );
    assert!(
        s.world().seen.iter().all(|&(_, b)| b == 100),
        "every read at the agreed block 100 (Depth(1) of 99, 100, 101)"
    );
    // control: the liar alone under failover is believed when it is the first node
    let f = service(
        World {
            nodes: 3,
            ..world(&st, &[A, B, AUD])
        },
        all_valid(),
    );
    f.world().lie.insert(0, C);
    assert_refused(
        &verdict(&f, &request(single(A, 0, B), &st, &proof)).await,
        "KEY_OWNED_ELSEWHERE",
    );
}

#[tokio::test]
async fn two_lying_nodes_refuse_rpc_no_majority_and_sign_nothing() {
    let (st, proof) = vector("TRANSFER", None);
    let s = strict_service(world(&st, &[A, B, AUD]), all_valid());
    s.world().lie.insert(1, C);
    s.world().lie.insert(2, D);
    let r = verdict(&s, &request(single(A, 0, B), &st, &proof)).await;
    assert_refused(&r, "RPC_NO_MAJORITY");
    assert_eq!(r.0, 503);
}

#[tokio::test]
async fn probe_runs_under_agree_too() {
    let s = strict_service(world(&[], &[]), all_valid());
    let probe = || {
        post(
            &s,
            "/v1/pqz-verdict/probe",
            json!({"token": TOKEN, "chainId": CHAIN_ID}).to_string(),
        )
    };
    assert_eq!(probe().await.0, 200, "three honest nodes");
    assert!(
        s.world().seen.iter().all(|&(_, b)| b == 100),
        "{:?}",
        s.world().seen
    );
    s.world().down = HashMap::from([(1, 0), (2, 0)]);
    assert_refused(&probe().await, "RPC_NO_MAJORITY");
}

#[tokio::test]
async fn no_chain_read_after_the_proof_check_under_strict_majority() {
    let (st, proof) = vector("TRANSFER", None);
    reads_agreed_then_proof(world(&st, &[A, B, AUD]), single(A, 0, B), &st, &proof).await;
    // a taxed payment's own reads, and a disclosure's: `taxedEntry` and the fee blob's code (leg 2)
    let (st, proof) = tax_vector("S0F1A1");
    let w = tax_world(&st, false);
    reads_agreed_then_proof(w, tax_op(&st, false), &st, &proof).await;
    let (st, proof) = vector("DISCLOSE-RECEIVER", None);
    let w = disclosing(&st, tax_entry(false, true, true), B);
    reads_agreed_then_proof(w, disclose(U256::from(2), 1), &st, &proof).await;
}

/// `op` signed under `strict_majority`: no read after the first proof (one outside the agreed reads is made again, of one node,
/// once the statement's proof ran).
async fn reads_agreed_then_proof(w: World, op: Value, st: &[u8], proof: &[u8]) {
    let psid = match op["entry"].as_str() {
        Some("mtxConfidentialPayWithTax") => tax_id(false),
        _ => stmt::PQZL_ID.into(),
    };
    let cell: Arc<std::sync::OnceLock<Arc<Fake>>> = Default::default();
    let c2 = cell.clone();
    let pqz: Pqz = Arc::new(move |_: &[u8]| {
        let f = c2.get().unwrap();
        let mut w = f.0.lock().unwrap();
        let n = w.seen.len();
        w.proof_at.push(n);
        Ok(VALID)
    });
    let s = strict_service(w, pqz);
    let _ = cell.set(s.fake.clone());
    assert_signed_as(
        &verdict(&s, &request(op, st, proof)).await,
        keccak256(st),
        keccak256(proof),
        psid,
    );
    let w = s.world();
    assert!(!w.proof_at.is_empty(), "the proof and every R_REG ran");
    assert!(
        w.proof_at.iter().all(|&n| n == w.seen.len()),
        "every read before the first proof: {:?} of {}",
        w.proof_at,
        w.seen.len()
    );
}

#[tokio::test]
async fn the_refusal_is_the_same_under_both_policies() {
    // VERDICT_ZERO before any key refusal (the receiver's key also unstored), KEY_OWNED_ELSEWHERE before KEY_NOT_STORED
    let (st, mut bad_proof) = vector("TRANSFER", None);
    let (_, proof) = vector("TRANSFER", None);
    let n = bad_proof.len() / 2;
    bad_proof[n] ^= 1;
    let h = pqz_key_hash(&st[640 + PK..640 + 2 * PK]);
    for (proof, owned, want) in [
        (&bad_proof, true, "VERDICT_ZERO"),
        (&proof, true, "KEY_OWNED_ELSEWHERE"),
        (&proof, false, "KEY_NOT_STORED"),
    ] {
        for strict in [false, true] {
            let mut w = world(&st, &[A, B, AUD]);
            w.keys.remove(&(B, 0));
            if owned {
                w.owner.insert(h, C);
            }
            let s = if strict {
                strict_service(w, real_op())
            } else {
                service(w, real_op())
            };
            assert_refused(
                &verdict(&s, &request(single(A, 0, B), &st, proof)).await,
                want,
            );
        }
    }
}

#[tokio::test]
async fn failover_is_the_default() {
    let (st, proof) = vector("TRANSFER", None);
    assert_eq!(
        Config::parse(&CONFIG).unwrap().rpc_policy,
        scaas_pqz_verifier::RpcPolicy::Failover
    );
    let s = service(
        World {
            nodes: 3,
            by_hash: true,
            ..world(&st, &[A, B, AUD])
        },
        all_valid(),
    );
    assert_refused(
        &verdict(&s, &request(single(A, 0, B), &st, &proof)).await,
        "RPC_UNAVAILABLE",
    );
    let s = service(
        World {
            nodes: 3,
            ..world(&st, &[A, B, AUD])
        },
        all_valid(),
    );
    assert_signed(
        &verdict(&s, &request(single(A, 0, B), &st, &proof)).await,
        keccak256(&st),
        keccak256(&proof),
    );
    assert!(
        s.world().seen.iter().all(|&r| r == (0, 100)),
        "today's path: node 0 at its head, by number"
    );
}

#[tokio::test]
async fn strict_majority_with_one_endpoint_is_refused_at_start() {
    let one = CONFIG.replace(
        r#"rpc_urls = ["http://127.0.0.1:1"]"#,
        "rpc_urls = [\"http://127.0.0.1:1\"]\nrpc_policy = \"strict_majority\"",
    );
    assert!(Config::parse(&one)
        .unwrap_err()
        .to_string()
        .contains("two rpc_urls or more"));
    assert!(Config::parse(&strict_config()).is_ok(), "control: three");
}

#[tokio::test]
async fn an_unknown_policy_is_refused_at_start() {
    let bad = CONFIG.replace(
        r#"rpc_urls = ["http://127.0.0.1:1"]"#,
        "rpc_urls = [\"http://127.0.0.1:1\"]\nrpc_policy = \"majority\"",
    );
    assert!(Config::parse(&bad).is_err());
}

/// Q5 (CLI-RPC-0050): the crate's classifier. An execution error without revert data was the node's (a failover) and is now a
/// revert (a refusal by name, its data as bytes: none); a node's own limit stays the node's.
#[tokio::test]
async fn the_classifier_is_the_crates() {
    let node = rpc_server(Arc::new(|r| Some(match r["method"].as_str().unwrap() {
        "eth_chainId" => json!({"result": format!("{CHAIN_ID:#x}")}),
        _ => match r["params"][0]["to"].as_str().unwrap().chars().last().unwrap() {
            '1' => json!({"error": {"code": -32000, "message": "VM execution error."}}),
            '2' => json!({"error": {"code": -32000, "message": "execution aborted (timeout = 5s)"}}),
            _ => json!({"error": {"code": -32000, "message": "eth_call request was canceled due to enabled timeout."}}),
        },
    }))).await;
    let rpc = Rpc::connect(&[node], CHAIN_ID).await.unwrap();
    let call = |n: u8| {
        rpc.call(
            0,
            Block::Number(1),
            Address::with_last_byte(n),
            Bytes::from_static(b"\x01\x02\x03\x04"),
        )
    };
    assert!(
        matches!(call(1).await, Err(ChainError::Revert(d)) if d.is_empty()),
        "an execution error: a revert now"
    );
    assert!(
        matches!(call(2).await, Err(ChainError::Rpc(_))),
        "a node's own limit"
    );
    assert!(
        matches!(call(3).await, Err(ChainError::Rpc(_))),
        "Nethermind's own timeout"
    );
}

/// Re-review RR1-B-2's class: `Service::new` on a hand-built `Config` (no `Config::parse`) with `strict_majority` over one
/// node is the named refusal, never a panic; the control: two nodes build.
#[test]
fn strict_majority_over_one_node_is_refused_by_the_constructor() {
    let mut cfg = Config::parse(&CONFIG).unwrap();
    cfg.rpc_policy = scaas_pqz_verifier::RpcPolicy::StrictMajority;
    let chain = |nodes| {
        Arc::new(Fake(Mutex::new(World {
            nodes,
            ..World::default()
        })))
    };
    let r = std::panic::catch_unwind(|| {
        Service::new(chain(1), all_valid(), signer(), &cfg)
            .err()
            .map(|e| format!("{e:#}"))
    });
    assert_eq!(
        r.ok(),
        Some(Some(
            "rpc_policy strict_majority: two rpc_urls or more".into()
        )),
        "one node, strict_majority: refused, not a panic"
    );
    assert!(
        Service::new(chain(2), all_valid(), signer(), &cfg).is_ok(),
        "control: two nodes"
    );
}

// ------------------------------------------------------------------ the taxed payment (pqz-tax B2; PTX-0033, PTX-0034, VS-0003)

/// The set's tax id of a token by its opening flag (PTX-0021).
fn tax_id(opening: bool) -> B256 {
    B256::from(if opening {
        stmt::tax::PQZL_TAX_SPLIT_ID
    } else {
        stmt::tax::PQZL_TAX_ID
    })
}

/// `(statement, proof)` of `proof_pqzl_tax.json`'s row `S<s>F<f>A<a>`.
fn tax_vector(case: &str) -> (Vec<u8>, Vec<u8>) {
    static FILE: OnceLock<Value> = OnceLock::new();
    let f = FILE.get_or_init(|| set_file("proof_pqzl_tax.json"));
    let rows = f["rows"].as_array().unwrap();
    let r = rows.iter().find(|r| r["case"] == case).unwrap();
    (bytes(&r["stmt"]), bytes(&r["proof"]))
}

fn st_word(st: &[u8], i: usize) -> B256 {
    B256::from_slice(&st[32 * i..32 * (i + 1)])
}

/// The parties of a taxed statement in its keys' order: the sender, the payee, the tax account, [the fee payee], [the auditor].
fn tax_parties(st: &[u8]) -> Vec<B256> {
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
fn tax_world(st: &[u8], opening: bool) -> World {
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
fn tax_op(st: &[u8], opening: bool) -> Value {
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
fn real_offchain() -> Pqz {
    Arc::new(|i: &[u8]| {
        if i[0] == stmt::OP_REGISTER {
            Ok(VALID)
        } else {
            scaas_pqz_verifier::offchain(i)
        }
    })
}

/// ABS-0010: a payment names its auditor in three required fields; an operation without a copy to name one takes none.
#[tokio::test]
async fn named_auditor_fields() {
    let (st, proof) = tax_vector("S0F1A1");
    let s = service(tax_world(&st, false), real_offchain());
    let ask = |op: Value| request(op, &st, &proof);
    let good = tax_op(&st, false);
    assert_eq!(verdict(&s, &ask(good.clone())).await.0, 200, "control");
    for k in ["auditorUA", "auditorKeyVersion", "auditorCheck"] {
        for op in [good.clone(), single(A, 0, C), multi(A, &[C], false)] {
            let mut op = op;
            op.as_object_mut().unwrap().remove(k);
            assert_refused(&verdict(&s, &ask(op)).await, "BAD_REQUEST");
        }
        let mut burn = unshield(A, 0);
        burn[k] = good[k].clone();
        assert_refused(&verdict(&s, &ask(burn)).await, "BAD_REQUEST");
    }
}

// ------------------------------------------------------------------ the auditor the sender names (ABS-0001, ABS-0007, ABS-0010)

/// A payment of `op` (1, 7 or 16) by real vectors that names `LISTED` at key version 4 with flag 0: the request's `op`, the statement, the
/// proof, the verdict's `proofSystemId`, and a world where the statement's auditor key is `LISTED`'s and the shared auditor holds
/// another key at the same version.
fn audited(op: u8) -> (Value, Vec<u8>, Vec<u8>, B256, World) {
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
fn under(strict: bool, w: World, pqz: Pqz) -> Svc {
    if strict {
        strict_service(w, pqz)
    } else {
        service(w, pqz)
    }
}

/// ABS-0010: op 1, op 7 and op 16 that name an auditor of the list get their verdict, by the real proofs, whatever the shared auditor's key
/// is: another one, or none stored at all.
#[tokio::test]
async fn named_list_auditor_signs() {
    for op in [1, 7, 16] {
        for strict in [false, true] {
            for shared_has_a_key in [true, false] {
                let (o, st, proof, psid, mut w) = audited(op);
                if !shared_has_a_key {
                    w.keys.remove(&(AUD, 4));
                }
                let r = verdict(&under(strict, w, real_offchain()), &request(o, &st, &proof)).await;
                assert_signed_as(&r, keccak256(&st), keccak256(&proof), psid);
            }
        }
    }
}

/// ABS-0001, ABS-0007: words that do not match the chain are refused by the contract's name, in the node's two classes: `AUDITOR_REFUSED`
/// (the list or an assignment may flip back) and `AUDITOR_KEY_MOVED` with both versions (final only when the signed one is below the
/// current one). Nothing is signed and no proof is run; the text is the error alone, public state. Beside each, the same request signed
/// once the state is right.
#[tokio::test]
async fn named_auditor_refusals() {
    let not_listed = format!("AuditorNotListed(AuditorNotListed {{ auditorUA: {LISTED:?} }})");
    let not_assigned = format!(
        "AuditorNotAssigned(AuditorNotAssigned {{ auditorUA: {LISTED:?}, resolved: {AUD:?} }})"
    );
    let moved = |signed: u64, current: u64| {
        format!(
            "AuditorKeyMoved(AuditorKeyMoved {{ auditorUA: {LISTED:?}, signedVersion: {signed}, currentVersion: {current} }})"
        )
    };
    type Set = fn(&mut World, &[B256]);
    let none: Set = |_, _| {};
    // the flag, the signed version, the state that refuses, the refusal, the state that signs (`None`: no state does for these words)
    type Row = (u8, u64, Set, &'static str, String, Option<Set>);
    let rows: [Row; 7] = [
        (
            0,
            4,
            |w, _| w.listed.clear(),
            "AUDITOR_REFUSED",
            not_listed.clone(),
            Some(none),
        ),
        (
            0,
            4,
            |w, _| {
                w.current.insert(LISTED, 5);
            },
            "AUDITOR_KEY_MOVED",
            moved(4, 5),
            Some(none),
        ),
        (0, 5, none, "AUDITOR_KEY_MOVED", moved(5, 4), None),
        (
            1,
            4,
            // the recipients' assignment does not answer for the sender
            |w, p| w.assigned.extend(p[1..].iter().map(|u| (*u, LISTED))),
            "AUDITOR_REFUSED",
            not_assigned.clone(),
            Some(|w, p| {
                w.assigned.insert(p[0], LISTED);
            }),
        ),
        (
            2,
            4,
            |w, p| {
                w.assigned.insert(p[0], LISTED);
            },
            "AUDITOR_REFUSED",
            not_assigned.clone(),
            Some(|w, p| w.assigned.extend(p[1..].iter().map(|u| (*u, LISTED)))),
        ),
        (
            2,
            4,
            // every recipient but the last
            |w, p| {
                w.assigned
                    .extend(p[1..p.len() - 1].iter().map(|u| (*u, LISTED)))
            },
            "AUDITOR_REFUSED",
            not_assigned,
            Some(|w, p| w.assigned.extend(p[1..].iter().map(|u| (*u, LISTED)))),
        ),
        (
            2,
            4,
            |w, p| {
                w.assigned.extend(p.iter().map(|u| (*u, LISTED)));
                w.listed.clear();
            },
            "AUDITOR_REFUSED",
            not_listed,
            Some(|w, p| w.assigned.extend(p.iter().map(|u| (*u, LISTED)))),
        ),
    ];
    for op in [1, 7, 16] {
        for strict in [false, true] {
            for (i, (check, signed, bad, error, detail, good)) in rows.iter().enumerate() {
                let (mut o, st, proof, psid, mut w) = audited(op);
                let parties = match op {
                    1 => vec![A, B],
                    7 => vec![A, C, D],
                    _ => vec![st_word(&st, stmt::H_FROM), st_word(&st, 20)],
                };
                (o["auditorCheck"], o["auditorKeyVersion"]) = (json!(check), json!(signed));
                let req = request(o, &st, &proof);
                bad(&mut w, &parties);
                let runs = Arc::new(AtomicUsize::new(0));
                let r2 = runs.clone();
                let pqz: Pqz = Arc::new(move |_: &[u8]| {
                    r2.fetch_add(1, SeqCst);
                    Ok(VALID)
                });
                let r = verdict(&under(strict, w, pqz), &req).await;
                assert_refused(&r, error);
                assert_eq!(r.0, 422);
                assert_eq!(r.1["detail"], *detail, "op {op}, row {i}");
                assert_eq!(runs.load(SeqCst), 0, "op {op}, row {i}: a proof was run");
                if let Some(good) = good {
                    let mut w = audited(op).4;
                    good(&mut w, &parties);
                    let r = verdict(&under(strict, w, all_valid()), &req).await;
                    assert_signed_as(&r, keccak256(&st), keccak256(&proof), psid);
                }
            }
        }
    }
}

/// ABS-0015, ABS-0001: a flag above 2 is the request's fault, refused before any read; an auditor named on a statement without the
/// auditor's copy is the view's refusal (`AuditorForbidden`), and a payment that names none there is signed.
#[tokio::test]
async fn named_auditor_shape() {
    for op in [1, 7, 16] {
        let (mut o, st, proof, _, w) = audited(op);
        o["auditorCheck"] = json!(3);
        let s = service(w, all_valid());
        assert_refused(&verdict(&s, &request(o, &st, &proof)).await, "BAD_REQUEST");
        assert!(
            s.world().seen.is_empty(),
            "op {op}: refused before any read"
        );
    }
    let (st, proof) = vector("TRANSFER-MULTI", Some("M2-off"));
    let off = multi(A, &[C, D], false);
    let ask = |k: &str, v: Value| {
        let mut o = off.clone();
        o[k] = v;
        request(o, &st, &proof)
    };
    let s = || {
        let mut w = world(&st, &[A, C, D]);
        w.listed.insert(LISTED);
        service(w, all_valid())
    };
    for (k, v) in [
        ("auditorUA", json!(LISTED)),
        ("auditorKeyVersion", json!(1)),
        ("auditorCheck", json!(1)),
    ] {
        let r = verdict(&s(), &ask(k, v)).await;
        assert_refused(&r, "STATEMENT_VIEW_REVERTED");
    }
    let r = verdict(&s(), &request(off.clone(), &st, &proof)).await;
    assert_signed(&r, keccak256(&st), keccak256(&proof));
}

/// Spec §6 on the named auditor's own scoped key, at the version it was named with: its proof bytes stored and right, its record the
/// statement's key, no other owner. Each refusal names the auditor.
#[tokio::test]
async fn named_auditor_key_checked() {
    type Set = fn(&mut World, &[u8]);
    let rows: [(Set, &str); 4] = [
        (
            |w, _| w.keys.get_mut(&(LISTED, 4)).unwrap().pop.clear(),
            "POP_NOT_STORED",
        ),
        (
            |w, _| w.keys.get_mut(&(LISTED, 4)).unwrap().pop = vec![9; 8],
            "POP_HASH",
        ),
        (
            |w, _| w.keys.get_mut(&(LISTED, 4)).unwrap().pk[0] ^= 1,
            "KEY_MISMATCH",
        ),
        (
            |w, pk| {
                w.owner.insert(pqz_key_hash(pk), AUD);
            },
            "KEY_OWNED_ELSEWHERE",
        ),
    ];
    for op in [1, 7, 16] {
        for (bad, error) in rows {
            let (o, st, proof, psid, mut w) = audited(op);
            let pk = w.keys[&(LISTED, 4)].pk.clone();
            bad(&mut w, &pk);
            let req = request(o, &st, &proof);
            let r = verdict(&service(w, all_valid()), &req).await;
            assert_refused(&r, error);
            if error != "KEY_OWNED_ELSEWHERE" {
                let d = r.1["detail"].as_str().unwrap();
                assert!(d.contains(&LISTED.to_string()), "op {op}: {d}");
            }
            let r = verdict(&service(audited(op).4, all_valid()), &req).await;
            assert_signed_as(&r, keccak256(&st), keccak256(&proof), psid);
        }
    }
}

/// The three refusals the service reads by name are the contracts' own: each selector is one declared in the interfaces' sources.
#[test]
fn auditor_errors_are_the_contracts() {
    let src = ["confidential/IConfidentialToken", "pqz/IPqzToken"]
        .map(|f| std::fs::read_to_string(format!("{DIR}../../evm/src/{f}.sol")).unwrap())
        .concat();
    let declared: HashSet<[u8; 4]> = src
        .lines()
        .filter_map(|l| l.trim().strip_prefix("error ")?.strip_suffix(");"))
        .filter_map(|e| e.split_once('('))
        .map(|(name, args)| {
            let types: Vec<&str> = args
                .split(',')
                .filter_map(|a| a.split_whitespace().next())
                .collect();
            keccak256(format!("{name}({})", types.join(",")))[..4]
                .try_into()
                .unwrap()
        })
        .collect();
    assert!(declared.len() > 40, "{}", declared.len());
    let ours: Vec<[u8; 4]> = IPqzAuditor::IPqzAuditorErrors::selectors().collect();
    assert_eq!(ours.len(), 3);
    assert!(ours.iter().all(|s| declared.contains(s)), "{ours:?}");
}

/// PTX-0021, VS-0003's Change: a verdict per tax id, by the real proofs, carries that id; the length is checked before the id
/// at each step; the statement's id, the token's tax-id view, the arguments and the binding each refused alone.
#[tokio::test]
async fn tax_verdict_id() {
    for (case, opening) in [("S0F1A1", false), ("S1F1A1", true)] {
        let (st, proof) = tax_vector(case);
        let s = service(tax_world(&st, opening), real_offchain());
        assert_signed_as(
            &verdict(&s, &request(tax_op(&st, opening), &st, &proof)).await,
            keccak256(&st),
            keccak256(&proof),
            tax_id(opening),
        );
        let mut bad = proof.clone();
        let n = bad.len() / 2;
        bad[n] ^= 1;
        assert_refused(
            &verdict(&s, &request(tax_op(&st, opening), &st, &bad)).await,
            "VERDICT_ZERO",
        );
    }
    let (st, proof) = tax_vector("S0F1A1");
    let relabel = |st: &[u8], id: B256| {
        let mut s = st.to_vec();
        s[32..64].copy_from_slice(id.as_slice());
        s
    };
    // word 1 alone: the token's ordinary id, the other tax id
    for (id, error) in [
        (stmt::PQZL_ID.into(), "STATEMENT_PROOF_SYSTEM"),
        (tax_id(true), "PROOF_SYSTEM"),
    ] {
        let bad = relabel(&st, id);
        let s = service(tax_world(&bad, false), all_valid());
        assert_refused(
            &verdict(&s, &request(tax_op(&bad, false), &bad, &proof)).await,
            error,
        );
    }
    // an op 1 statement whose word 1 alone is a tax id, under its own entry; whole, under the taxed one: its length first
    let (st1, proof1) = vector("TRANSFER", None);
    let bad = relabel(&st1, tax_id(false));
    let s = service(world(&bad, &[A, B, AUD]), all_valid());
    assert_refused(
        &verdict(&s, &request(single(A, 0, B), &bad, &proof1)).await,
        "STATEMENT_PROOF_SYSTEM",
    );
    let s = service(tax_world(&st, false), all_valid());
    assert_refused(
        &verdict(&s, &request(tax_op(&st, false), &st1, &proof1)).await,
        "STATEMENT_LENGTH",
    );
    // a whole statement of the other opening flag: the length before the id again
    let (st2, proof2) = tax_vector("S1F1A1");
    let s = service(tax_world(&st2, false), all_valid());
    assert_refused(
        &verdict(&s, &request(tax_op(&st2, false), &st2, &proof2)).await,
        "STATEMENT_LENGTH",
    );
    // the token's tax-id view answers another id; the same request then signed with the view's right one
    let s = service(tax_world(&st, false), all_valid());
    let req = request(tax_op(&st, false), &st, &proof);
    s.world().tax_psid = Some(stmt::PQZL_ID.into());
    assert_refused(&verdict(&s, &req).await, "PROOF_SYSTEM");
    s.world().tax_psid = None;
    // the relaying envelope's binding and each argument reach the view
    let mut bad = req.clone();
    bad["op"]["binding"] = json!(B256::ZERO);
    assert_refused(&verdict(&s, &bad).await, "STATEMENT_MISMATCH");
    let mut bad = req.clone();
    bad["op"]["args"]["taxRateLo"] = json!(0);
    assert_refused(&verdict(&s, &bad).await, "STATEMENT_MISMATCH");
    assert_signed_as(
        &verdict(&s, &req).await,
        keccak256(&st),
        keccak256(&proof),
        tax_id(false),
    );
}

/// PTX-0033 step 3: every key a taxed statement names has its `R_REG` checked, two cases per party: a key whose stored proof does
/// not verify (what a key related to another party's has), and one whose record holds only the proof's hash; each refuses the
/// verdict, nothing signed.
#[tokio::test]
async fn tax_keys_all_checked() {
    for (case, keys) in [("S0F0A0", 3), ("S0F1A1", 5)] {
        let (st, proof) = tax_vector(case);
        let parties = tax_parties(&st);
        assert_eq!(parties.len(), keys);
        let req = request(tax_op(&st, false), &st, &proof);
        assert_signed_as(
            &verdict(&service(tax_world(&st, false), all_valid()), &req).await,
            keccak256(&st),
            keccak256(&proof),
            tax_id(false),
        );
        for i in 0..keys {
            let related = st[1024 + i * PK..1024 + (i + 1) * PK].to_vec();
            // `u8(op) ‖ be32(len) ‖ opTag ‖ id ‖ message ‖ pk ‖ proof`
            let pqz: Pqz = Arc::new(move |x: &[u8]| {
                let bad = x[0] == stmt::OP_REGISTER && x[5 + 96..5 + 96 + PK] == related[..];
                Ok(if bad { pqz_ffi::INVALID } else { VALID })
            });
            let mut hash_only = tax_world(&st, false);
            let version = if i == 0 { 1 } else { 3 };
            let k = hash_only.keys.get_mut(&(parties[i], version)).unwrap();
            k.pop.clear();
            for (w, pqz, error) in [
                (tax_world(&st, false), pqz, "POP_INVALID"),
                (hash_only, all_valid(), "POP_NOT_STORED"),
            ] {
                let r = verdict(&service(w, pqz), &req).await;
                assert_refused(&r, error);
                let who = parties[i].to_string();
                assert!(
                    r.1["detail"].as_str().unwrap().contains(&who),
                    "key {i}: {}",
                    r.1
                );
            }
        }
    }
}

/// VS-0005: the built route's bounds hold the largest taxed request (three containers below the request object), and `op.args` is
/// decoded strictly.
#[tokio::test]
async fn tax_request_shape_http() {
    let (st, proof) = tax_vector("S1F1A1");
    let s = service(tax_world(&st, true), all_valid());
    let req = request(tax_op(&st, true), &st, &proof);
    assert!(req.to_string().len() < body_limit());
    assert!(
        st.len() < *statement_lengths().iter().max().unwrap(),
        "body_limit does not move"
    );
    assert_signed_as(
        &verdict(&s, &req).await,
        keccak256(&st),
        keccak256(&proof),
        tax_id(true),
    );
    let with = |at: &str, v: Value| {
        let mut r = req.clone();
        *r.pointer_mut(at).unwrap() = v;
        r
    };
    let mut args = req["op"]["args"].clone();
    args["sellerSig"] = json!("0x");
    assert_refused(&verdict(&s, &with("/op/args", args)).await, "BAD_REQUEST");
    let mut args = req["op"]["args"].clone();
    args.as_object_mut().unwrap().remove("taxCap");
    assert_refused(&verdict(&s, &with("/op/args", args)).await, "BAD_REQUEST");
    let mut op = req["op"].clone();
    op["amount"] = json!("5");
    assert_refused(&verdict(&s, &with("/op", op)).await, "BAD_REQUEST");
    // absent, not null (VS-0003)
    for field in ["amount", "recipient", "unwrap"] {
        let mut op = req["op"].clone();
        op[field] = Value::Null;
        assert_refused(&verdict(&s, &with("/op", op)).await, "BAD_REQUEST");
    }
    // named fields only: the same values as an array in the struct's order, for each struct of the request
    let in_order = |v: &Value, names: &[&str]| names.iter().map(|n| v[n].clone()).collect();
    let fields = solidity_fields("PqzPayWithTaxArgs");
    let fields: Vec<&str> = fields.iter().map(|f| &f.1[..]).collect();
    for (at, names) in [
        (
            "",
            &[
                "token",
                "chainId",
                "op",
                "statement",
                "proof",
                "pqzVerifierEpoch",
            ][..],
        ),
        ("/op/args", &fields),
        (
            "/op/args/openingPayee",
            &["mlkemCt", "x25519Eph", "sealedSeed"],
        ),
    ] {
        let array = Value::Array(in_order(req.pointer(at).unwrap(), names));
        assert_refused(&verdict(&s, &with(at, array)).await, "BAD_REQUEST");
    }
    // one level below an opening: read, then refused by its type; two levels: before any decoding
    let at = "/op/args/openingPayee/sealedSeed";
    assert_refused(
        &verdict(&s, &with(at, json!({"a": 1}))).await,
        "BAD_REQUEST",
    );
    assert_refused(
        &verdict(&s, &with(at, json!({"a": {"a": 1}}))).await,
        "JSON_TOO_DEEP",
    );
}

/// VS-0003: a name given twice is refused at every depth, in `op.args` and in a struct within it too, whichever value comes last
/// and whatever its spelling; never read as the last one.
#[tokio::test]
async fn name_given_twice_is_refused() {
    let (st, proof) = tax_vector("S1F1A1");
    let s = service(tax_world(&st, true), all_valid());
    let req = request(tax_op(&st, true), &st, &proof);
    let good = req.to_string();
    let send = async |body: String| post(&s, "/v1/pqz-verdict", body).await;
    assert_signed_as(
        &send(good.clone()).await,
        keccak256(&st),
        keccak256(&proof),
        tax_id(true),
    );
    // each object's own first member again, so the last value is the one the good request holds
    for at in ["", "/op", "/op/args", "/op/args/openingPayee"] {
        let o = req.pointer(at).unwrap();
        let (name, value) = o.as_object().unwrap().iter().next().unwrap();
        let text = o.to_string();
        let escaped = format!("\\u{:04x}{}", name.as_bytes()[0], &name[1..]);
        for name in [name.clone(), escaped] {
            let twice = format!("{{\"{name}\":{value},{}", &text[1..]);
            let r = send(good.replacen(&text, &twice, 1)).await;
            assert_refused(&r, "BAD_REQUEST");
            assert!(
                r.1["detail"].as_str().unwrap().contains("duplicate field"),
                "{at}: {}",
                r.1
            );
        }
    }
    // a leg of op 7, in an array
    let (st, proof) = vector("TRANSFER-MULTI", Some("M2-on"));
    let good = request(multi(A, &[C, D], true), &st, &proof).to_string();
    let leg = format!("\"ua\":{}", json!(D));
    assert_eq!(good.matches(&leg).count(), 1);
    let s = service(world(&st, &[A, C, D, AUD]), all_valid());
    let r = post(&s, "/v1/pqz-verdict", good.clone()).await;
    assert_signed(&r, keccak256(&st), keccak256(&proof));
    let twice = good.replace(&leg, &format!("\"ua\":{},{leg}", json!(C)));
    assert_refused(&post(&s, "/v1/pqz-verdict", twice).await, "BAD_REQUEST");
}

/// The legs' owners in [`tax_entry`], leg order.
const LEGS: [B256; 3] = [C, D, B];

/// A landed taxed payment by PTX-0034's layout: its record, its main blob and, with a fee leg, its fee blob. Without the opening
/// one envelope to the payee, with it the sealed reference; every byte that is no owner is 0x5e.
fn tax_entry(opening: bool, fee: bool, aud: bool) -> (TaxedBlobView, Vec<u8>, Vec<u8>) {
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
        &[&[0xF0; 40][..], &[1]].concat(), // the origin of a payment from a balance (PFS-0003)
        &[2 + a as u8],
    ]
    .concat();
    let fee_blob = [
        &x(pkp + (1 + a) * vp)[..],
        LEGS[2].as_slice(),
        &x(s * 1648 * (1 + a) + 8 * (1 + a)),
        &[&[0xF0; 40][..], &[1]].concat(),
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
fn disclose(leg: U256, kind: u8) -> Value {
    json!({"entry": "verifyTransferAmount",
        "args": {"entryRef": B256::repeat_byte(0xee), "leg": leg.to_string(), "amount": "5", "kind": kind, "keyVersion": 0}})
}

/// A token holding `entry`, on which only `owner`'s record holds the key the disclosure statement `st` names.
fn disclosing(st: &[u8], entry: (TaxedBlobView, Vec<u8>, Vec<u8>), owner: B256) -> World {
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

/// PTX-0034 (3): a taxed entry's leg owner is found by the blob record, the fee payee's in the fee blob, and the verdict is
/// under the token's ordinary id; a leg the entry lacks is the token's view's refusal; an op 7 entry of the same token
/// (`part` 0) keeps the built path.
#[tokio::test]
async fn tax_disclose_owner_by_record() {
    for (opening, aud) in [(false, true), (true, true), (false, false), (true, false)] {
        let (mut st, proof) = vector(
            if opening {
                "DISCLOSE-SENDER"
            } else {
                "DISCLOSE-RECEIVER"
            },
            None,
        );
        let mut id = B256::from(stmt::PQZL_ID);
        if opening {
            id = stmt::PQZL_SPLIT_ID.into();
            st[32..64].copy_from_slice(id.as_slice());
        }
        let kind = u8::from(!opening);
        for (leg, owner) in LEGS.into_iter().enumerate() {
            let req = request(disclose(U256::from(leg), kind), &st, &proof);
            let mut w = disclosing(&st, tax_entry(opening, true, aud), owner);
            w.view_refuses = true;
            assert_signed_as(
                &verdict(&service(w, all_valid()), &req).await,
                keccak256(&st),
                keccak256(&proof),
                id,
            );
            // the leg's owner without that key: refused, so the record above is the one that was read
            let other = LEGS[(leg + 1) % 3];
            let w = disclosing(&st, tax_entry(opening, true, aud), other);
            assert_refused(
                &verdict(&service(w, all_valid()), &req).await,
                "KEY_MISMATCH",
            );
        }
        for (fee, leg) in [(false, 2u64), (true, 3)] {
            let mut w = disclosing(&st, tax_entry(opening, fee, aud), B);
            w.view_refuses = true;
            let req = request(disclose(U256::from(leg), kind), &st, &proof);
            assert_refused(
                &verdict(&service(w, all_valid()), &req).await,
                "STATEMENT_VIEW_REVERTED",
            );
        }
    }
    // the control: an op 7 blob, two legs, no auditor
    let group = (u64::BITS - stmt::Q.leading_zeros()) as usize / 2;
    let (pkp, vp) = (PK / 32 * group, stmt::V_BYTES / 32 * group);
    let op7 = [
        &vec![0x5e; 16 + pkp + vp][..],
        C.as_slice(),
        &vec![0x5e; vp],
        D.as_slice(),
        &vec![0x5e; vp],
        TAG.as_slice(),
        &[0; 16],
        &[&[0xF0; 40][..], &[1]].concat(), // the origin of a payment from a balance (PFS-0003)
        &[2],
    ]
    .concat();
    let (st, proof) = vector("DISCLOSE-RECEIVER", None);
    for (leg, owner) in [(0u64, C), (1, D)] {
        let w = disclosing(&st, (TaxedBlobView::default(), op7.clone(), vec![]), owner);
        assert_signed(
            &verdict(
                &service(w, all_valid()),
                &request(disclose(U256::from(leg), 1), &st, &proof),
            )
            .await,
            keccak256(&st),
            keccak256(&proof),
        );
    }
}

/// CLI-RPC-0050 Q5: the token's `kind()`, read at the request's node and block, says whether it has `taxedEntry`: a kind without
/// the taxed payment is not asked, so whatever that call would answer changes nothing.
#[tokio::test]
async fn tax_view_asked_of_its_kinds_alone() {
    let (st, proof) = vector("DISCLOSE-RECEIVER", None);
    let req = request(disclose(U256::ZERO, 1), &st, &proof);
    let run = async |kind: u8, record: Option<TaxedBlobView>| {
        let (_, blob, fee) = tax_entry(false, true, false);
        let mut w = disclosing(&st, (TaxedBlobView::default(), blob, fee), C);
        (w.record, w.record_revert, w.kind) = (record, vec![1; 4], Some(kind));
        let s = service(w, all_valid());
        let r = verdict(&s, &req).await;
        let seen = s.world().seen.clone();
        assert!(seen.iter().all(|&at| at == (0, 100)), "kind {kind}");
        r
    };
    let record = || Some(tax_entry(false, true, false).0);
    for kind in [12, 13] {
        let r = run(kind, record()).await;
        assert_signed(&r, keccak256(&st), keccak256(&proof));
    }
    // the taxed blob read by the built lookup, which finds no leg in it: the view was not asked, a revert of it told nothing
    for kind in [4, 5] {
        for record in [record(), None] {
            let r = run(kind, record).await;
            assert_refused(&r, "UNKNOWN_ENTRY");
        }
    }
}

/// The lookup's own refusal, behind a view that answers every leg: `UNKNOWN_ENTRY` for a leg the record lacks, whatever `other`
/// holds; kind 2's owner is the record's `auditorUA` and, of an entry that opted out, none, although `auditorUAOf` answers.
/// A `taxedEntry` that reverts on a kind that has the view (12, 13), with data or without, is refused by name, and so is a record
/// that is no main blob's (CLI-RPC-0050 Q5).
#[tokio::test]
async fn tax_leg_owner_lookup_refuses() {
    let (st, proof) = vector("DISCLOSE-RECEIVER", None);
    let ask =
        |leg: U256, kind: u8, st: &[u8], proof: &[u8]| request(disclose(leg, kind), st, proof);
    let mut no_fee = tax_entry(false, true, false);
    no_fee.0.feeLeg = false;
    let s = service(disclosing(&st, no_fee, D), all_valid());
    assert_signed(
        &verdict(&s, &ask(U256::from(1), 1, &st, &proof)).await,
        keccak256(&st),
        keccak256(&proof),
    );
    assert_refused(
        &verdict(&s, &ask(U256::from(2), 1, &st, &proof)).await,
        "UNKNOWN_ENTRY",
    );
    for leg in [U256::from(3), U256::from(1) << 64] {
        let s = service(
            disclosing(&st, tax_entry(false, true, false), D),
            all_valid(),
        );
        assert_refused(
            &verdict(&s, &ask(leg, 1, &st, &proof)).await,
            "UNKNOWN_ENTRY",
        );
    }
    for kind in [12, 13] {
        for data in [vec![], vec![0xba, 0xad, 0xf0, 0x0d]] {
            let mut w = disclosing(&st, tax_entry(false, true, false), C);
            (w.record, w.record_revert, w.kind) = (None, data, Some(kind));
            let r = verdict(&service(w, all_valid()), &ask(U256::ZERO, 1, &st, &proof)).await;
            assert_refused(&r, "CHAIN_READ_REVERTED");
        }
    }
    // nor is a `kind()` that reverts a kind without the view
    for data in [vec![], vec![0xba, 0xad, 0xf0, 0x0d]] {
        let mut w = disclosing(&st, tax_entry(false, true, false), C);
        w.kind_revert = Some(data);
        let r = verdict(&service(w, all_valid()), &ask(U256::ZERO, 1, &st, &proof)).await;
        assert_refused(&r, "CHAIN_READ_REVERTED");
    }
    let mut fee_part = tax_entry(false, true, false);
    fee_part.0.part = 2;
    let s = service(disclosing(&st, fee_part, C), all_valid());
    assert_refused(
        &verdict(&s, &ask(U256::ZERO, 1, &st, &proof)).await,
        "CHAIN_READ_FAILED",
    );
    let (st, proof) = vector("DISCLOSE-AUDITOR", None);
    let req = ask(U256::from(0), 2, &st, &proof);
    // `auditorUAOf` answers A for both entries; only the record's auditor holds the key of the first
    let mut w = disclosing(&st, tax_entry(false, false, true), AUD);
    w.auditor = A;
    assert_signed(
        &verdict(&service(w, all_valid()), &req).await,
        keccak256(&st),
        keccak256(&proof),
    );
    let mut w = disclosing(&st, tax_entry(false, false, false), A);
    w.auditor = A;
    assert_refused(
        &verdict(&service(w, all_valid()), &req).await,
        "UNKNOWN_ENTRY",
    );
}
