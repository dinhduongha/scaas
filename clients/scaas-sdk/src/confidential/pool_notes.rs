// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `zether_anon_scan` and `zether_anon_notes` (Zether anonymity L4 Task 7; ZAP-0056, ZAP-0077's scanning row, ZAP-0078's
//! note states): a spend handle's scan of the pool's final pages from its last checkpoint, recovered by `ua-rs`
//! (`poolRecover`, L3 Task 22) run page by page over the box, each line kept as a sealed record of the scope, the box
//! and the checkpoint with its delivery coverage committed together (Task 6's order), and the notes' states. The SDK
//! derives, opens and rebuilds nothing itself; a state is read off the line `ua-rs` returned and the pages' public
//! records. Zether ≠ PQZ. UNAUDITED.
//!
//! - **Lines.** Kept under ZAP-0074's record form, type 1 (a deposit's data; a line roots at a deposit's leaf, an own
//!   or a received one, or at an imported opening), keyed `line-<root position>`: never in clear. A scan merges by the
//!   root position, so a scan and an import of one note are one (ZAP-0056 "merge by `(pool, leafIndex)`").
//! - **Reorganisation.** A read resumes from the newest checkpoint only; when its block is no longer canonical the scan
//!   starts again from position 0 and every line is rebuilt (ZAP-0056: what was read past it goes with it).
//! - **Coverage.** Per verified payment KEM version, the delivery prefix processed and the digest of the records tried
//!   (ARCH-POS-0031), committed with the lines after the whole range succeeded; a failed run commits nothing.

use super::pool::{on_spend, spend};
use super::pool_read::{final_scan, node_fault, Pages, TransferWords, Words, HIDDEN};
use super::pool_scan::{fld, recover, Ctx};
use super::pool_store::{checkpoints, commit, get, names, Checkpoint, Commit, Name, Scope};
use crate::{Sdk, SdkError};
use scaas_ua::facade::zether::USE_CONF;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use zether_prover::pool::DepositSource;

type W = [u8; 32];

/// The tier a spend handle's checkpoints are kept under.
const SPEND: &str = "spend";
/// ZAP-0074's record type of a deposit's data, the type a line is kept under.
const LINE_RECORD: u8 = 1;
/// `associationMode` (ZAP-0044).
const CHAIN_DERIVED: u64 = 1;
const NAMED_ASP: u64 = 2;

/// A pool amount as `ua-rs` recovered it (ZAP-0078 "Display states"): known, `unknown` (the handle lacks it), `above
/// bound` (a discrete log above the device's bound) or `unverified` (a `wMemo` amount on a line of unknown value).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ZetherAnonAmount {
    Value { amount: String },
    Unknown,
    AboveBound,
    Unverified { amount: String },
}

/// A note's state (ZAP-0078 "Note states", the scanning row of ZAP-0077), each shown under its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ZetherAnonNoteState {
    /// live, its label's exit open
    Spendable,
    /// under `CHAIN_DERIVED`, its label excluded: the exit is the ragequit (ZAP-0026)
    Excluded,
    /// under `NAMED_ASP`, no held list rebuilds a root of the ring for its label (ZAP-0026; Task 8's lists)
    NoVerifiedWitness,
    /// under `CREATOR`, received: revocable by the label's depositor until withdrawn (ZAP-0033)
    Revocable,
    /// received under `LINEAGE`, its label excluded: the ragequit pays the depositor's line, the cooperative exit
    /// (ZAP-0046)
    LockedForAnotherOwner,
    /// a deposit for another owner (ZAP-0053 "An outgoing deposit")
    Outgoing,
    /// a group UA's deposit this seed neither rebuilds nor holds a record of: never counted (ZAP-0053)
    Unattributed,
    /// own or outgoing, undetermined: the handle lacks the value for the leaf comparison (ZAP-0053)
    Undetermined,
    /// under `CREATOR`, the successor of a spend whose change took another seed's `ρ′_free` (ZAP-0053 (2))
    NotFollowed,
    /// the change of the line's last spend not yet settled by the pages read (L3 Task 22's `waiting`)
    Waiting,
    /// under `CREATOR`, a delivered note whose leaf carries `passed = 0` (ZAP-0033)
    Unpassed,
}

/// The exit a note's state names (ZAP-0078).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ZetherAnonExit {
    Ragequit,
    Cooperative,
}

/// One line of the pool: its root, its live note (if any) and its state.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonNote {
    /// the line's root position, the note's identity in the pool (ZAP-0056's merge key)
    pub root: u64,
    /// the live note's position (none when the line ended or is not followed)
    pub position: Option<u64>,
    /// the root deposit's label
    pub label: String,
    /// the root's value and the live note's
    pub value: ZetherAnonAmount,
    pub live_value: ZetherAnonAmount,
    pub state: ZetherAnonNoteState,
    pub exit: Option<ZetherAnonExit>,
    /// the payment KEM version a received note was delivered under
    pub kem_version: Option<u64>,
}

/// The pool's notes as of a final block.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonNotes {
    /// the final block of the last scan (none before the first)
    pub block: Option<u64>,
    pub notes: Vec<ZetherAnonNote>,
    /// the received hidden credits (ZAP-0053 (3)), by nullifier, read with the Zether account's key
    pub credits: Vec<ZetherAnonCredit>,
}

/// A received hidden credit (ZAP-0053 (3)): the kind-3 spend's nullifier and the amount recovered from the slots of
/// `poolCredits[nf]` with the Zether account's key.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonCredit {
    /// `0x` + 64 hex
    pub nf: String,
    pub amount: ZetherAnonAmount,
}

/// A scan or a notes read of one pool on a spend handle.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonScanRequest {
    /// the open set (a seed's main set or a hidden set of this session)
    pub seed: String,
    /// the UA whose pool notes these are, `0x` + 64 hex
    pub ua: String,
    pub chain: String,
    /// the Zether token, `0x` + 40 hex
    pub token: String,
    /// the wallet's Zether account whose UA is `ua` (ZAP-0053 (1), (3)): its key reads the own hidden deposits' values
    /// and the received hidden credits; none: no own transfer to the sink is matched (no own hidden deposit is found) and
    /// no credit is read
    #[serde(default)]
    pub account: Option<u32>,
    /// the device's discrete-log table and bound for those amounts, as `zether_balance`'s (none: the prover's)
    #[serde(default)]
    pub table_bits: Option<u32>,
    #[serde(default)]
    pub bound_bits: Option<u32>,
}

/// A line as kept: `poolRecover`'s line and the label's `excluded` flag as last read.
#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
struct Line {
    line: Value,
    excluded: bool,
    /// the pool's `ragequitMode` is `CREATOR`, and its `associationMode` (constant per pool)
    creator: bool,
    mode: u64,
}

/// A received credit as kept, keyed `credit-<nf>` beside the lines.
const CREDIT: &str = "credit-";

fn line_name(root: u64) -> Name {
    Name::Record {
        kind: LINE_RECORD,
        key: format!("line-{root}"),
    }
}

fn seal<T: serde::Serialize>(
    h: &scaas_ua::wallet::ZetherPoolSpend,
    l: &T,
) -> Result<String, SdkError> {
    let plain = serde_json::to_vec(l).map_err(|_| SdkError::Internal)?;
    let r = on_spend(
        h,
        "poolSealRecord",
        &json!({"recordType": LINE_RECORD, "uaScope": false, "plaintext": crate::text::hex(&plain)}),
    )?;
    Ok(fld(&r, "record")
        .as_str()
        .ok_or(SdkError::Internal)?
        .to_owned())
}

fn open<T: serde::de::DeserializeOwned>(
    h: &scaas_ua::wallet::ZetherPoolSpend,
    sealed: &str,
) -> Result<T, SdkError> {
    let r = on_spend(
        h,
        "poolOpenRecord",
        &json!({"recordType": LINE_RECORD, "uaScope": false, "record": sealed}),
    )?;
    let plain = crate::text::unhex(fld(&r, "plaintext").as_str().ok_or(SdkError::Internal)?)?;
    serde_json::from_slice(&plain).map_err(|_| SdkError::VaultFormat)
}

fn amount(v: &Value) -> ZetherAnonAmount {
    let n = |x: &Value| x.as_u64().map(|a| a.to_string()).unwrap_or_default();
    match v {
        Value::String(s) if s == "aboveBound" => ZetherAnonAmount::AboveBound,
        Value::Object(o) if o.contains_key("value") => ZetherAnonAmount::Value {
            amount: n(o.get("value").unwrap_or(&Value::Null)),
        },
        Value::Object(o) if o.contains_key("unverified") => ZetherAnonAmount::Unverified {
            amount: n(o.get("unverified").unwrap_or(&Value::Null)),
        },
        _ => ZetherAnonAmount::Unknown,
    }
}

/// A kept line's note under its pool's modes (ZAP-0078's states, the spend tier).
fn note(l: &Line) -> ZetherAnonNote {
    use ZetherAnonNoteState as S;
    let (creator, mode) = (l.creator, l.mode);
    let line = &l.line;
    let received = fld(line, "outcome").get("received").and_then(Value::as_u64);
    let live = fld(line, "end").get("live").and_then(Value::as_u64);
    let (state, exit) = match (&fld(line, "outcome"), &fld(line, "end")) {
        (Value::String(o), _) if o == "outgoing" => (S::Outgoing, None),
        (Value::String(o), _) if o == "unattributed" => (S::Unattributed, None),
        (Value::String(o), _) if o == "undetermined" => (S::Undetermined, None),
        (_, Value::String(e)) if e == "notFollowed" => (S::NotFollowed, None),
        (_, e) if e.get("waiting").is_some() => (S::Waiting, None),
        _ if creator && *fld(line, "passed") == json!(false) => (S::Unpassed, None),
        _ if mode == CHAIN_DERIVED && l.excluded => match (received, creator) {
            (Some(_), false) => (S::LockedForAnotherOwner, Some(ZetherAnonExit::Cooperative)),
            _ => (S::Excluded, Some(ZetherAnonExit::Ragequit)),
        },
        _ if mode == NAMED_ASP => (S::NoVerifiedWitness, Some(ZetherAnonExit::Ragequit)),
        _ if creator && received.is_some() => (S::Revocable, None),
        _ => (S::Spendable, None),
    };
    ZetherAnonNote {
        root: fld(line, "root").as_u64().unwrap_or_default(),
        position: live,
        label: fld(line, "label").as_str().unwrap_or_default().to_owned(),
        value: amount(fld(line, "v")),
        live_value: amount(fld(line, "liveV")),
        state,
        exit,
        kem_version: received,
    }
}

fn hex_of<const N: usize>(s: &str) -> Result<[u8; N], SdkError> {
    crate::text::unhex(s)?
        .try_into()
        .map_err(|_| SdkError::Argument)
}

/// The scope, the chain profile's `chainUid` and the token of a request.
fn scope_of(sdk: &Sdk, r: &ZetherAnonScanRequest) -> Result<(Scope, W, [u8; 20]), SdkError> {
    let (profile, _, _) = crate::op::evm(sdk, &r.chain)?;
    let chain_uid: W = hex_of(&profile.chain_uid)?;
    let token = crate::op::addr20(&r.token.to_ascii_lowercase())?;
    let ua: W = hex_of(&r.ua)?;
    Ok((
        Scope::Pool {
            chain_uid,
            ua,
            token,
        },
        ua,
        token,
    ))
}

/// The delivery records of `p` as tried, digested after `prev` (ARCH-POS-0031: each record's ordinal, leaf index and
/// pointed-to bytes, bound to the block they were read at).
fn evidence(prev: Option<&String>, p: &Pages) -> String {
    let mut b = prev.map(|s| s.as_bytes().to_vec()).unwrap_or_default();
    b.extend_from_slice(&p.hash);
    for (i, (at, code)) in p.deliveries.iter().enumerate() {
        b.extend_from_slice(&(p.from.delivery + i as u64).to_be_bytes());
        b.extend_from_slice(&at.to_be_bytes());
        b.extend_from_slice(&scaas_ua::keccak256(code));
    }
    crate::text::hex(&scaas_ua::keccak256(&b))
}

/// Every kept line of `scope`, by its root.
async fn lines(
    sdk: &Sdk,
    seed: &str,
    scope: &Scope,
    h: &scaas_ua::wallet::ZetherPoolSpend,
) -> Result<BTreeMap<u64, (Name, Line)>, SdkError> {
    let mut out = BTreeMap::new();
    for n in names(sdk, seed, scope).await? {
        if let Name::Record { kind, key } = &n {
            let Some(root) = key.strip_prefix("line-").and_then(|r| r.parse().ok()) else {
                continue;
            };
            if *kind != LINE_RECORD {
                continue;
            }
            if let Some(sealed) = get(sdk, seed, scope, &n).await? {
                out.insert(root, (n.clone(), open(h, &sealed)?));
            }
        }
    }
    Ok(out)
}

/// Every kept credit of `scope`, by its nullifier.
async fn credits(
    sdk: &Sdk,
    seed: &str,
    scope: &Scope,
    h: &scaas_ua::wallet::ZetherPoolSpend,
) -> Result<BTreeMap<String, ZetherAnonCredit>, SdkError> {
    let mut out = BTreeMap::new();
    for n in names(sdk, seed, scope).await? {
        if matches!(&n, Name::Record { kind, key } if *kind == LINE_RECORD && key.starts_with(CREDIT))
        {
            if let Some(sealed) = get(sdk, seed, scope, &n).await? {
                let c: ZetherAnonCredit = open(h, &sealed)?;
                out.insert(c.nf.clone(), c);
            }
        }
    }
    Ok(out)
}

fn words_json(w: &Words) -> Value {
    let x = crate::text::hex;
    w.iter()
        .map(|(s, v)| json!({"slot": x(s), "word": x(v)}))
        .collect()
}

/// The most own transfers a label's counter is looked for under.
// ponytail: a search from 0 (one keccak each); ZAP-0010's stored `sendCounter` replaces it once the contract has it
const COUNTER_MAX: u64 = 1 << 20;

/// Credits' words requests, each with its spend's position in the pages.
type Credits = Vec<(usize, Value)>;

/// The words requests (zether-prover `state`) of `ua`'s own transfers to the sink, one per own hidden deposit of the
/// pages with its leaf index (ZAP-0053 (1)), and of the credits whose public receiver key is `y`, with their spend's
/// position in the pages (ZAP-0053 (3)). A deposit record naming `ua` under a label of no counter is the node's fault.
fn account_words(
    r: &ZetherAnonScanRequest,
    chain_id: u64,
    chain_uid: &W,
    token: &[u8; 20],
    ua: &W,
    y: &[u8],
    p: &Pages,
) -> Result<(Vec<(u64, Value)>, Credits), SdkError> {
    let x = |b: &[u8]| crate::text::hex(b);
    let location = || {
        let mut v = json!({"family": "evm", "chainId": chain_id, "chainUid": x(chain_uid), "token": x(token),
            "block": p.block, "psid": x(&p.psid), "ua": x(ua)});
        for (k, b) in [("tableBits", r.table_bits), ("boundBits", r.bound_bits)] {
            if let Some(b) = b {
                super::set(&mut v, k, json!(b))?;
            }
        }
        Ok::<_, SdkError>(v)
    };
    let mut own: BTreeMap<W, (u64, &TransferWords)> = p
        .deposits
        .iter()
        .filter(|d| d.source == HIDDEN && d.depositor == *ua)
        .filter_map(|d| Some((d.label, (d.leaf_index, d.transfer.as_ref()?))))
        .collect();
    let mut transfers = vec![];
    for n in 0..COUNTER_MAX {
        if own.is_empty() {
            break;
        }
        let label = zether_prover::pool::label(chain_uid, token, ua, DepositSource::Hidden, n);
        let Some((leaf, t)) = own.remove(&label) else {
            continue;
        };
        let mut v = location()?;
        for (k, f) in [
            ("fromUA", json!(x(ua))),
            ("sendCounter", json!(n)),
            ("entryWords", words_json(&t.entry)),
            ("entryPtr", json!(x(&t.ptr))),
            ("modes", json!(x(&p.zether_modes))),
            ("entryAuditorEpoch", json!(x(&t.epoch))),
            ("auditorKeyWords", words_json(&t.key)),
        ] {
            super::set(&mut v, k, f)?;
        }
        if let Some((code, memo)) = &t.blob {
            let blob = json!({"address": x(&t.ptr[12..]), "code": x(code)});
            super::set(&mut v, "blob", blob)?;
            super::set(&mut v, "memoWords", words_json(memo))?;
        }
        transfers.push((leaf, v));
    }
    if !own.is_empty() {
        return Err(node_fault());
    }
    let mut credits = vec![];
    for (i, s) in p.spends.iter().enumerate() {
        let Some(c) = s.credit.as_ref().filter(|c| c.leads_with(y)) else {
            continue;
        };
        let mut v = location()?;
        let words: Words = std::iter::once(c.head).chain(c.record.clone()).collect();
        super::set(&mut v, "nf", json!(x(&s.nf)))?;
        super::set(&mut v, "creditWords", words_json(&words))?;
        if let Some(code) = &c.blob {
            let blob = json!({"address": x(&c.head.1[12..]), "code": x(code)});
            super::set(&mut v, "blob", blob)?;
        }
        credits.push((i, v));
    }
    Ok((transfers, credits))
}

/// The scan of `r` with the verified payment KEM versions `versions` (ZAP-0056): the final pages from the newest
/// checkpoint (from 0 when its block is no longer canonical), recovered over the box, the lines merged, committed with
/// the next checkpoint and its coverage; the notes as of that block.
pub(crate) async fn scan(
    sdk: &Sdk,
    r: &ZetherAnonScanRequest,
    versions: &[u64],
) -> Result<ZetherAnonNotes, SdkError> {
    let (scope, ua, token) = scope_of(sdk, r)?;
    let Scope::Pool { chain_uid, .. } = scope else {
        return Err(SdkError::Internal);
    };
    let (set, h) = spend(sdk, &r.seed, ua, chain_uid, token)?;
    let key = r
        .account
        .map(|a| set.wallet.zether_key(super::COIN_EVM, a, USE_CONF))
        .transpose()?;
    if key.as_ref().is_some_and(|k| k.ua() != ua) {
        return Err(SdkError::Argument);
    }
    let (ckpts, base) = checkpoints(sdk, &r.seed, &scope, SPEND).await?;
    let newest = ckpts
        .last()
        .filter(|c| c.account || key.is_none())
        .map(Checkpoint::mark)
        .transpose()?;
    let p = final_scan(sdk, &r.chain, &r.token, &ua, newest.as_slice()).await?;
    let resumed = p.resumed.is_some();
    let mut held = lines(sdk, &r.seed, &scope, &h).await?;
    let all = names(sdk, &r.seed, &scope).await?;
    let mut entries = vec![];
    for n in all.iter().filter(|n| matches!(n, Name::Entry { .. })) {
        if let Some(e) = get(sdk, &r.seed, &scope, n).await? {
            entries.push((n.clone(), e));
        }
    }
    let mut paid = credits(sdk, &r.seed, &scope, &h).await?;
    let credit_name = |nf: &str| Name::Record {
        kind: LINE_RECORD,
        key: format!("{CREDIT}{nf}"),
    };
    let mut removed: Vec<Name> = vec![];
    if !resumed {
        removed.extend(paid.keys().map(|nf| credit_name(nf)));
        paid.clear();
        // read from 0: every line is rebuilt from the pages (ZAP-0056: what was read past a discarded checkpoint goes)
        removed.extend(held.values().map(|(n, _)| n.clone()));
        held.clear();
    }
    let (transfers, received) = match &key {
        Some(k) => {
            let (_, chain_id, _) = crate::op::evm(sdk, &r.chain)?;
            account_words(r, chain_id, &chain_uid, &token, &ua, &k.y(), &p)?
        }
        None => (vec![], vec![]),
    };
    let got = recover(
        &h,
        key.as_ref(),
        &p,
        &Ctx {
            group: false,
            versions,
            transfers: &transfers,
            credits: &received,
        },
        &entries,
    )?;
    // the labels' `excluded` flags as this read holds them
    let flags: BTreeMap<String, bool> = p
        .assoc
        .iter()
        .flat_map(|a| a.deposits.iter())
        .map(|d| (crate::text::hex(&d.label), d.excluded))
        .collect();
    let mut staged: Vec<(Name, String)> = vec![];
    for c in &got.credits {
        let c = ZetherAnonCredit {
            nf: fld(c, "nf").as_str().ok_or(SdkError::Internal)?.to_owned(),
            amount: amount(fld(c, "w")),
        };
        staged.push((credit_name(&c.nf), seal(&h, &c)?));
        paid.insert(c.nf.clone(), c);
    }
    let mut changed: BTreeMap<u64, Line> = BTreeMap::new();
    for (root, l) in got.lines {
        let mut line = match held.get(&root) {
            Some((_, was)) => {
                let mut x = was.clone();
                let more = fld(&l, "spends").as_array().cloned().unwrap_or_default();
                if let Some(s) = x.line.get_mut("spends").and_then(Value::as_array_mut) {
                    s.extend(more);
                }
                for k in ["end", "liveV"] {
                    super::set(&mut x.line, k, fld(&l, k).clone())?;
                }
                x
            }
            None => Line {
                line: l,
                excluded: false,
                creator: p.creator,
                mode: p.mode,
            },
        };
        if let Some(f) = fld(&line.line, "label").as_str().and_then(|s| flags.get(s)) {
            line.excluded = *f;
        }
        changed.insert(root, line);
    }
    // a held line whose label this read reread (an exclusion behind the cursor, ZAP-0056)
    for (root, (_, l)) in &held {
        if changed.contains_key(root) {
            continue;
        }
        if let Some(f) = fld(&l.line, "label").as_str().and_then(|s| flags.get(s)) {
            if *f != l.excluded {
                let mut x = l.clone();
                x.excluded = *f;
                changed.insert(*root, x);
            }
        }
    }
    for (root, l) in &changed {
        staged.push((line_name(*root), seal(&h, l)?));
        held.insert(*root, (line_name(*root), l.clone()));
    }
    let before: BTreeMap<&Name, &String> = entries.iter().map(|(n, e)| (n, e)).collect();
    let after: BTreeMap<&Name, &String> = got.kept.iter().map(|(n, e)| (n, e)).collect();
    staged.extend(
        got.kept
            .iter()
            .filter(|(n, e)| before.get(n) != Some(&e))
            .cloned(),
    );
    removed.extend(
        entries
            .iter()
            .filter(|(n, _)| !after.contains_key(n))
            .map(|(n, _)| n.clone()),
    );
    // removed lines rebuilt by this read are staged again, not removed
    removed.retain(|n| !staged.iter().any(|(s, _)| s == n));
    let prev = ckpts.last().filter(|_| resumed);
    let (mut coverage, mut ev) = prev
        .map(|c| (c.coverage.clone(), c.evidence.clone()))
        .unwrap_or_default();
    for v in versions {
        let key = format!("1:{v}");
        let e = evidence(ev.get(&key), &p);
        coverage.insert(key.clone(), p.delivery_count);
        ev.insert(key, e);
    }
    let mark = super::pool_read::Mark {
        number: p.block,
        hash: p.hash,
        cursor: p.cursor(),
    };
    commit(
        sdk,
        &r.seed,
        &scope,
        Commit {
            tier: SPEND,
            base,
            keep: if resumed { ckpts.len() } else { 0 },
            staged: &staged,
            removed: &removed,
            next: Checkpoint {
                account: key.is_some(),
                ..Checkpoint::of(&mark, coverage, ev)
            },
        },
    )
    .await?;
    Ok(ZetherAnonNotes {
        block: Some(p.block),
        notes: held.values().map(|(_, l)| note(l)).collect(),
        credits: paid.into_values().collect(),
    })
}

/// The notes of `r` as its last scan kept them (ZAP-0078: nothing read, nothing sent).
pub(crate) async fn notes(
    sdk: &Sdk,
    r: &ZetherAnonScanRequest,
) -> Result<ZetherAnonNotes, SdkError> {
    let (scope, ua, token) = scope_of(sdk, r)?;
    let Scope::Pool { chain_uid, .. } = scope else {
        return Err(SdkError::Internal);
    };
    let (_set, h) = spend(sdk, &r.seed, ua, chain_uid, token)?;
    let (ckpts, _) = checkpoints(sdk, &r.seed, &scope, SPEND).await?;
    Ok(ZetherAnonNotes {
        block: ckpts.last().map(|c| c.number),
        notes: lines(sdk, &r.seed, &scope, &h)
            .await?
            .values()
            .map(|(_, l)| note(l))
            .collect(),
        credits: credits(sdk, &r.seed, &scope, &h)
            .await?
            .into_values()
            .collect(),
    })
}

// ponytail: the versions scanned are version 1 alone (the registration's, ZAP-0054's first receive); the UA's other
// verified versions join when the registry's own-UA read is built (the `UAStore` payment KEM rows are not in the
// layout pin yet; Tasks 11 and 12)
const VERSIONS: [u64; 1] = [1];

impl super::Confidential {
    /// Scans the pool of `req.token` for `req.ua` on its spend handle at the chain profile's final block (ZAP-0077's
    /// scanning row, ZAP-0056): the notes and their states (ZAP-0078). `WalletLocked`, `ChainUnknown`,
    /// `ChainProfileMismatch`, `TokenUncatalogued`, a read's failure; the store's errors by name, nothing committed.
    pub async fn zether_anon_scan(
        &self,
        req: ZetherAnonScanRequest,
    ) -> Result<ZetherAnonNotes, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { scan(&sdk, &req, &VERSIONS).await })
            .await
    }

    /// The notes and their states as the last scan kept them (ZAP-0078); reads nothing.
    pub async fn zether_anon_notes(
        &self,
        req: ZetherAnonScanRequest,
    ) -> Result<ZetherAnonNotes, SdkError> {
        let sdk = self.sdk.clone();
        self.sdk.spawn(async move { notes(&sdk, &req).await }).await
    }
}

#[cfg(test)]
#[path = "pool_notes_tests.rs"]
mod tests;
