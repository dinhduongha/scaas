// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `sdk.state`'s operation rows (spec §13.4): public data only, `{"rev": N, "ops": [row …]}`, each change a read-modify-write
//! under the store's lock at the read `rev` (`StoreConflict` after three tries), as the keystore's (§6.3); beside them the watch's
//! history cursors (spec §8.4: the last block read per watched `(chain, account, token)`; never for a hidden set).
// without `evm` only the families' rows are written: the watch's cursors and the split registration's proofs are EVM's
#![cfg_attr(not(feature = "evm"), allow(dead_code))]
use crate::vault::{io, StoreError, StorePolicy};
use crate::{Sdk, SdkError};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const STATE: &str = "sdk.state";
/// The item's size contract (spec §6.9).
const STATE_MAX: usize = 16 << 20;
const TRIES: usize = 3;

/// The longest refusal text kept on a row.
pub(crate) const REFUSAL_MAX: usize = 512;

/// One operation as written ahead (spec §13.4). `state`: `signed`, `sent`, or the terminal `landed` / `consumed` / `expired`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Row {
    pub op: String,
    pub chain: String,
    /// the contract function (`mtxCancelNonce`, …) and the signed struct
    pub entry: String,
    #[serde(rename = "struct")]
    pub name: String,
    pub kind: String,
    pub contract: String,
    /// the subject id (`bytes32`, or the account's address), the lane, its nonce: the nonce view's arguments
    pub from: String,
    pub batch: String,
    pub nonce: String,
    pub valid_until: u64,
    pub digest: String,
    /// the named-entry job `op` (gateway) or `null`
    pub op_json: Value,
    pub calldata: String,
    /// the signed transaction of a self-relay (hex) and its id
    pub raw: Option<String>,
    pub tx_id: Option<String>,
    pub tx_nonce: Option<u64>,
    /// `gateway` or `self`
    pub path: String,
    pub payer: Option<String>,
    /// the first block a log of the operation may be in: the chain profile's final block when it was signed (P2-5: never the
    /// head, which an endpoint ahead on a fork may name)
    pub from_block: u64,
    pub state: String,
    /// the last `InFlight` detail's name
    pub detail: String,
    /// the terminal fact of `landed`
    pub landed: Option<(u64, String)>,
    /// the signed `relayer` is bound (mode bit 0): only that relayer may send it
    pub relayer_bound: bool,
    /// an operation that came with a user profile import and was followed (review B-2): kept by [`super::Op::follow_imported`],
    /// absent from every other row
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub imported: bool,
    /// a self-relay's confirmed gas limit: the signed calldata's simulation above it is `SimRefused`
    #[serde(default)]
    pub gas_limit: Option<u64>,
    /// the signer's kind and the unsigned calldata's length at `submit`: a gateway operation's self-relay `resend` recomputes
    /// its gas from the stored signed calldata with them (owner 2026-11-19, Q5)
    #[serde(default)]
    pub signer_kind: Option<u16>,
    #[serde(default)]
    pub unsigned_len: Option<u64>,
    /// a `bls12381-multi` group signer's member count (bls-multi plan Task 17): the `members` count its `resend` quotes with
    #[serde(default)]
    pub members: Option<u64>,
    /// when the row became terminal, on the SDK's clock (unix seconds): kept `Limits::state_retention_secs` after it
    #[serde(default)]
    pub ended_at: Option<u64>,
    /// the signed message, canonical (public: the calldata holds it): a retry is the same message but its `validUntil`
    #[serde(default)]
    pub message: serde_json::Value,
    /// the prepared operation's unsigned arguments beside the message (public: the calldata holds them): a gateway row's
    /// self-relay `resend` recomputes the operation's own gas figure from them (PR A review, finding 2)
    #[serde(default)]
    pub extra: serde_json::Value,
    /// why a self-relay's simulation refused it (`SimRefused`; the wave-2 fix round's EXTRA (i)): the endpoint's revert text
    /// (the contract's error as the node decodes it, else its data), or the gas it needed above the signed limit; at most
    /// [`REFUSAL_MAX`] characters. `None` on every other row
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<String>,
    /// what a `consumed` or `expired` rests on (review T26 B-14): `majority` or `one-endpoint`; none in a row of an older build
    #[serde(default)]
    pub basis: Option<String>,
    /// an order row's closing fact (plan T17): the contract, the event's signature and the order hash its first topic names
    /// (`UAOrderCancelled`, `OrderCancelled`, `UATradeFilled`); `None`: the executed event of the operation's digest
    #[serde(default)]
    pub fact: Option<(String, String, String)>,
    /// an `OFFCHAIN` PQZ debit written ahead without its verdict (CTR-PQZ-0081, CLI-SDK-0010): `{request, sig, extra, quote}`, the
    /// verdict request, the holder's signatures and the quote of the row's path, kept for the row's life (core-l0 E-1: a
    /// verdict expired or of a past epoch is asked again with no new holder signature); `attached`, the checked verdict the
    /// row's bytes carry, once [`super::submit`]'s attach ran. A row holding it without `attached` is never sent
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Value>,
    /// the one gateway a relayer-bound pool entry is posted to (ZAP-0059), its [`scaas_rpc::Endpoint::source_id`]: a digest
    /// that shows no URL. `None` on every other row
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub door: Option<String>,
    /// what a pool entry prepared by this SDK committed to and what ends it ([`super::pool_door::PoolRow`]); `None` on every
    /// other row
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<super::pool_door::PoolRow>,
    /// the hidden set it is of, by session id (CLI-SDK-0004, ZAP-0078): the row lives in the session alone, never in the
    /// item, announced by no event and listed when the set locks
    #[serde(skip)]
    pub hidden: Option<String>,
}

impl Row {
    /// `landed`, `reverted`, `consumed` or `expired`: a chain fact ended it.
    pub(crate) fn terminal(&self) -> bool {
        matches!(
            self.state.as_str(),
            "landed" | "reverted" | "consumed" | "expired"
        )
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    rev: u64,
    ops: Vec<Row>,
    #[serde(default)]
    cursors: std::collections::BTreeMap<String, u64>,
    /// what a registration keeps until its writes land, by `chainUid:ua`
    #[serde(default)]
    registrations: std::collections::BTreeMap<String, KeptRegistration>,
    /// an item written before `registrations`: its proofs, named by the UA alone, are not used (which chain's each is, is
    /// not said), and not written again
    #[serde(default, rename = "pops", skip_serializing)]
    _pops: std::collections::BTreeMap<String, String>,
    /// a taxed payment's kept build read by the caller's id of the payment (PTX-0043): public data; one that is lost is read
    /// again. Dropped from an import: what a payment is encrypted to comes from this SDK's own reads alone
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    tax: std::collections::BTreeMap<String, Value>,
}

/// A registration's parts that outlive the process that signed them (ZAP-0054 as ruled; merged-tree review M1): never a
/// built transaction.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeptRegistration {
    /// a split's `pqzPop` (`0x` hex) until `storePqzPop` lands: the proof is hedged (fresh randomness each time), so only
    /// these bytes hash to the `pqzPopHash` the registration committed
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pop: Option<String>,
    /// the same of reviewed registrations: every proof signed under and not stored yet, none in another's place, since the
    /// chain may still take any of the registrations
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub proofs: Vec<KeptProof>,
    /// each payment KEM entry's signature (`0x` hex) by family, version 1's, until its record is published
    #[serde(default)]
    pub entries: std::collections::BTreeMap<u8, String>,
}

/// One hedged proof and what it proves (`0x` hex).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeptProof {
    /// `keccak256(pqzKey || kemPk)`: the statement's keys beside the UA (`kemPk` empty: none registered)
    pub keys: String,
    pub proof: String,
}

/// The kept build reads past which those give way whose payment has no operation that may still land.
#[cfg(feature = "zether")]
const TAX_MAX: usize = 64;

/// `bytes` read as this SDK reads the item (an import's `sdk.state`, user-profiles spec §10.1, review C-5): `VaultFormat` for
/// what no operation call could load.
#[cfg(feature = "user-profile")]
pub(crate) fn check(bytes: &[u8]) -> Result<(), SdkError> {
    serde_json::from_slice::<State>(bytes)
        .map(drop)
        .map_err(|_| SdkError::VaultFormat)
}

async fn load(sdk: &Sdk) -> Result<(Option<u64>, State), SdkError> {
    let item = sdk
        .store
        .get(STATE.into(), "the operations".into())
        .await
        .map_err(io)?;
    match item {
        None => Ok((None, State::default())),
        Some(i) => Ok((
            Some(i.rev),
            serde_json::from_slice(&i.bytes).map_err(|_| SdkError::VaultFormat)?,
        )),
    }
}

/// Every row: the item's, then those of the open hidden sets.
pub(crate) async fn rows(sdk: &Sdk) -> Result<Vec<Row>, SdkError> {
    let mut all = load(sdk).await?.1.ops;
    all.extend(session(sdk).iter().cloned());
    Ok(all)
}

fn session(sdk: &Sdk) -> std::sync::MutexGuard<'_, Vec<Row>> {
    sdk.session_ops
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Takes the rows of the hidden set `set` out of the session at its lock: the ids of those a chain fact has not ended. The
/// caller holds `Sdk::hidden`, so no [`put`] comes between.
pub(crate) fn abandon(sdk: &Sdk, set: &str) -> Vec<String> {
    let mut all = session(sdk);
    let gone = all.extract_if(.., |r| r.hidden.as_deref() == Some(set));
    gone.filter(|r| !r.terminal()).map(|r| r.op).collect()
}

/// Announces the state of `row`'s operation; nothing of a hidden set's.
pub(crate) fn announce(sdk: &Sdk, row: &Row, state: crate::events::OpState) {
    if row.hidden.is_none() {
        let op = row.op.clone();
        sdk.emit(crate::events::Event::OpState { op, state });
    }
}

/// The row of operation `op` (`Argument`: none).
pub(crate) async fn row(sdk: &Sdk, op: &str) -> Result<Row, SdkError> {
    rows(sdk)
        .await?
        .into_iter()
        .find(|r| r.op == op)
        .ok_or(SdkError::Argument)
}

/// Writes `row` (replacing the row of its `op`), under the lock at the read `rev`; the terminal rows past their retention are
/// pruned in the same write, never a non-terminal one (T13b ruling 2).
/// A hidden set's row stays in the session: `WalletLocked` once the set is locked, never the item.
pub(crate) async fn put(sdk: &Sdk, row: &Row) -> Result<(), SdkError> {
    if let Some(set) = &row.hidden {
        // held to the end: a lock takes the rows under it
        let open = sdk
            .hidden
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !open.contains_key(set) {
            return Err(SdkError::Ua(scaas_ua::wallet::Error::WalletLocked));
        }
        let mut all = session(sdk);
        match all.iter_mut().find(|r| r.op == row.op) {
            Some(r) => *r = row.clone(),
            None => all.push(row.clone()),
        }
        return Ok(());
    }
    update(sdk, |st| match st.ops.iter_mut().find(|r| r.op == row.op) {
        Some(r) => *r = row.clone(),
        None => st.ops.push(row.clone()),
    })
    .await
}

/// Removes the row of `op` (core-l0 G-1: [`super::Op::drop_unsent`] of a row whose signed bytes never left the SDK).
pub(crate) async fn remove(sdk: &Sdk, op: &str) -> Result<(), SdkError> {
    update(sdk, |st| st.ops.retain(|r| r.op != op)).await
}

/// The watch's cursor `key` (the last block read), if written.
pub(crate) async fn cursor(sdk: &Sdk, key: &str) -> Result<Option<u64>, SdkError> {
    Ok(load(sdk).await?.1.cursors.get(key).copied())
}

/// Writes the watch's cursor `key`.
pub(crate) async fn put_cursor(sdk: &Sdk, key: &str, block: u64) -> Result<(), SdkError> {
    update(sdk, |st| {
        st.cursors.insert(key.to_owned(), block);
    })
    .await
}

/// What is kept of the registration `key` (`chainUid:ua`).
pub(crate) async fn kept_registration(sdk: &Sdk, key: &str) -> Result<KeptRegistration, SdkError> {
    let st = load(sdk).await?.1;
    Ok(st.registrations.get(key).cloned().unwrap_or_default())
}

/// Changes what is kept of the registration `key`; nothing left of it, its row goes.
pub(crate) async fn keep_registration(
    sdk: &Sdk,
    key: &str,
    f: impl Fn(&mut KeptRegistration),
) -> Result<(), SdkError> {
    update(sdk, |st| {
        let mut r = st.registrations.remove(key).unwrap_or_default();
        f(&mut r);
        if r != KeptRegistration::default() {
            st.registrations.insert(key.to_owned(), r);
        }
    })
    .await
}

/// The kept build read of the taxed payment `payment`, if any.
#[cfg(feature = "zether")]
pub(crate) async fn kept_tax(sdk: &Sdk, payment: &str) -> Result<Option<Value>, SdkError> {
    Ok(load(sdk).await?.1.tax.get(payment).cloned())
}

/// Every kept build read, by its payment.
#[cfg(feature = "zether")]
pub(crate) async fn kept_taxes(
    sdk: &Sdk,
) -> Result<std::collections::BTreeMap<String, Value>, SdkError> {
    Ok(load(sdk).await?.1.tax)
}

/// Keeps `read` for the taxed payment `payment`. Past [`TAX_MAX`] the payments with no live operation give way first; one that
/// may still land is never forgotten, or its next build would be a second payment.
#[cfg(feature = "zether")]
pub(crate) async fn keep_tax(sdk: &Sdk, payment: &str, read: &Value) -> Result<(), SdkError> {
    update(sdk, |st| {
        let salt = |r: &Row| Some(r.message.get("args")?.get("salt")?.to_string());
        let live: Vec<String> = st
            .ops
            .iter()
            .filter(|r| !r.terminal())
            .filter_map(salt)
            .collect();
        while st.tax.len() >= TAX_MAX && !st.tax.contains_key(payment) {
            let ended = st.tax.iter().find(|(_, v)| {
                let v = v.to_string();
                !live.iter().any(|s| v.contains(s.as_str()))
            });
            let Some(k) = ended.map(|(k, _)| k.clone()) else {
                break;
            };
            st.tax.remove(&k);
        }
        st.tax.insert(payment.to_owned(), read.clone());
    })
    .await
}

/// The item's `rev` (0: none written): R17's cheap read.
pub(crate) async fn rev(sdk: &Sdk) -> Result<u64, SdkError> {
    Ok(load(sdk).await?.0.unwrap_or(0))
}

/// One read-modify-write of the state under the lock at the read `rev`; the SDK notes the `rev` it wrote, so its own write is
/// no `StateChanged`.
async fn update(sdk: &Sdk, f: impl Fn(&mut State)) -> Result<(), SdkError> {
    for _ in 0..TRIES {
        let _lock = sdk.store.lock(STATE.into()).await.map_err(io)?;
        let (rev, mut st) = load(sdk).await?;
        f(&mut st);
        let (now, keep) = (sdk.now(), sdk.limits.state_retention_secs);
        st.ops
            .retain(|r| !r.terminal() || r.ended_at.is_none_or(|e| e.saturating_add(keep) > now));
        st.rev = st.rev.checked_add(1).ok_or(SdkError::Argument)?;
        let bytes = serde_json::to_vec(&st).map_err(|_| SdkError::Internal)?;
        if bytes.len() > STATE_MAX {
            return Err(SdkError::VaultIo);
        }
        match sdk
            .store
            .put_if(STATE.into(), rev, bytes, StorePolicy::default())
            .await
        {
            Err(StoreError::Conflict) => continue,
            Ok(()) => {
                // the watch's own write is no `StateChanged` (EVM's poll; a build without `evm` polls nothing)
                #[cfg(feature = "evm")]
                sdk.note_state_rev(rev, st.rev);
                return Ok(());
            }
            r => return r.map_err(io),
        }
    }
    Err(SdkError::StoreConflict)
}
