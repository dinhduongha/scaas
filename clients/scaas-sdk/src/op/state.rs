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
    /// row's bytes carry, once [`super::submit`]'s attach ran. A row holding it without `attached` is never sent. An `at-request` one's
    /// `request` names its `commitment`, and `asked` holds what was asked of whom (PQP-0105)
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
    /// of a payment that may be built again ([`super::rebuild`]); absent from every other row
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<super::rebuild::Attempt>,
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

    /// The attempts of one payment this row is one of ([`super::rebuild`]).
    #[cfg(any(feature = "pqz", feature = "zether"))]
    pub(crate) fn group(&self) -> Option<&str> {
        self.attempt.as_ref().map(|a| a.group.as_str())
    }

    /// Pending (S3 §3): an `OFFCHAIN` debit written ahead with no verdict attached; no signed byte has left the SDK. Never one whose
    /// verdict request is authenticated: it is Committed from its write on (OPL-0005 (b)).
    pub(crate) fn pending(&self) -> bool {
        self.state == "signed"
            && !self.at_request()
            && self
                .verdict
                .as_ref()
                .is_some_and(|v| v.get("attached").is_none())
    }

    /// Whether its verdict request carries its own signature, so that a verifier or a store may land it (`commitment` `at-request`).
    pub(crate) fn at_request(&self) -> bool {
        self.verdict.as_ref().is_some_and(at_request)
    }

    /// The `target` its lane is read with ([`lane_target`]).
    pub(crate) fn lane_target(&self) -> Option<String> {
        let t = self.message.get("target").and_then(Value::as_str);
        let from = crate::text::unhex(&self.from).unwrap_or_default();
        lane_target(&self.kind, &from, t.map(str::to_ascii_lowercase))
    }

    /// Whether `self` and `o` are on one lane and nonce (OPL-0005): what the nonce view is read with, the chain, the contract,
    /// `from`, `batch` and, where the view takes one, `target`. A row without a lane is on none.
    fn same_nonce(&self, o: &Row) -> bool {
        !self.from.is_empty()
            && self.chain == o.chain
            && self.contract.eq_ignore_ascii_case(&o.contract)
            && self.from.eq_ignore_ascii_case(&o.from)
            && self.batch == o.batch
            && self.nonce == o.nonce
            && self.lane_target() == o.lane_target()
    }

    /// Whether `now` is still at the point this copy was read at: its state, its attached verdict, its payer transaction.
    fn unmoved(&self, now: &Row) -> bool {
        (&self.state, &self.verdict, &self.raw) == (&now.state, &now.verdict, &now.raw)
    }
}

/// `target` where the nonce view takes one (CTR-GOV-0033): a router's operation of a derived id. Another struct's `target` (a
/// `UARelayFee`'s names the call it pays for) is no part of its lane.
pub(crate) fn lane_target<T>(kind: &str, from: &[u8], target: Option<T>) -> Option<T> {
    let derived = from.len() == 32 && from.get(..12).is_some_and(|h| h.iter().any(|b| *b != 0));
    target.filter(|_| kind == "gov_router" && derived)
}

/// [`Row::at_request`] of a row's `verdict`.
pub(crate) fn at_request(verdict: &Value) -> bool {
    let c = verdict.pointer("/request/commitment");
    c.and_then(Value::as_str) == Some("at-request")
}

/// What became of a write over a row read earlier ([`put_held`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Held {
    Written,
    /// another call moved the row on meanwhile: nothing written, its copy stands
    Moved,
    Gone,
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
#[cfg(any(feature = "pqz", feature = "zether"))]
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

/// `f` over the rows of the open hidden set `set`: `WalletLocked` once it is locked. The set is held open to the end, since a
/// lock takes the rows under it.
fn in_session<T>(sdk: &Sdk, set: &str, f: impl FnOnce(&mut Vec<Row>) -> T) -> Result<T, SdkError> {
    let open = sdk
        .hidden
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !open.contains_key(set) {
        return Err(SdkError::Ua(scaas_ua::wallet::Error::WalletLocked));
    }
    Ok(f(&mut session(sdk)))
}

/// `f` over the rows `row` is written among: a hidden set's stay in the session, never the item; any other's under the item's
/// lock at the read `rev`. `None`: nothing written.
async fn among<T>(
    sdk: &Sdk,
    row: &Row,
    mut f: impl FnMut(&mut Vec<Row>) -> Option<T>,
) -> Result<Option<T>, SdkError> {
    match &row.hidden {
        Some(set) => in_session(sdk, set, f),
        None => update_if(sdk, |st| f(&mut st.ops)).await,
    }
}

/// Writes `row` (replacing the row of its `op`), under the lock at the read `rev`; the terminal rows past their retention are
/// pruned in the same write, never a non-terminal one (T13b ruling 2).
/// A hidden set's row stays in the session: `WalletLocked` once the set is locked, never the item.
pub(crate) async fn put(sdk: &Sdk, row: &Row) -> Result<(), SdkError> {
    let done = among(sdk, row, |ops| {
        match ops.iter_mut().find(|r| r.op == row.op) {
            Some(r) => *r = row.clone(),
            None => ops.push(row.clone()),
        }
        Some(())
    });
    done.await.map(drop)
}

/// [`put`] of a new operation's row: the Pending rows of its lane and nonce are removed in the same write (OPL-0005 (a)).
/// `beside`: the refused attempts a payment is built again beside. `LaneCommitted`, nothing written: another operation holds its
/// nonce since, or one of these is no longer refused.
pub(crate) async fn put_new(
    sdk: &Sdk,
    row: &Row,
    beside: Option<&[String]>,
) -> Result<(), SdkError> {
    let done = among(sdk, row, |ops| {
        if let Some(beside) = beside {
            let live =
                |r: &&Row| r.op != row.op && !r.terminal() && !r.pending() && r.same_nonce(row);
            let open = |r: &Row| beside.contains(&r.op) && super::rebuild::refused(r);
            if !ops.iter().filter(live).all(open) {
                return None;
            }
        }
        ops.retain(|r| r.op != row.op && !(r.pending() && r.same_nonce(row)));
        ops.push(row.clone());
        Some(())
    });
    done.await?.ok_or(SdkError::LaneCommitted)
}

/// Writes `row` over the row of its `op` if the store holds it where this call read it, `read` (OPL-0005 (a), OPL-0008: a call that
/// held a removed row, or one another call attached or sent meanwhile, neither writes nor sends it).
pub(crate) async fn put_held(sdk: &Sdk, row: &Row, read: &Row) -> Result<Held, SdkError> {
    let mut gone = true;
    let done = among(sdk, row, |ops| {
        let now = ops.iter_mut().find(|r| r.op == row.op);
        gone = now.is_none();
        *now.filter(|now| read.unmoved(now))? = row.clone();
        Some(())
    });
    Ok(match done.await? {
        Some(()) => Held::Written,
        None if gone => Held::Gone,
        None => Held::Moved,
    })
}

/// Whether the store holds the row of `read` where it was read: [`put_held`]'s condition, before a payer nonce is taken for it.
pub(crate) async fn holds(sdk: &Sdk, read: &Row) -> Result<bool, SdkError> {
    let now = rows(sdk).await?;
    Ok(now.iter().any(|r| r.op == read.op && read.unmoved(r)))
}

/// Removes the row of `op` if it is Pending now (core-l0 G-1: [`super::Op::drop_unsent`]); whether it was.
pub(crate) async fn drop_pending(sdk: &Sdk, op: &str) -> Result<bool, SdkError> {
    let done = update_if(sdk, |st| {
        let at = st.ops.iter().position(|r| r.op == op && r.pending())?;
        st.ops.remove(at);
        Some(())
    });
    Ok(done.await?.is_some())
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
#[cfg(any(feature = "pqz", feature = "zether"))]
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

/// Keeps `read` for the taxed payment `payment`. Past [`TAX_MAX`] one that no kept row was built from gives way first (the
/// others' salts say that their payment is paid or on its way), then one whose operations have all ended; one that may still land
/// is never forgotten, or its next build would be a second payment.
#[cfg(any(feature = "pqz", feature = "zether"))]
pub(crate) async fn keep_tax(sdk: &Sdk, payment: &str, read: &Value) -> Result<(), SdkError> {
    update(sdk, |st| {
        let salt = |r: &Row| Some(r.message.get("args")?.get("salt")?.to_string());
        let salts = |live: bool| -> Vec<String> {
            let of = st.ops.iter().filter(|r| !live || !r.terminal());
            of.filter_map(salt).collect()
        };
        let (all, live) = (salts(false), salts(true));
        while st.tax.len() >= TAX_MAX && !st.tax.contains_key(payment) {
            let free = |of: &[String]| {
                let mut kept = st.tax.iter().map(|(k, v)| (k, v.to_string()));
                kept.find(|(_, v)| !of.iter().any(|s| v.contains(s.as_str())))
                    .map(|(k, _)| k.clone())
            };
            let Some(k) = free(&all).or_else(|| free(&live)) else {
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
    let all = |st: &mut State| {
        f(st);
        Some(())
    };
    update_if(sdk, all).await.map(drop)
}

/// [`update`] by an `f` that answers `None` where nothing is to be written.
async fn update_if<T>(
    sdk: &Sdk,
    mut f: impl FnMut(&mut State) -> Option<T>,
) -> Result<Option<T>, SdkError> {
    for _ in 0..TRIES {
        let _lock = sdk.store.lock(STATE.into()).await.map_err(io)?;
        let (rev, mut st) = load(sdk).await?;
        let Some(out) = f(&mut st) else {
            return Ok(None);
        };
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
                return Ok(Some(out));
            }
            Err(e) => return Err(io(e)),
        }
    }
    Err(SdkError::StoreConflict)
}
