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
    /// the gateways a pool entry was posted to, each by its source id, written before the post: a gateway not among them never
    /// got the job and is told nothing of it (ZPX §6.1)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub posted: Vec<String>,
    /// what a pool entry prepared by this SDK committed to and what ends it ([`super::row::PoolRow`]); `None` on every
    /// other row
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<super::row::PoolRow>,
    /// the same of a PQZ pool's entry
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqz_pool: Option<super::row::pqz::PoolRow>,
    /// of a payment that may be built again ([`super::rebuild`]); absent from every other row
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt: Option<super::row::Attempt>,
    /// of a taxed payment: its name ([`Paying::name`]), one for every try of it on either route; absent from every other row
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payment: Option<String>,
    /// of a Zether taxed payment: the block of the build read it was made from ([`Paying::read_at`])
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_at: Option<u64>,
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

    /// `landed`, or past its last chance to: its nonce spent by another, or its deadline read past by the time of a block.
    /// `None`: undecided, a reverted one too. From the pool a record on chain shows that another call spent the note, which says
    /// that this one never lands: it binds nothing, as an expired one.
    fn end(&self) -> Option<End> {
        match self.state.as_str() {
            "landed" => Some(End::Landed),
            "consumed" if self.spends_note() => Some(End::Expired),
            "consumed" => Some(End::Consumed),
            "expired" => Some(End::Expired),
            _ => None,
        }
    }

    /// Whether it is a PQZ pool's entry.
    pub(crate) fn pqz_pooled(&self) -> bool {
        self.pqz_pool.is_some()
    }

    /// Whether a note is what it spends, so that another call that spent it ends this one: a pool's entry, but a PQZ pool's that is on
    /// a nonce.
    fn spends_note(&self) -> bool {
        match &self.pqz_pool {
            Some(p) => p.class.lane().is_none(),
            None => self.pool.is_some(),
        }
    }

    /// Whether the chain may still take it, as far as the row says: a reverted transaction spent nothing, and whoever has its
    /// bytes may send them again.
    pub(crate) fn may_land(&self) -> bool {
        !self.pending() && self.end().is_none()
    }

    /// Whether it holds its lane's nonce (OPL-0005): past its commitment point, no chain fact ended it. One of a taxed payment that
    /// a revert ended may land yet (OPL-0010).
    pub(crate) fn holds_nonce(&self) -> bool {
        self.may_land() && (self.payment.is_some() || !self.terminal())
    }

    /// Whether this is an operation of the taxed payment `name` that left the SDK, or may have.
    pub(crate) fn pays(&self, name: &str) -> bool {
        self.payment.as_deref() == Some(name) && !self.pending()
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

    /// This stored row written over by `copy`, which may have been read before a post: a gateway that got the job has it, whatever the
    /// copy says.
    fn become_copy(&mut self, copy: &Row) {
        let posted = std::mem::replace(self, copy.clone()).posted;
        let new = posted.into_iter().filter(|s| !copy.posted.contains(s));
        self.posted.extend(new);
    }

    /// Whether its own account's transaction can land no more: refused at its simulation and never sent, final and failed, or
    /// replaced. One that was sent, or may have been, is not known to be gone by what an endpoint or a later simulation said.
    #[cfg(feature = "zether-anon")]
    pub(crate) fn self_relay_over(&self) -> bool {
        match self.detail.as_str() {
            "SimRefused" => self.state == "signed",
            d => d == "TxFinalFailed" || d == "TxReplaced",
        }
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
    /// a taxed payment's kept record by the payment's name (PTX-0043, ZTX-0005); one that is lost is read again. Dropped from an
    /// import: what a payment is encrypted to comes from this SDK's own reads alone
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    tax: std::collections::BTreeMap<String, Value>,
    /// how each taxed payment ended some of whose rows were pruned, by its name (OPL-0010's stub). Kept for good: with its rows
    /// gone nothing else says that a payment was made
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    payments: std::collections::BTreeMap<String, End>,
}

/// How a pruned operation of a taxed payment ended; of several the last of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) enum End {
    /// it spent nothing: its deadline passed, or another call spent its note
    #[serde(rename = "e")]
    Expired,
    /// the nonce of a payment from a balance is spent and its own landing was not seen
    #[serde(rename = "c")]
    Consumed,
    #[serde(rename = "l")]
    Landed,
}

impl State {
    /// Drops the terminal rows ended `keep` seconds before `now`. One of a taxed payment goes only once the chain decided it, and
    /// leaves how it ended; until then a decided one, and one of a PQZ pool, is kept without what only a resend needs (OPL-0010):
    /// its proof is the most of it.
    fn prune(&mut self, now: u64, keep: u64) {
        let large = |r: &&mut Row| r.payment.is_some() || r.pqz_pooled();
        for r in self.ops.iter_mut().filter(large) {
            if r.end().is_some() {
                r.calldata = String::new();
                (r.raw, r.op_json, r.extra) = (None, Value::Null, Value::Null);
                words_only(&mut r.message);
            }
        }
        let payments = &mut self.payments;
        self.ops.retain(|r| {
            let old = r.ended_at.is_some_and(|e| e.saturating_add(keep) <= now);
            if !r.terminal() || !old {
                return true;
            }
            let Some(name) = &r.payment else {
                return false;
            };
            let Some(end) = r.end() else {
                return true;
            };
            let held = payments.entry(name.clone()).or_insert(end);
            *held = end.max(*held);
            false
        });
    }

    /// Gives `v` its place as the kept record `name`: past [`TAX_MAX`] another gives way, first one of no row, then one whose
    /// operations are all decided; never one of an operation that may still land.
    #[cfg(any(feature = "pqz", feature = "zether"))]
    fn keep_tax(&mut self, name: &str, v: &Value) {
        while self.tax.len() >= TAX_MAX && !self.tax.contains_key(name) {
            let ops = &self.ops;
            let free = |any: bool| {
                let held = |k: &str| ops.iter().any(|r| r.pays(k) && (any || r.may_land()));
                self.tax.keys().find(|k| !held(k)).cloned()
            };
            let Some(k) = free(true).or_else(|| free(false)) else {
                break;
            };
            self.tax.remove(&k);
        }
        self.tax.insert(name.to_owned(), v.clone());
    }
}

/// Drops every text of `v` longer than a 32-byte word in hex: its proofs, ciphertexts and envelopes.
fn words_only(v: &mut Value) {
    let long = |v: &Value| v.as_str().is_some_and(|s| s.len() > 66);
    match v {
        Value::Array(a) => {
            a.retain(|v| !long(v));
            a.iter_mut().for_each(words_only);
        }
        Value::Object(o) => {
            o.retain(|_, v| !long(v));
            o.values_mut().for_each(words_only);
        }
        _ => {}
    }
}

/// What the rows and the stub say of a taxed payment: its operations, each with its state, and what the decided ones came to, the
/// pruned ones too. Two of them equal: no operation of the payment was sent, ended or pruned in between.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Past {
    ops: Vec<(String, String)>,
    ended: Option<End>,
}

impl Past {
    fn of(name: &str, rows: &[Row], stub: Option<End>) -> Past {
        let ours = rows.iter().filter(|r| r.pays(name));
        Past {
            ops: ours
                .clone()
                .map(|r| (r.op.clone(), r.state.clone()))
                .collect(),
            ended: ours.filter_map(Row::end).chain(stub).max(),
        }
    }

    #[cfg(any(feature = "pqz", feature = "zether"))]
    pub(crate) fn landed(&self) -> bool {
        self.ended == Some(End::Landed)
    }

    /// This with what the chain has now of its operations `seen`, and whether that ends one that no row says is ended yet, which a
    /// prepare does not write (OPL-0010, 3). The last of all the ends decides, whichever operation was looked at first: a landing
    /// is no spent nonce's because another attempt on that nonce was looked at before it.
    #[cfg(any(feature = "pqz", feature = "zether"))]
    pub(crate) fn with<'a>(
        &self,
        seen: impl Iterator<Item = (&'a Row, &'a super::OpState)>,
    ) -> (Past, bool) {
        let end = |(r, now): (&Row, &super::OpState)| match now {
            _ if !r.may_land() => None,
            super::OpState::Landed { .. } => Some(End::Landed),
            super::OpState::Consumed { .. } if !r.spends_note() => Some(End::Consumed),
            super::OpState::Consumed { .. } | super::OpState::Expired { .. } => Some(End::Expired),
            _ => None,
        };
        let new = seen.filter_map(end).max();
        let all = Past {
            ended: self.ended.max(new),
            ..self.clone()
        };
        (all, new.is_some())
    }

    /// The nonce of an operation of it from a balance is spent and none is seen to have landed.
    #[cfg(any(feature = "pqz", feature = "zether"))]
    pub(crate) fn spent(&self) -> bool {
        self.ended == Some(End::Consumed)
    }
}

/// What `submit` checks and writes in one step with the row of a taxed payment.
#[cfg_attr(not(any(feature = "pqz", feature = "zether")), allow(dead_code))]
pub(crate) struct Paying {
    /// the payment's name: keyed from the seed, so that it says nothing of the caller's id
    pub name: String,
    /// the block of a Zether payment's build read
    pub read_at: Option<u64>,
    /// what its prepare was decided on
    pub seen: Past,
    /// the kept record of a balance's payment, this build in it; `None`: kept elsewhere
    pub record: Option<Value>,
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

/// The kept records past which others give way ([`State::keep_tax`]).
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

/// [`rows`] with the past of the taxed payment `name` in them, of the set `hidden` (none: a main one).
#[cfg(any(feature = "pqz", feature = "zether"))]
pub(crate) async fn rows_and_past(
    sdk: &Sdk,
    name: &str,
    hidden: Option<&str>,
) -> Result<(Vec<Row>, Past), SdkError> {
    let st = load(sdk).await?.1;
    let past = match hidden {
        None => Past::of(name, &st.ops, st.payments.get(name).copied()),
        Some(set) => Past::of(name, &of_set(&session(sdk), set), None),
    };
    let mut all = st.ops;
    all.extend(session(sdk).iter().cloned());
    Ok((all, past))
}

fn of_set(all: &[Row], set: &str) -> Vec<Row> {
    let own = all.iter().filter(|r| r.hidden.as_deref() == Some(set));
    own.cloned().collect()
}

/// What a row of `calldata` bytes and its payment's record take in the item, at most: the calldata stands there as hex and again,
/// field by field, in the message, the arguments and a gateway's form.
#[cfg(any(feature = "pqz", feature = "zether"))]
pub(crate) const fn row_room(calldata: usize) -> usize {
    8 * calldata + 65_536
}

/// `StateFull` where the item has no room for `more` bytes beside what it holds: asked before a proof is made, so that none is
/// made for an operation whose row could not be written.
#[cfg(any(feature = "pqz", feature = "zether"))]
pub(crate) async fn room(sdk: &Sdk, more: usize) -> Result<(), SdkError> {
    let mut st = load(sdk).await?.1;
    st.prune(sdk.now(), sdk.limits.state_retention_secs);
    let held = serde_json::to_vec(&st).map_err(|_| SdkError::Internal)?;
    match held.len().saturating_add(more) > STATE_MAX {
        true => Err(SdkError::StateFull),
        false => Ok(()),
    }
}

/// The item in `store` with `left` bytes of room; `None`: with all of it.
#[cfg(all(test, any(feature = "pqz", feature = "zether-anon")))]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
pub(crate) async fn fill(sdk: &Sdk, store: &crate::vault::MemoryStore, left: Option<usize>) {
    put_cursor(sdk, "x", 1).await.unwrap();
    let mut items = store.items();
    let b = items.get_mut(STATE).unwrap();
    let mut v: Value = serde_json::from_slice(b).unwrap();
    v["cursors"] = serde_json::json!({});
    let len = v.to_string().len();
    if let Some(left) = left {
        v["cursors"] = serde_json::json!({"x".repeat(STATE_MAX - len - left): 1});
    }
    *b = serde_json::to_vec(&v).unwrap();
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
///
/// `row` may be a copy read before a request was made, and a state only goes forward: `false`, nothing written, where the stored
/// row ended since and `row` did not, or landed and `row` says another end; a stored `sent` stays over a `signed` of the same transaction.
pub(crate) async fn put(sdk: &Sdk, row: &Row) -> Result<bool, SdkError> {
    let done = among(sdk, row, |ops| {
        match ops.iter_mut().find(|r| r.op == row.op) {
            Some(r) if r.terminal() && !row.terminal() => return None,
            Some(r) if r.state == "landed" && row.state != "landed" => return None,
            Some(r) => {
                let sent = r.state == "sent" && row.state == "signed" && r.raw == row.raw;
                r.become_copy(row);
                if sent {
                    r.state = "sent".into();
                }
            }
            None => ops.push(row.clone()),
        }
        Some(())
    });
    Ok(done.await?.is_some())
}

/// `row` in the place of the one stored, back in its states too: a test's.
#[cfg(test)]
pub(crate) async fn force(sdk: &Sdk, row: &Row) -> Result<(), SdkError> {
    update(sdk, |st| {
        st.ops.retain(|r| r.op != row.op);
        st.ops.push(row.clone());
    })
    .await
}

/// The stored row of `op` once `is` holds of it: a send goes on after its submit. The bound ends a hang; a slow machine is waited
/// for, and what comes after is never tested against a send that is still on its way. A test's.
#[cfg(all(test, feature = "evm"))]
#[allow(clippy::unwrap_used, clippy::panic)]
pub(crate) async fn when(sdk: &Sdk, op: &str, is: impl Fn(&Row) -> bool) -> Row {
    for _ in 0..3_000 {
        let r = row(sdk, op).await.unwrap();
        if is(&r) {
            return r;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let r = row(sdk, op).await.unwrap();
    panic!("{op} is still {} {} after a minute", r.state, r.detail);
}

/// Notes `why`, a relayer's word, as the last refusal of the operation of `row`, on the row as it is stored now; nothing on one
/// that ended.
#[cfg(feature = "zether")]
pub(crate) async fn refuse(sdk: &Sdk, row: &Row, why: &str) -> Result<(), SdkError> {
    let done = among(sdk, row, |ops| {
        let now = ops.iter_mut().find(|r| r.op == row.op && !r.terminal())?;
        now.refusal = Some(why.chars().take(REFUSAL_MAX).collect());
        Some(())
    });
    done.await.map(drop)
}

/// Whether each live operation among `ops` on the lane and nonce of `row`, `own` not counted, is one of `beside`, refused.
pub(crate) fn alone(ops: &[Row], row: &Row, own: &str, beside: &[String]) -> bool {
    let live = |r: &&Row| r.op != own && r.holds_nonce() && r.same_nonce(row);
    let open = |r: &Row| beside.contains(&r.op) && super::row::refused(r);
    ops.iter().filter(live).all(open)
}

/// [`put`] of a new operation's row: the Pending rows of its lane and nonce are removed in the same write (OPL-0005 (a)), and of a
/// taxed payment those of the payment on any other, so that one of it is sent.
/// `beside`: the refused attempts a payment is built again beside. `LaneCommitted`, nothing written: another operation holds its
/// nonce since, or one of these is no longer refused. `paying`: the taxed payment `row` is a try of, its record written with the
/// row; `PreparedStale`, nothing written: its past is not what the prepare saw.
pub(crate) async fn put_new(
    sdk: &Sdk,
    row: &Row,
    beside: Option<&[String]>,
    paying: Option<&Paying>,
) -> Result<(), SdkError> {
    let mut stale = false;
    let mut add = |ops: &mut Vec<Row>, now: Option<Past>| {
        if now.as_ref() != paying.map(|p| &p.seen) {
            stale = true;
            return None;
        }
        if let Some(beside) = beside {
            if !alone(ops, row, &row.op, beside) {
                return None;
            }
        }
        let same = |r: &Row| r.payment.is_some() && r.payment == row.payment;
        ops.retain(|r| r.op != row.op && !(r.pending() && (r.same_nonce(row) || same(r))));
        ops.push(row.clone());
        Some(())
    };
    let done = match &row.hidden {
        Some(set) => in_session(sdk, set, |ops| {
            let now = paying.map(|p| Past::of(&p.name, &of_set(ops, set), None));
            add(ops, now)
        })?,
        None => {
            let write = update_if(sdk, |st| {
                let ended = |p: &Paying| st.payments.get(&p.name).copied();
                let now = paying.map(|p| Past::of(&p.name, &st.ops, ended(p)));
                add(&mut st.ops, now)?;
                #[cfg(any(feature = "pqz", feature = "zether"))]
                if let Some((p, v)) = paying.and_then(|p| Some((p, p.record.as_ref()?))) {
                    st.keep_tax(&p.name, v);
                }
                Some(())
            });
            write.await?
        }
    };
    done.ok_or(match stale {
        true => SdkError::PreparedStale,
        false => SdkError::LaneCommitted,
    })
}

/// Writes `row` over the row of its `op` if the store holds it where this call read it, `read` (OPL-0005 (a), OPL-0008: a call that
/// held a removed row, or one another call attached or sent meanwhile, neither writes nor sends it).
pub(crate) async fn put_held(sdk: &Sdk, row: &Row, read: &Row) -> Result<Held, SdkError> {
    let mut gone = true;
    let done = among(sdk, row, |ops| {
        let now = ops.iter_mut().find(|r| r.op == row.op);
        gone = now.is_none();
        now.filter(|now| read.unmoved(now))?.become_copy(row);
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

/// The kept record of the taxed payment `payment`, if any.
#[cfg(any(feature = "pqz", feature = "zether"))]
pub(crate) async fn kept_tax(sdk: &Sdk, payment: &str) -> Result<Option<Value>, SdkError> {
    Ok(load(sdk).await?.1.tax.get(payment).cloned())
}

/// Every kept record of a taxed payment, by its name; and the payments with a pruned operation that landed.
#[cfg(feature = "zether")]
pub(crate) async fn kept_taxes(
    sdk: &Sdk,
) -> Result<(std::collections::BTreeMap<String, Value>, Vec<String>), SdkError> {
    let st = load(sdk).await?.1;
    let landed = st.payments.into_iter().filter(|p| p.1 == End::Landed);
    Ok((st.tax, landed.map(|p| p.0).collect()))
}

/// Keeps `v` as the record of the taxed payment `payment` in the place of `was`, the text of the one it was made from (`None`:
/// none was kept): compared and written under the store's lock. `PreparedStale`, nothing written: another is kept since.
#[cfg(any(feature = "pqz", feature = "zether"))]
pub(crate) async fn keep_tax(
    sdk: &Sdk,
    payment: &str,
    was: Option<&str>,
    v: &Value,
) -> Result<(), SdkError> {
    let done = update_if(sdk, |st| {
        let now = st.tax.get(payment).map(Value::to_string);
        (now.as_deref() == was).then(|| st.keep_tax(payment, v))
    });
    done.await?.ok_or(SdkError::PreparedStale)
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
        st.prune(sdk.now(), sdk.limits.state_retention_secs);
        st.rev = st.rev.checked_add(1).ok_or(SdkError::Argument)?;
        let bytes = serde_json::to_vec(&st).map_err(|_| SdkError::Internal)?;
        if bytes.len() > STATE_MAX {
            return Err(SdkError::StateFull);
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;

    /// The item as a build with `evm`, `zether` and `zether-anon` writes it: a pool payment, then a refused payment that may be
    /// built again.
    const STORED: &str = concat!(
        r#"{"rev":7,"ops":[{"op":"a","chain":"local","entry":"mtxPoolPayWithTax","struct":"PoolPay","kind":"zether","#,
        r#""contract":"0x01","from":"","batch":"","nonce":"","valid_until":900,"digest":"0x02","op_json":null,"calldata":"0x","#,
        r#""raw":null,"tx_id":null,"tx_nonce":null,"path":"gateway","payer":null,"from_block":3,"state":"sent","detail":"Queued","#,
        r#""landed":null,"relayer_bound":true,"gas_limit":null,"signer_kind":null,"unsigned_len":null,"members":null,"#,
        r#""ended_at":null,"message":{"p":{"fee":"2"}},"extra":null,"basis":null,"fact":null,"door":"d","posted":["d"],"#,
        r#""pool":{"paid":["0x03",2],"ends":{"Withdraw":{"nf":"0x04","leaf":"0x05","fee":2,"amount":null,"#,
        r#""credit":["0x06","0x07"],"delivery":null,"taxed":{"public":"2","hidden":["0x08","1"]}}},"from":[4,5],"until":900,"#,
        r#""attempt":{"group":"g","n":1,"deliveries":6,"roots":["0x09","0x0a"],"variants":["v"],"dead":false}},"payment":"n"},"#,
        r#"{"op":"b","chain":"local","entry":"mtxConfidentialTransfer","struct":"UAZetherTransfer","kind":"zether","#,
        r#""contract":"0x01","from":"0x0b","batch":"0","nonce":"4","valid_until":900,"digest":"0x0c","op_json":{"k":1},"#,
        r#""calldata":"0x0d","raw":null,"tx_id":null,"tx_nonce":null,"path":"gateway","payer":null,"from_block":3,"#,
        r#""state":"sent","detail":"GivenUpByEveryNode","landed":null,"relayer_bound":false,"gas_limit":null,"#,
        r#""signer_kind":321,"unsigned_len":4,"members":null,"ended_at":null,"message":{"auditorUA":"0x0e"},"extra":null,"#,
        r#""refusal":"execution reverted: AuditorNotListed","basis":null,"fact":null,"attempt":{"group":"0x0f","tag":"0x10"},"#,
        r#""read_at":9}],"cursors":{},"registrations":{}}"#,
    );

    /// A row is read whole or not at all, so every build reads what another one wrote and writes it back byte for byte, one without
    /// `evm` too; the refused attempt is still known as one a payment is built again beside.
    #[test]
    fn a_stored_pool_row_and_payment_are_kept_by_every_build() {
        let st: State = serde_json::from_str(STORED).expect("a stored item is read");
        assert_eq!(serde_json::to_string(&st).unwrap(), STORED);
        let [pool, payment] = &st.ops[..] else {
            panic!("two rows");
        };
        assert!(pool.pool.is_some());
        assert!(!alone(&st.ops, payment, "", &[]));
        assert!(alone(&st.ops, payment, "", &["b".into()]));
        let mut other = payment.clone();
        other.refusal = Some("another reason".into());
        assert!(!alone(&[other], payment, "", &["b".into()]));
    }

    /// A PQZ pool's row as every build writes it: `class` with the ends `ends`.
    fn pqz(class: &str, ends: &str) -> String {
        format!(
            r#"{{"class":"{class}","group":"g","path":"Gateway","relayer":null,"door":"d","ends":{ends},"from":[4,5],"until":900,"n":1,"fee":1,"dead":false}}"#
        )
    }
    fn spend() -> String {
        let w = |n: usize| serde_json::to_string(&vec![7u8; n]).unwrap();
        let (key, salt, change) = (w(32), w(16), w(64));
        format!(
            r#"{{"FirstSpend":{{"key":{key},"event":1,"salt":{salt},"w":5,"fee":1,"recipient":{key},"change":{change}}}}}"#
        )
    }
    fn deposit() -> String {
        let w = |n: usize| serde_json::to_string(&vec![7u8; n]).unwrap();
        let (word, salt, el) = (w(32), w(16), w(64));
        format!(
            r#"{{"PublicDeposit":{{"depositor":{word},"batch":{word},"nonce":{word},"salt":{salt},"commitment":{el}}}}}"#
        )
    }
    /// [`STORED`], its second row a PQZ pool's.
    fn stored(class: &str, ends: &str) -> String {
        let at = r#","attempt":{"group":"0x0f""#;
        STORED.replace(at, &format!(r#","pqz_pool":{}{at}"#, pqz(class, ends)))
    }
    fn row(class: &str, ends: &str) -> Row {
        let st: State = serde_json::from_str(&stored(class, ends)).expect("a stored item is read");
        st.ops.into_iter().nth(1).unwrap()
    }

    /// The same of a PQZ pool's row, which a build without `pqz` or `evm` reads and writes back too.
    #[test]
    fn a_stored_pqz_pool_row_is_kept_by_every_build() {
        for (class, ends) in [("FirstSpend", spend()), ("PublicDeposit", deposit())] {
            let text = stored(class, &ends);
            assert_ne!(text, STORED);
            let st: State = serde_json::from_str(&text).expect("a stored item is read");
            assert_eq!(serde_json::to_string(&st).unwrap(), text, "{class}");
        }
    }

    /// R-7: a note another call spent ends a PQZ pool's entry as one that spent nothing; an entry on a nonce lost that nonce.
    #[test]
    fn a_pqz_pool_row_consumed_ends_by_what_it_spends() {
        for (class, ends, want) in [
            ("FirstSpend", spend(), End::Expired),
            ("Ragequit", r#""Shared""#.into(), End::Expired),
            ("PublicDeposit", deposit(), End::Consumed),
            ("StepOne", r#""Shared""#.into(), End::Consumed),
        ] {
            let mut r = row(class, &ends);
            assert_eq!(r.end(), None, "{class}: control");
            #[cfg(any(feature = "pqz", feature = "zether"))]
            {
                let basis = crate::events::Basis::of(false);
                let now = super::super::OpState::Consumed { basis };
                let (all, new) = Past::default().with([(&r, &now)].into_iter());
                assert_eq!((all.ended, new), (Some(want), true), "{class}: seen");
            }
            r.state = "consumed".into();
            assert_eq!(r.end(), Some(want), "{class}");
        }
    }

    /// R-12: a decided PQZ pool's row keeps no proof; one that may land keeps all a resend needs.
    #[test]
    fn a_decided_pqz_pool_row_drops_its_proof() {
        let mut live = row("FirstSpend", &spend());
        let proof = format!("0x{}", "ab".repeat(100));
        live.extra = serde_json::json!({"proof": proof});
        live.raw = Some(proof.clone());
        live.message = serde_json::json!({"amount": "5", "proof": proof});
        let mut over = live.clone();
        (over.op, over.state, over.ended_at) = ("c".into(), "landed".into(), Some(1));
        let mut st: State = serde_json::from_str(STORED).unwrap();
        st.ops = vec![live.clone(), over];
        st.prune(2, 1_000);
        let [a, b] = &st.ops[..] else {
            panic!("two rows");
        };
        assert_eq!(
            (&a.extra, &a.raw, &a.message),
            (&live.extra, &live.raw, &live.message)
        );
        assert_eq!(
            (&b.extra, &b.raw, &b.calldata[..]),
            (&Value::Null, &None, "")
        );
        assert_eq!(b.message, serde_json::json!({"amount": "5"}));
        assert!(b.pqz_pool.is_some());
    }
}
