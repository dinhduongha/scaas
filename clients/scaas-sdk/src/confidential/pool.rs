// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Zether pool's calls into `scaas-ua` (Zether anonymity L4; ZAP-0076, ZAP-0077): the thin paths the SDK's pool calls
//! take to the pool facade (`scaas_ua::facade::zether_pool`), each answer mapped to the SDK's codes. The SDK computes no
//! derivation, seal, proof, signature, digest or root here: every one is `scaas-ua`'s (the plan's "What it does not
//! build"). Zether ≠ PQZ. UNAUDITED.
// the pool's calls (Tasks 4 to 28) take these paths; until they land only the row readers (Task 3) do
#![cfg_attr(not(test), allow(dead_code))]

pub(crate) use super::json_bytes;
use crate::vault::OpenSeed;
use crate::{Sdk, SdkError};
use scaas_ua::facade::zether::ZetherKey;
use scaas_ua::facade::zether_pool::cmd::{
    pool_call, pool_keys_load, pool_view_import, PoolHandles,
};
use scaas_ua::wallet::{ZetherPoolSpend, ZetherPoolViewHandle};
use serde_json::Value;
use std::sync::Arc;
use zeroize::Zeroizing;

/// A command of the facade's free door (no pool handle) on the named fields `body`: its JSON answer.
pub(crate) fn free(cmd: &str, body: &Value) -> Result<Value, SdkError> {
    let b = json_bytes(body)?;
    let out = Zeroizing::new(pool_call(cmd, &b, &PoolHandles::default())?);
    serde_json::from_str(&out).map_err(|_| SdkError::Internal)
}

/// The import of a view key's wire form (ZAP-0087): the handle, and the facade's answer (the `check` it recomputed, the
/// versions it rebuilt). The wire bytes go by their own argument, the named fields as JSON.
pub(crate) fn view_import(
    bytes: &[u8],
    body: &Value,
) -> Result<(ZetherPoolViewHandle, Value), SdkError> {
    let b = json_bytes(body)?;
    let (h, out) = pool_view_import(bytes, &b)?;
    Ok((
        h,
        serde_json::from_str(&out).map_err(|_| SdkError::Internal)?,
    ))
}

/// The release's proving keys from its transcript's bytes (ZAP-0074 "Proving keys"): `PoolTranscript` for any other bytes.
pub(crate) fn keys_load(transcript: &[u8]) -> Result<(), SdkError> {
    Ok(pool_keys_load(transcript)?)
}
pub(crate) use super::pool_shelf::open_set;

/// Above the bytes of any entry's calldata: its proofs are at most a few KB beside its words and its delivery.
const CALLDATA: usize = 16 * 1024;

/// `StateFull` where the operations' item has no room for the row of an operation of the set `id`, asked before its proof; a hidden
/// set's row stays in the session.
pub(crate) async fn room(sdk: &Sdk, id: &str) -> Result<(), SdkError> {
    use crate::op::state;
    match hidden_id(sdk, id)? {
        Some(_) => Ok(()),
        None => state::room(sdk, state::row_room(CALLDATA)).await,
    }
}

/// The session id of the hidden set `id` names, none for a seed's main set. `WalletLocked`: neither is open.
pub(crate) fn hidden_id(sdk: &Sdk, id: &str) -> Result<Option<String>, SdkError> {
    let hidden = sdk
        .hidden
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match hidden.contains_key(id) {
        true => Ok(Some(id.to_owned())),
        false => sdk.open_seed(id).map(|_| None),
    }
}

/// The spend handle of `ua` on `(chain_uid, token)` from the open set `seed` (ZAP-0053), the set kept open beside it.
/// `WalletLocked`.
pub(crate) fn spend(
    sdk: &Sdk,
    seed: &str,
    ua: [u8; 32],
    chain_uid: [u8; 32],
    token: [u8; 20],
) -> Result<(Arc<OpenSeed>, ZetherPoolSpend), SdkError> {
    let s = open_set(sdk, seed)?;
    let h = s.wallet.zether_pool_spend(ua, chain_uid, token)?;
    Ok((s, h))
}

/// A pool handle's door (ZAP-0076): the spend handle's, or an imported view handle's of its tier.
pub(crate) trait Door {
    fn door(&self, cmd: &str, json: &[u8], h: &PoolHandles<'_>)
        -> scaas_ua::wallet::Result<String>;
    /// `keccak256(kemPk)` of the handle's payment KEM key of `version`; `Argument`: a version out of its reach.
    fn kem_pk_hash(&self, version: u64) -> scaas_ua::wallet::Result<[u8; 32]>;
    /// The plaintext `plain` sealed as a record of type `kind`, under the UA's scope or the pool's: handed as bytes, never in a
    /// command's JSON, whose copies nothing clears.
    fn seal_bytes(
        &self,
        kind: u8,
        ua_scope: bool,
        plain: &[u8],
    ) -> scaas_ua::wallet::Result<String>;
    /// The plaintext of such a record, cleared on drop.
    fn open_bytes(
        &self,
        kind: u8,
        ua_scope: bool,
        record: &str,
    ) -> scaas_ua::wallet::Result<Zeroizing<Vec<u8>>>;
}

/// `t` as a record of `h` ([`Door::seal_bytes`]).
pub(crate) fn seal_record<H: Door, T: serde::Serialize>(
    h: &H,
    kind: u8,
    ua_scope: bool,
    t: &T,
) -> Result<String, SdkError> {
    Ok(h.seal_bytes(kind, ua_scope, &json_bytes(t)?)?)
}

/// What the record `sealed` of `h` holds; `VaultFormat`: it opens and is no `T`.
pub(crate) fn open_record<H: Door, T: serde::de::DeserializeOwned>(
    h: &H,
    kind: u8,
    ua_scope: bool,
    sealed: &str,
) -> Result<T, SdkError> {
    let plain = h.open_bytes(kind, ua_scope, sealed)?;
    serde_json::from_slice(&plain).map_err(|_| SdkError::VaultFormat)
}

impl Door for ZetherPoolSpend {
    fn door(
        &self,
        cmd: &str,
        json: &[u8],
        h: &PoolHandles<'_>,
    ) -> scaas_ua::wallet::Result<String> {
        self.pool_call(cmd, json, h)
    }
    fn kem_pk_hash(&self, version: u64) -> scaas_ua::wallet::Result<[u8; 32]> {
        ZetherPoolSpend::kem_pk_hash(self, version)
    }
    fn seal_bytes(
        &self,
        kind: u8,
        ua_scope: bool,
        plain: &[u8],
    ) -> scaas_ua::wallet::Result<String> {
        self.seal_record(kind, ua_scope, plain)
    }
    fn open_bytes(
        &self,
        kind: u8,
        ua_scope: bool,
        record: &str,
    ) -> scaas_ua::wallet::Result<Zeroizing<Vec<u8>>> {
        self.open_record(kind, ua_scope, record)
    }
}

impl Door for ZetherPoolViewHandle {
    fn door(
        &self,
        cmd: &str,
        json: &[u8],
        h: &PoolHandles<'_>,
    ) -> scaas_ua::wallet::Result<String> {
        self.pool_call(cmd, json, h)
    }
    fn kem_pk_hash(&self, version: u64) -> scaas_ua::wallet::Result<[u8; 32]> {
        match self {
            ZetherPoolViewHandle::Full(v) => v.kem_pk_hash(version),
            ZetherPoolViewHandle::Incoming(v) => v.kem_pk_hash(version),
        }
    }
    fn seal_bytes(
        &self,
        kind: u8,
        ua_scope: bool,
        plain: &[u8],
    ) -> scaas_ua::wallet::Result<String> {
        match self {
            ZetherPoolViewHandle::Full(v) => v.seal_record(kind, ua_scope, plain),
            ZetherPoolViewHandle::Incoming(v) => v.seal_record(kind, ua_scope, plain),
        }
    }
    fn open_bytes(
        &self,
        kind: u8,
        ua_scope: bool,
        record: &str,
    ) -> scaas_ua::wallet::Result<Zeroizing<Vec<u8>>> {
        match self {
            ZetherPoolViewHandle::Full(v) => v.open_record(kind, ua_scope, record),
            ZetherPoolViewHandle::Incoming(v) => v.open_record(kind, ua_scope, record),
        }
    }
}

/// A command of a handle's door on the named fields `body` (ZAP-0076): its JSON answer.
pub(crate) fn on_handle<H: Door>(h: &H, cmd: &str, body: &Value) -> Result<Value, SdkError> {
    on_handle_with(h, None, cmd, body)
}

/// [`on_handle`] with the UA's Zether key handed beside the pool handle (a recovery reads its own hidden deposits and
/// credits with it, ZAP-0053 (1), (3)).
pub(crate) fn on_handle_with<H: Door>(
    h: &H,
    zether: Option<&ZetherKey>,
    cmd: &str,
    body: &Value,
) -> Result<Value, SdkError> {
    let handles = PoolHandles {
        zether,
        ..PoolHandles::default()
    };
    on_handles(h, &handles, cmd, body)
}

/// [`on_handle`] with the handles the command may use beside the pool's own.
pub(crate) fn on_handles<H: Door>(
    h: &H,
    handles: &PoolHandles<'_>,
    cmd: &str,
    body: &Value,
) -> Result<Value, SdkError> {
    let out = Zeroizing::new(h.door(cmd, &json_bytes(body)?, handles)?);
    serde_json::from_str(&out).map_err(|_| SdkError::Internal)
}

#[cfg(test)]
#[path = "pool_rows_tests.rs"]
pub(crate) mod rows_tests;
