// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Zether pool's calls into `scaas-ua` (Zether anonymity L4; ZAP-0076, ZAP-0077): the thin paths the SDK's pool calls
//! take to the pool facade (`scaas_ua::facade::zether_pool`), each answer mapped to the SDK's codes. The SDK computes no
//! derivation, seal, proof, signature, digest or root here: every one is `scaas-ua`'s (the plan's "What it does not
//! build"). Zether ≠ PQZ. UNAUDITED.
// the pool's calls (Tasks 4 to 28) take these paths; until they land only the row readers (Task 3) do
#![cfg_attr(not(test), allow(dead_code))]

use crate::vault::OpenSeed;
use crate::{Sdk, SdkError};
use scaas_ua::facade::zether_pool::cmd::{
    pool_call, pool_keys_load, pool_view_import, PoolHandles,
};
use scaas_ua::wallet::{ZetherPoolSpend, ZetherPoolViewHandle};
use serde_json::Value;
use std::sync::Arc;

/// A command of the facade's free door (no pool handle) on the named fields `body`: its JSON answer.
pub(crate) fn free(cmd: &str, body: &Value) -> Result<Value, SdkError> {
    let b = serde_json::to_vec(body).map_err(|_| SdkError::Internal)?;
    let out = pool_call(cmd, &b, &PoolHandles::default())?;
    serde_json::from_str(&out).map_err(|_| SdkError::Internal)
}

/// The import of a view key's wire form (ZAP-0087): the handle, and the facade's answer (the `check` it recomputed, the
/// versions it rebuilt). The wire bytes go by their own argument, the named fields as JSON.
pub(crate) fn view_import(
    bytes: &[u8],
    body: &Value,
) -> Result<(ZetherPoolViewHandle, Value), SdkError> {
    let b = serde_json::to_vec(body).map_err(|_| SdkError::Internal)?;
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

/// The spend handle of `ua` on `(chain_uid, token)` from the open seed `seed` (ZAP-0053), the seed kept open beside it.
/// `WalletLocked`.
pub(crate) fn spend(
    sdk: &Sdk,
    seed: &str,
    ua: [u8; 32],
    chain_uid: [u8; 32],
    token: [u8; 20],
) -> Result<(Arc<OpenSeed>, ZetherPoolSpend), SdkError> {
    let s = sdk.open_seed(seed)?;
    let h = s.wallet.zether_pool_spend(ua, chain_uid, token)?;
    Ok((s, h))
}

#[cfg(test)]
#[path = "pool_rows_tests.rs"]
mod rows_tests;
