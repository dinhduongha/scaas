// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The reference string the pool's proofs are made with (Zether anonymity L4 Task 19; ZAP-0078 "The reference string" and its
//! Changes of 2026-12-09 (b), 2026-12-22 and 2026-12-23): the release's transcript, fetched once a process by one call of
//! the app's, its hash held to the release's row before the facade sees a byte, kept in memory and written nowhere. No
//! `prepare` and no proving call fetches it: without it they answer `PoolTranscript`. UNAUDITED.
use super::pool::keys_load;
use crate::op::{evm, unhex};
use crate::{Sdk, SdkError};
use scaas_ua::facade::zether_pool::keys::POOL_TRANSCRIPT_LEN;
use std::sync::OnceLock;

/// The hash of the string this process proves with, once loaded.
static LOADED: OnceLock<[u8; 32]> = OnceLock::new();

fn none() -> SdkError {
    SdkError::Ua(scaas_ua::wallet::Error::PoolTranscript)
}

/// A proving call's first check. `PoolTranscript`: no reference string loaded.
pub(super) fn ready() -> Result<(), SdkError> {
    LOADED.get().map(|_| ()).ok_or(none())
}

/// Hands the bytes, whose hash is `sha`, to the facade, which checks them again.
fn load(bytes: &[u8], sha: [u8; 32]) -> Result<(), SdkError> {
    keys_load(bytes)?;
    let _ = LOADED.set(sha);
    Ok(())
}

async fn fetch(sdk: &Sdk, chain: &str) -> Result<(), SdkError> {
    let (chain_profile, _, _) = evm(sdk, chain)?;
    let row = chain_profile.zether_pool.ok_or(none())?;
    let sha: [u8; 32] = unhex(&row.transcript_sha256)?
        .try_into()
        .map_err(|_| SdkError::Argument)?;
    if LOADED.get() == Some(&sha) {
        return Ok(());
    }
    if row.transcript.is_empty() {
        return Err(none());
    }
    let list = crate::list(&row.transcript, scaas_rpc::Policy::Failover)?;
    let bytes = scaas_rpc::file::fetch(&list, POOL_TRANSCRIPT_LEN, &sha).await?;
    sdk.heavy(move || load(&bytes, sha)).await
}

impl super::Confidential {
    /// Loads the reference string the pool's proofs are made with, from the sources the chain profile names, checked against
    /// its release row; held in memory for the process. Called before the first deposit, withdraw or ragequit: those fetch
    /// nothing. A second call of the same release fetches nothing. `PoolTranscript`: the chain profile names no source, or
    /// the file is not the one this build proves with; `EndpointAllFailed`: no source served the release's file.
    pub async fn zether_anon_load_reference(&self, chain: String) -> Result<(), SdkError> {
        let sdk = self.sdk.clone();
        self.sdk
            .spawn(async move { fetch(&sdk, &chain).await })
            .await
    }

    /// Whether the reference string is loaded: whether a proving call can be made.
    pub fn zether_anon_ready(&self) -> bool {
        ready().is_ok()
    }
}

/// The vectors' transcript loaded, for a test that proves.
#[cfg(test)]
#[allow(clippy::expect_used)]
pub(crate) fn load_for_tests() {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../smartcontracts/vectors/zether-pool/srs/eip4844-2p15.json"
    );
    let b = std::fs::read(p).expect("the transcript of the vectors");
    load(&b, scaas_ua::sha256(&b)).expect("the release's transcript");
}
