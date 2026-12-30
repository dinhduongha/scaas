// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The reference string the pool's proofs are made with (Zether anonymity L4 Task 19; ZAP-0078 "The reference string" and its
//! Changes of 2026-12-09 (b), 2026-12-22 and 2026-12-23): the release's transcript, fetched once a process by one call of
//! the app's, its hash held to the release's row before the facade sees a byte, kept in memory and written nowhere. No
//! `prepare` and no proving call fetches it: without it they answer `PoolTranscript`. UNAUDITED.
use super::pool::keys_load;
use crate::config::ZetherPoolRelease;
use crate::op::{evm, unhex};
use crate::{Sdk, SdkError};
use scaas_ua::facade::zether_pool::keys::POOL_TRANSCRIPT_LEN;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Mutex, OnceLock, PoisonError};

/// The hash of the string this process proves with, once loaded.
static LOADED: OnceLock<[u8; 32]> = OnceLock::new();

/// The reference string a chain's pool proofs are made with, as far as this process has it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct ZetherAnonReference {
    /// its bytes, the length a load holds a source to
    pub size: u64,
    /// the bytes that arrived from the source asked last: never above `size`, and never less than before under one `start`
    pub received: u64,
    /// the sources asked so far in this process; one more: `received` began again, at another source or in another load
    pub start: u32,
    pub loaded: bool,
}

/// The release, the start and the count of the source asked last: one string a process, so one count.
static ARRIVED: Mutex<([u8; 32], u32, u64)> = Mutex::new(([0; 32], 0, 0));

fn arrived<T>(f: impl FnOnce(&mut ([u8; 32], u32, u64)) -> T) -> T {
    f(&mut ARRIVED.lock().unwrap_or_else(PoisonError::into_inner))
}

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

/// The release row of `chain`, and its hash.
fn release(sdk: &Sdk, chain: &str) -> Result<(ZetherPoolRelease, [u8; 32]), SdkError> {
    let (chain_profile, _, _) = evm(sdk, chain)?;
    let row = chain_profile.zether_pool.ok_or(none())?;
    let sha = unhex(&row.transcript_sha256)?;
    Ok((row, sha.try_into().map_err(|_| SdkError::Argument)?))
}

async fn fetch(sdk: &Sdk, chain: &str) -> Result<(), SdkError> {
    let (row, sha) = release(sdk, chain)?;
    if LOADED.get() == Some(&sha) {
        return Ok(());
    }
    if row.transcript.is_empty() {
        return Err(none());
    }
    let list = crate::list(&row.transcript, scaas_rpc::Policy::Failover)?;
    // a load beside another takes the count over at its start; the other's parts then count nothing
    let mine = AtomicU32::new(0);
    let told = |_, n: usize| {
        arrived(|a| match n {
            0 => {
                *a = (sha, a.1.wrapping_add(1), 0);
                mine.store(a.1, Relaxed);
            }
            n if a.1 == mine.load(Relaxed) => a.2 = n as u64,
            _ => (),
        })
    };
    let bytes = scaas_rpc::file::fetch(&list, POOL_TRANSCRIPT_LEN, &sha, told).await?;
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

    /// The size of the reference string `chain`'s pool proofs are made with, and how much of it a load has received so far: read
    /// before a load to say what it fetches, and again while it runs. Asks nothing. `PoolTranscript`: the chain profile
    /// has no release row.
    pub fn zether_anon_reference(&self, chain: String) -> Result<ZetherAnonReference, SdkError> {
        let (_, sha) = release(&self.sdk, &chain)?;
        let size = POOL_TRANSCRIPT_LEN as u64;
        let loaded = LOADED.get() == Some(&sha);
        let (of, start, n) = arrived(|a| *a);
        Ok(ZetherAnonReference {
            size,
            received: match (loaded, of == sha) {
                (true, _) => size,
                (false, true) => n,
                (false, false) => 0,
            },
            start,
            loaded,
        })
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
