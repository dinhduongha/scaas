// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The proving keys (ZAP-0074 "Proving keys", ZAP-0009; plan review U-13): the PLONK keys come from the release's final
//! transcript (`srs/eip4844-2p15.json`), a byte input the caller supplies apart from any command (it is 3,552,323 bytes,
//! past the command reader's cap). Refused unless its length is exactly [`POOL_TRANSCRIPT_LEN`], before anything is read
//! from it; then its sha256 against `POOL_TRANSCRIPT_SHA256` before any parse; each key built from it is checked against
//! `POOL_KEY_DIGESTS[circuitId]`. A [`PoolKeys`] holds the string and the keys built from it (one per circuit, on first
//! use); no command carries the transcript or a key. Circuit 19 (LegoGroth16, ZAP-0043) is PLANNED: refused. Public data
//! only: no secret here. UNAUDITED.
use crate::wallet::{Error, Result};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use zether_pool::keys::{preprocess_id, BUILT, POOL_KEY_DIGESTS};
use zether_pool::plonk::{ProvingKey, Srs};
use zether_pool::setup::{powers_from_json, Powers, POOL_TRANSCRIPT_SHA256};

/// The release transcript's exact length in bytes (`srs/eip4844-2p15.json`, the file `POOL_TRANSCRIPT_SHA256` names).
pub const POOL_TRANSCRIPT_LEN: usize = 3_552_323;
/// LegoGroth16's `circuitId` (ZAP-0043): specified, not built.
pub const CIRCUIT_LEGO: u8 = 19;

/// The pool's PLONK keys of one string: the release's (from [`PoolKeys::from_transcript`]) or, under feature `vectors`
/// only, the seeded test string's. Keys are built per circuit on first use and kept.
#[cfg_attr(
    not(feature = "vectors"),
    doc = "A release build (no feature `vectors`) has no test string (CLI-UAL-0025):",
    doc = "```compile_fail,E0599",
    doc = "let _ = scaas_ua::facade::zether_pool::keys::PoolKeys::vectors_test_string();",
    doc = "```"
)]
pub struct PoolKeys {
    srs: Srs,
    release: bool,
    keys: [OnceLock<ProvingKey>; 19],
    // review A-9: one build per key, a second caller of the same circuit waits for the first's
    locks: [Mutex<()>; 19],
    builds: AtomicUsize,
}

thread_local! {
    static HASHES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Test-only (feature `vectors`): how many transcripts this thread hashed (a length refusal comes before any).
#[cfg(feature = "vectors")]
pub fn vectors_transcript_hashes() -> usize {
    HASHES.with(|n| n.get())
}

impl PoolKeys {
    fn of(p: Powers, release: bool) -> Result<PoolKeys> {
        Ok(PoolKeys {
            srs: p.srs().map_err(|_| Error::PoolTranscript)?,
            release,
            keys: Default::default(),
            locks: Default::default(),
            builds: AtomicUsize::new(0),
        })
    }

    /// The release keys from the final transcript's bytes: `PoolTranscript` unless the length is
    /// [`POOL_TRANSCRIPT_LEN`] (checked first, nothing hashed) and the sha256 is `POOL_TRANSCRIPT_SHA256`.
    pub fn from_transcript(t: &[u8]) -> Result<PoolKeys> {
        Self::check(t)?;
        let (p, _) = powers_from_json(t, "release").map_err(|_| Error::PoolTranscript)?;
        PoolKeys::of(p, true)
    }

    /// The release transcript's checks alone: `PoolTranscript` unless the length is [`POOL_TRANSCRIPT_LEN`] (checked
    /// first, nothing hashed) and the sha256 is `POOL_TRANSCRIPT_SHA256`.
    pub(super) fn check(t: &[u8]) -> Result<()> {
        if t.len() != POOL_TRANSCRIPT_LEN {
            return Err(Error::PoolTranscript);
        }
        HASHES.with(|n| n.set(n.get() + 1));
        if <[u8; 32]>::from(Sha256::digest(t)) != POOL_TRANSCRIPT_SHA256 {
            return Err(Error::PoolTranscript);
        }
        Ok(())
    }

    /// Test only (feature `vectors`, never in a release build): the INSECURE seeded test string of `keys.json` and the
    /// entry rows (`zether-pool-vectors`: 16,387 G1 powers, `SRS_SEED`). Its keys are no release key.
    #[cfg(feature = "vectors")]
    pub fn vectors_test_string() -> PoolKeys {
        let p = Powers::test_insecure(16_384 + 3, 2, zether_pool::kat::SRS_SEED);
        PoolKeys::of(p, false).expect("the test string's shape")
    }

    /// `id` as a built circuit's index: 0–18; 19 `PoolCircuit`; past it `Argument`.
    fn built(id: u8) -> Result<usize> {
        match id {
            CIRCUIT_LEGO => Err(Error::PoolCircuit),
            i if BUILT.contains(&i) => Ok(i as usize),
            _ => Err(Error::Argument),
        }
    }

    /// The proving key of `circuitId` `id` (its verifying key inside): 0–18 built; 19 `PoolCircuit`; past it `Argument`.
    pub(crate) fn key(&self, id: u8) -> Result<&ProvingKey> {
        let i = Self::built(id)?;
        let slot = &self.keys[i];
        if let Some(k) = slot.get() {
            return Ok(k);
        }
        let _one = self.locks[i].lock().unwrap_or_else(|p| p.into_inner());
        if let Some(k) = slot.get() {
            return Ok(k);
        }
        self.builds.fetch_add(1, Ordering::Relaxed);
        let (pk, _, _) = preprocess_id(&self.srs, id).map_err(|_| Error::Argument)?;
        if self.release && pk.vk().digest() != Some(POOL_KEY_DIGESTS[id as usize]) {
            return Err(Error::PoolTranscript);
        }
        Ok(slot.get_or_init(|| pk))
    }

    /// The key of `circuitId` `id` built now (a release key checked against `POOL_KEY_DIGESTS[id]`: `PoolTranscript`
    /// otherwise), so the first proof does not wait for it; the errors of [`PoolKeys::key_digest`].
    pub fn build(&self, id: u8) -> Result<()> {
        self.key(id).map(|_| ())
    }

    /// Test only (feature `vectors`): how many keys this string has built (review A-9).
    #[cfg(feature = "vectors")]
    pub fn vectors_key_builds(&self) -> usize {
        self.builds.load(Ordering::Relaxed)
    }

    /// ZAP-0009's digest of `circuitId` `id`'s key: the release's is `POOL_KEY_DIGESTS[id]`, answered without a build
    /// (review A-9; [`PoolKeys::build`] checks the built key against it); the test string's from its built key.
    pub fn key_digest(&self, id: u8) -> Result<[u8; 32]> {
        if self.release {
            return Ok(POOL_KEY_DIGESTS[Self::built(id)?]);
        }
        self.key(id)?.vk().digest().ok_or(Error::Argument)
    }
}
