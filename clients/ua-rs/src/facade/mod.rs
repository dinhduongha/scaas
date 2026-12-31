// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The facades (spec §10): `ua-rs` holds the key and gives the ABI; every proof, transcript, statement and encryption stays in
//! the prover crates. Zether and PQZ are separate modules, handles and features; neither calls the other. UNAUDITED.
pub mod decoys;
/// The payee's signature of a taxed payment's invoice (CLI-QR-0002).
#[cfg(any(feature = "zether", feature = "pqz"))]
pub mod pay_request;
#[cfg(any(feature = "zether", feature = "pqz"))]
mod pool_door;
#[cfg(feature = "pqz")]
pub mod pqz;
#[cfg(feature = "pqz")]
pub mod pqz_backup;
#[cfg(feature = "pqz")]
pub mod pqz_pack;
#[cfg(feature = "pqz")]
pub mod pqz_path;
#[cfg(feature = "pqz")]
pub mod pqz_pool;
#[cfg(feature = "pqz")]
pub(crate) mod pqz_sealer;
/// What the builders of a taxed payment share: the payment, how its read was served, the envelope's key.
#[cfg(any(feature = "zether", feature = "pqz"))]
pub mod tax_read;
#[cfg(feature = "zether")]
pub mod zether;
#[cfg(feature = "zether")]
pub mod zether_pool;
/// A payment with a second auditor on a Zether token (SAU-0010, SAU-0012, SAU-0031), C's reader and its disclosure (SAU-0040, SAU-0050).
#[cfg(feature = "zether")]
pub mod zether_second;
/// The taxed payment from a Zether balance (ZTX-0003 to ZTX-0005, ZTX-0016, ZTX-0023).
#[cfg(feature = "zether")]
pub mod zether_tax;
/// Test-only: the pool hash and the encryptions a consumer's tests write their histories with, without a second pin of the crate.
#[cfg(all(feature = "pqz", any(feature = "vectors", feature = "test-hooks")))]
#[doc(hidden)]
pub use pqz_ffi;
#[cfg(all(feature = "pqz", feature = "vectors"))]
pub use pqz_sealer::vectors::{vectors_seal_leg, vectors_seals};

/// What `write` writes, its JSON, in a buffer cleared on drop and never regrown (a grown one leaves its earlier part uncleared
/// on the heap); `write` runs twice, the first time for the length. Not cleared by it, nor by anything else: the
/// `serde_json::Value` or struct the JSON is made of, an answer once it is read into one, the strings of the caller's own API. So it
/// shortens how long a plaintext lies in memory; who reads the process's memory still finds one.
#[cfg(any(feature = "zether", feature = "pqz"))]
pub fn json_bytes(
    write: impl Fn(&mut dyn std::io::Write) -> serde_json::Result<()>,
) -> crate::wallet::Result<zeroize::Zeroizing<Vec<u8>>> {
    struct Len(usize);
    impl std::io::Write for Len {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0 += b.len();
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let argument = |_| crate::wallet::Error::Argument;
    let mut n = Len(0);
    write(&mut n).map_err(argument)?;
    let mut b = zeroize::Zeroizing::new(Vec::with_capacity(n.0));
    write(&mut *b).map_err(argument)?;
    Ok(b)
}

/// Test-only (feature `vectors`; spec no-decryption-oracle §4.8, Codex C1): the marker that lets a `vectors` build make key
/// handles. Cargo unifies features, so a dependency that turns on `scaas-ua/vectors` would hand a release build the raw
/// commands; in a `vectors` build every key-handle constructor (`Wallet::pqz_key`, `pqz_held_key`, `reconstruct_pqz_seed`,
/// `zether_key`, `export_pqz_leaf_raw`) refuses (`Argument`) until [`vectors_unlock`] took this marker. A release build has
/// neither (the `compile_fail` test on `PqzKey`).
#[cfg(feature = "vectors")]
#[derive(Clone, Copy, Debug)]
pub struct TestOnly;

#[cfg(feature = "vectors")]
static UNLOCKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Test-only (feature `vectors`): key handles from now on, in this process.
#[cfg(feature = "vectors")]
pub fn vectors_unlock(_: TestOnly) {
    UNLOCKED.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// `Ok` in a release build; in a `vectors` build only after [`vectors_unlock`] (else `Argument`).
pub(crate) fn release_or_unlocked() -> crate::wallet::Result<()> {
    #[cfg(feature = "vectors")]
    if !UNLOCKED.load(std::sync::atomic::Ordering::SeqCst) {
        return Err(crate::wallet::Error::Argument);
    }
    Ok(())
}
