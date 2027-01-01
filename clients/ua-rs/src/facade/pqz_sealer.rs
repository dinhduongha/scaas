// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The process's one [`Sealer`] of PQZ openings (CTR-PQZ-0040; pqz-ffi `SEALER_CAP`'s caller rule) and the one way to it,
//! [`seal_leg`]: every opening this crate builds, a debit's or a pool payout's, is sealed here, so one `seed_enc` seals one
//! credit whichever call built it. It is kept for the process's life and never forgets a seed: at its cap, or once a panic
//! left it locked, every seal is `PqzSealerUnusable` until the process restarts. Its mutex is taken inside the wallet
//! store's lease and never around it: this module holds no handle and runs no caller's code. UNAUDITED.
use crate::wallet::{Error, Result};
use pqz_ffi::opening::{Credit, Party, Role, SealError, Sealer};
use pqz_ffi::stmt::PK_BYTES;
use pqz_ffi::tax::{Built, Payment};
use std::sync::{LazyLock, Mutex, MutexGuard};

static SEALER: LazyLock<Mutex<Sealer>> = LazyLock::new(Mutex::default);

/// The opening of the leg of `c` for `role` (`Sealer::seal_leg`), once every reader's opening key passed
/// `wallet::kem_pk_check`: `PqzSeedReused` for a seed already sealed for another credit, `PqzSealerUnusable` for a full or
/// broken sealer, `InternalFault` for the sealer's own refusal of a checked credit and
/// for a fault of this process (the same call may be tried again). No opening on any error. A seed is
/// recorded once it is sealed, also when its proof fails later.
pub(crate) fn seal_leg(
    seed_enc: &[u8; 32],
    role: Role,
    c: &Credit,
    own_u: &[u8; PK_BYTES],
    own_v: &[u8; 128],
) -> Result<Vec<u8>> {
    #[cfg(feature = "vectors")]
    vectors::SEALS.with(|n| n.set(n.get() + 1));
    usable(&SEALER)?
        .seal_leg(seed_enc, role, c, own_u, own_v)
        .map_err(seal_error)
}

/// [`seal_leg`] of a credit with the second auditor `second` (`Sealer::seal_leg_aud2`), `role` C's own too; in the one table, so another C
/// under a used seed is `PqzSeedReused`.
pub(crate) fn seal_leg_second(
    seed_enc: &[u8; 32],
    role: Role,
    c: &Credit,
    second: &Party,
    own_u: &[u8; PK_BYTES],
    own_v: &[u8; 128],
) -> Result<Vec<u8>> {
    #[cfg(feature = "vectors")]
    vectors::SEALS.with(|n| n.set(n.get() + 1));
    usable(&SEALER)?
        .seal_leg_aud2(seed_enc, role, c, second, own_u, own_v)
        .map_err(seal_error)
}

/// A taxed payment's encryption with everything sealed in it (`Sealer::build_tax`), through the same one sealer, so a seed that
/// sealed a credit builds no payment and the reverse. Errors as [`seal_leg`]'s: every input was checked, so its own refusal is a
/// fault.
pub(crate) fn build_tax(seed_enc: &[u8; 32], p: &Payment) -> Result<Built> {
    #[cfg(feature = "vectors")]
    vectors::SEALS.with(|n| n.set(n.get() + 1));
    usable(&SEALER)?.build_tax(seed_enc, p).map_err(seal_error)
}

/// The lock; `PqzSealerUnusable` when a panic left it (what it had recorded is not known).
fn usable<T>(m: &Mutex<T>) -> Result<MutexGuard<'_, T>> {
    m.lock().map_err(|_| Error::PqzSealerUnusable)
}

fn seal_error(e: SealError) -> Error {
    match e {
        SealError::SeedReused => Error::PqzSeedReused,
        SealError::Full => Error::PqzSealerUnusable,
        // the core did not run (its worker); and the refusal no input can cause here: the keys are good, the auditor is there
        // and the seed gives this `u`
        SealError::NodeFault | SealError::Refused => Error::InternalFault,
    }
}

/// Test-only entry points (feature `vectors`, never in a release build).
#[cfg(feature = "vectors")]
pub(super) mod vectors {
    use super::*;

    thread_local! {
        pub(super) static SEALS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    }

    /// How many seals this thread asked the process's sealer for.
    pub fn vectors_seals() -> usize {
        SEALS.with(core::cell::Cell::get)
    }

    /// [`seal_leg`] itself.
    pub fn vectors_seal_leg(
        seed_enc: &[u8; 32],
        role: Role,
        c: &Credit,
        own_u: &[u8; PK_BYTES],
        own_v: &[u8; 128],
    ) -> Result<Vec<u8>> {
        seal_leg(seed_enc, role, c, own_u, own_v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sealer's three refusals are three errors; its fault is a fault of this process.
    #[test]
    fn sealer_refusals_are_told_apart() {
        for (e, want) in [
            (SealError::SeedReused, "PqzSeedReused"),
            (SealError::Full, "PqzSealerUnusable"),
            (SealError::Refused, "InternalFault"),
            (SealError::NodeFault, "InternalFault"),
        ] {
            assert_eq!(seal_error(e).code(), want, "{e:?}");
        }
    }

    /// A lock left by a panic is its own error.
    #[test]
    fn a_poisoned_sealer_is_unusable() {
        let m = Mutex::new(());
        assert!(usable(&m).is_ok(), "control");
        let _ = std::thread::scope(|s| {
            s.spawn(|| {
                let _g = m.lock();
                panic!("a panic under the lock");
            })
            .join()
        });
        assert_eq!(usable(&m).err(), Some(Error::PqzSealerUnusable));
    }
}
