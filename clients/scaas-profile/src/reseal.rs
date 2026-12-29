// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The re-seal (spec §7.3, §7.6; CLI-UPR-0020, CLI-UPR-0025): `set_passphrase` (unprotected to protected), `change_passphrase` (a
//! new `DEK_p` under the new passphrase) and a raise of the KDF parameters (`change_passphrase` with the same passphrase and
//! the new parameters: a new `DEK_p` too) are one procedure, under the instance lock (the open profile holds it) and the
//! store write lock, held for the whole run:
//!
//! 1. the store write lock: every writer waits (at most 120 s, then `ProfileBusy`), then writes into the new generation;
//! 2. `profile.envelope.next` (the journal): `protected`, `gen` N+1, the new `kdf` and salt, the `pass` wrap of a new
//!    `DEK_p`, its `label`, no `platform`;
//! 3. every item of `g<N>/` sealed into `g<N+1>/` under the new keys, new manifests, tombstones dropped, all `fsync`ed;
//! 4. commit: the journal renamed over `profile.envelope`, the directory `fsync`ed, the store moved to `g<N+1>/` and its new
//!    keys (the old ones wiped), the anchor written, on a first protection the keychain's `protected` marker; the lock
//!    released;
//! 5. `g<N>/` removed (a migrated "default"'s plain `g0` too, only now).
//!
//! On a hidden profile the new passphrase first runs the duplicate search of spec §8 (a match other than the profile itself is
//! `ProfileNameTaken`), after the old one is checked and before any write.
//!
//! A failure before the commit removes `g<N+1>/`, then the journal; a crash there is rolled back at the next open (§7.3, in
//! `Profiles::open`). The rename is the commit: from it on the store is on `g<N+1>/` and the re-seal succeeds, every later
//! step best-effort (the next open finishes what failed). Under `test-hooks` a hook after each step can stop the run as if the process died.
use crate::envelope::{self, Envelope, Kdf, KdfParams, State, B64};
use crate::file::{self, mkdir, rev_of, MAX_BYTES};
use crate::hidden::{seal_label, search, taken, unchanged};
use crate::names::random_vec;
use crate::profile::{open_code, read_envelope, remove_dir, remove_file, sync_dir, OpenProfile};
use crate::settings::ProfileSettings;
use crate::{keychain_name, Error, Head, ProfileEvent};
use base64::Engine;
use scaas_ua::wallet::ProfileKeys;
use std::sync::Arc;

/// The journal of a re-seal (spec §5, §7.3).
pub(crate) const NEXT: &str = "profile.envelope.next";

/// The steps of a re-seal, a delete and a migration, after each of which a `test-hooks` hook may stop it (spec §17 G4, G10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// `profile.envelope.next` written
    Journal,
    /// `g<N+1>/` complete
    Generation,
    /// the journal renamed over `profile.envelope`
    Renamed,
    /// the store moved, the anchor and the marker written; `g<N>/` not yet removed
    Committed,
    /// delete: `p/<id>/` renamed to its tombstone
    Tombstone,
    /// delete: the row dropped
    RowDropped,
    /// delete: the keychain items removed; the tombstone not yet
    KeychainRemoved,
    /// migration: under the root lock and the legacy lock, "default" not yet created
    Migrating,
    /// migration step 1: "default" created with `migration: pending`, its row written
    MigrationCreated,
    /// migration step 2: one legacy item moved (after each), the overlay last
    MigrationMoved,
    /// import: the new profile complete in its `p/.tmp-*`, not yet committed
    ImportBuilt,
    /// platform unlock (`enable_platform`, `disable_platform`): before the store write lock (review A-5); the hook's answer
    /// is not used
    PlatformLocking,
    /// `rename`: before the store write lock (the carry-over of review A-5); `Profiles`' hook (an `OpenProfile` hook may
    /// itself rename)
    Renaming,
    /// `show`: before the store write lock (the carry-over of review A-5); `Profiles`' hook
    Showing,
    /// `hide`: between its read of the profile's name and its read of the envelope (the carry-over of review A-5);
    /// `Profiles`' hook
    Hiding,
}

/// A test hook: called after each step; `true` stops the re-seal there, the files left as they are.
#[cfg(feature = "test-hooks")]
pub(crate) type Hook = Box<dyn FnMut(Step) -> bool + Send>;

/// The profile passphrase's rule (spec §7.6), counted on its OpaqueString form, the one that is keyed: at least 8 characters,
/// not digits only (`ProfilePassphraseWeak`); not UTF-8, empty or holding a control character `Argument`.
pub(crate) fn check_passphrase(p: &[u8]) -> Result<(), Error> {
    let b = scaas_ua::wallet::passphrase_bytes(p).map_err(|_| Error::Argument)?;
    let s = std::str::from_utf8(&b).map_err(|_| Error::Argument)?;
    if s.chars().count() < 8 || s.chars().all(|c| c.is_ascii_digit()) {
        return Err(Error::ProfilePassphraseWeak);
    }
    Ok(())
}

/// A KDF run's refusal: argon2's allocation failure `ProfileKdfOutOfMemory`, a wrong passphrase `ProfileOpen`.
pub(crate) fn kdf_code(e: scaas_ua::wallet::Error) -> Error {
    match e {
        scaas_ua::wallet::Error::Argument => Error::Argument,
        e => open_code(e),
    }
}

/// The marker of [`OpenProfile::set_passphrase`] on a migrated "default" holding a keystore (owner 2026-11-28, review G-3):
/// the caller showed the seeds being moved (the SDK: their labels and count from the keystore's public fields) and the user
/// confirmed them.
#[derive(Debug, Clone, Copy)]
pub struct ConfirmMigratedKeystore {}

impl OpenProfile {
    /// Protects an unprotected profile under `passphrase` (spec §7.3, §7.6): `kdf` (default 64 MiB / 3) within the bounds
    /// (`ProfileFormat`) and this device's maximum (`ProfileKdfTooLarge`) and the passphrase rule (`ProfilePassphraseWeak`),
    /// both before any KDF; `keep_settings` the `settings` item's bytes to seal (what the user kept of the shown settings; the
    /// SDK computes them), `None` drops it. A protected profile is `Argument` (it never returns to unprotected). A migrated
    /// "default" (`migration: pending`) holding a `keystore` needs `migrated`, the caller's word that the user confirmed the
    /// seeds being moved (owner 2026-11-28, review G-3), else `ConfirmationMissing`, before any KDF, nothing written.
    pub fn set_passphrase(
        &self,
        passphrase: &[u8],
        kdf: Option<KdfParams>,
        keep_settings: Option<&[u8]>,
        migrated: Option<ConfirmMigratedKeystore>,
    ) -> Result<(), Error> {
        // a keystore that does not read counts as one (fail closed)
        let keystore = self.core.get(crate::ProfilePart::Sdk, "keystore");
        if migrated.is_none() && self.core.migration_pending() && !matches!(keystore, Ok(None)) {
            return Err(Error::ConfirmationMissing);
        }
        // the settings kept must read back (review E-4): what `parse` refuses is `Argument`, before any KDF
        if let Some(b) = keep_settings {
            if b.len() > MAX_BYTES || rev_of(b) == u64::MAX || ProfileSettings::parse(b).is_err() {
                return Err(Error::Argument);
            }
        }
        self.reseal(None, passphrase, kdf, keep_settings)
    }

    /// A new passphrase on a protected profile (spec §7.3): `old` checked against the `pass` wrap (`ProfileOpen`), then every
    /// item re-sealed under a new `DEK_p`. `kdf` `None` keeps the parameters; the same passphrase with new parameters is the
    /// raise of the KDF parameters. An unprotected profile is `Argument`.
    pub fn change_passphrase(
        &self,
        old: &[u8],
        new: &[u8],
        kdf: Option<KdfParams>,
    ) -> Result<(), Error> {
        self.reseal(Some(old), new, kdf, None)
    }

    fn reseal(
        &self,
        old: Option<&[u8]>,
        pass: &[u8],
        kdf: Option<KdfParams>,
        keep: Option<&[u8]>,
    ) -> Result<(), Error> {
        let core = &self.core;
        let dir = core.dir().to_path_buf();
        let info = self.info();
        core.live()?;
        let (env, bytes) = read_envelope(&dir, &info.id)?.ok_or(Error::ProfileFormat)?;
        if (env.state == State::Protected) != old.is_some() || env.gen != core.gen() {
            return Err(Error::Argument);
        }
        check_passphrase(pass)?;
        let params = match (kdf, &env.kdf) {
            (Some(k), _) => k,
            (None, Some(k)) => KdfParams {
                m_kib: u32::try_from(k.m).map_err(|_| Error::ProfileFormat)?,
                t: u32::try_from(k.t).map_err(|_| Error::ProfileFormat)?,
            },
            (None, None) => KdfParams::DEFAULT,
        };
        let new_kdf = Kdf {
            alg: "argon2id".into(),
            v: 1,
            m: params.m_kib.into(),
            t: params.t.into(),
            p: 4,
            salt: B64.encode(&random_vec(16)?[..]),
        };
        let (argon, salt) = new_kdf.check(self.kdf_max_kib)?;
        // the old passphrase's check and a hidden profile's duplicate search run before the store write lock (review F-5);
        // the envelope is read again under it
        if let Some(old) = old {
            self.check_pass(&env, old)?;
        }
        // spec §8: a hidden profile's new passphrase first runs the duplicate search (a match other than itself is taken);
        // hidden is the sealed label's flag, never the hint on disk (review G-2)
        if info.hidden {
            let p = dir.parent().ok_or(Error::VaultIo)?;
            let found = search(p, &self.heavy, self.kdf_max_kib, &info.name, pass)?;
            taken(found, &info.id)?;
        }
        let w = core.write_lock()?;
        let env = unchanged(core, &info.id, &bytes)?;
        let gen = env.gen.checked_add(1).ok_or(Error::ProfileFormat)?;
        // spec §12 step 3: a migrated "default"'s `migration: pending` ends with its seal (controller call UP9)
        let mut next = Envelope {
            state: State::Protected,
            migration: None,
            rev: env.rev.checked_add(1).ok_or(Error::ProfileFormat)?,
            gen,
            kdf: Some(new_kdf),
            platform: None,
            name: (!info.hidden).then(|| info.name.clone()),
            ..env.clone()
        };
        let keys = Arc::new(ProfileKeys::new());
        keys.create_dek().map_err(kdf_code)?;
        next.label = Some(seal_label(
            &keys,
            &info.id,
            next.rev,
            &info.name,
            info.hidden,
            None,
        )?);
        let wrap = {
            let _heavy = self.heavy.acquire();
            keys.wrap_pass(pass, &salt, argon, &next.public_json()?)
                .map_err(kdf_code)?
        };
        next.pass = Some(B64.encode(wrap));
        let bytes = next.json()?;
        let gdir = dir.join(format!("g{gen}"));
        if std::fs::symlink_metadata(&gdir).is_ok() {
            return Err(Error::ProfileDamaged);
        }
        // steps 2 and 3; a failure removes `g<N+1>/`, then the journal (a stop by the test hook leaves them)
        let staged = (|| {
            file::write(&dir, &dir.join(NEXT), &bytes)?;
            if self.died(Step::Journal) {
                return Ok(true);
            }
            mkdir(&gdir)?;
            core.reseal_into(gen, &keys, keep)?;
            Ok(self.died(Step::Generation))
        })();
        match staged {
            Ok(false) => {}
            Ok(true) => return Err(Error::VaultIo),
            Err(e) => {
                let _ = remove_dir(&gdir).and_then(|()| remove_file(&dir.join(NEXT)));
                keys.lock();
                return Err(e);
            }
        }
        // step 4: the commit. The rename is the commit (review A-2): from it on the profile is the new generation, so the
        // store moves to it whatever follows, and every later step is best-effort and the re-seal succeeds (an anchor not
        // written follows at the next open, a missing marker is written at the next protected open, a `g<N>/` left is
        // removed at the next open)
        std::fs::rename(dir.join(NEXT), dir.join(envelope::FILE)).map_err(|_| Error::VaultIo)?;
        let _ = sync_dir(&dir);
        if self.died(Step::Renamed) {
            return Err(Error::VaultIo);
        }
        let _ = core.commit(gen, keys, Head::of(next.rev, &bytes));
        if let (Some(kc), State::Unprotected) = (&self.keychain, env.state) {
            let _ = kc.put(&keychain_name(&info.id, "protected"), b"1");
        }
        // spec §7.6: a passphrase change and a KDF raise drop the platform wrap (the new envelope has none) and its key; a
        // failed delete is said (review A-7, plan W7), and the next protected open removes the item
        if let (Some(kc), Some(_)) = (&self.keychain, &env.platform) {
            if kc
                .delete_if_there(&keychain_name(&info.id, "unlock"))
                .is_err()
            {
                core.event(ProfileEvent::ProfileKeychainStale);
            }
        }
        if self.died(Step::Committed) {
            return Err(Error::VaultIo);
        }
        drop(w);
        // step 5
        let _ = remove_dir(&dir.join(format!("g{}", env.gen))).and_then(|()| sync_dir(&dir));
        Ok(())
    }

    /// Whether `passphrase` opens this open, protected profile's `pass` wrap (one Argon2id run, nothing written): `ProfileOpen`
    /// when it does not, `ProfilePassphraseRequired` on an unprotected profile, `ProfileLocked` after lock. A caller's check
    /// before work the call it precedes would refuse (review B-5: the platform key asked for only after it).
    pub fn verify_passphrase(&self, passphrase: &[u8]) -> Result<(), Error> {
        self.core.live()?;
        if !self.core.protected() {
            return Err(Error::ProfilePassphraseRequired);
        }
        let (env, _) =
            read_envelope(self.core.dir(), &self.info().id)?.ok_or(Error::ProfileFormat)?;
        self.check_pass(&env, passphrase)
    }

    /// Whether `passphrase` opens this profile's `pass` wrap in `env` to the held `DEK_p` (one Argon2id run in the heavy
    /// limiter, the bounds first): `ProfileOpen` when it does not.
    pub(crate) fn check_pass(&self, env: &Envelope, passphrase: &[u8]) -> Result<(), Error> {
        let k = env.kdf.as_ref().ok_or(Error::ProfileFormat)?;
        let (a, s) = k.check(self.kdf_max_kib)?;
        let wrap = B64
            .decode(env.pass.as_deref().unwrap_or_default())
            .map_err(|_| Error::ProfileFormat)?;
        let keys = self.core.keys().ok_or(Error::ProfileFormat)?;
        let _heavy = self.heavy.acquire();
        keys.check_pass(passphrase, &s, a, &env.public_json()?, &wrap)
            .map_err(kdf_code)
    }

    #[cfg(feature = "test-hooks")]
    pub(crate) fn died(&self, step: Step) -> bool {
        let mut h = self
            .hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        h.as_mut().is_some_and(|f| f(step))
    }

    #[cfg(not(feature = "test-hooks"))]
    pub(crate) fn died(&self, _: Step) -> bool {
        false
    }
}

/// Test-only hooks (feature `test-hooks`, never in a release build).
#[cfg(feature = "test-hooks")]
impl OpenProfile {
    /// `f` runs after each step of the next re-seals; `true` stops the re-seal there as if the process died (it returns
    /// `VaultIo`, the files left as they are). It may also block (a stalled re-seal holding the store write lock).
    pub fn reseal_hook(&self, f: Box<dyn FnMut(Step) -> bool + Send>) {
        *self
            .hook
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(f);
    }
}
