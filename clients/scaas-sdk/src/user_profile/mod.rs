// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `user_profile` (feature `user-profile`; spec docs/superpowers/specs/2026-11-27-user-profiles.md, rules CLI-UPR-* of
//! docs/clients/scaas-sdk.md §12): many protected local profiles. The store is the crate `scaas-profile` (owner
//! 2026-11-27, CLI-UPR-0002's Change: an app's build without the SDK holds a profile with it); this module adds what needs the
//! SDK. Built: the store's `SecureStore` face ([`PartStore`]) and the mapping of its codes (plan UP5); the profiles over the
//! crate ([`UserProfiles`]), an open profile's `Sdk`, stores and lock ([`UserProfile`]), `Sdk::close` at lock, the events
//! (plan UP6); the re-seal's calls and the refusal of every secret-creating call on an unprotected profile's `Sdk` (plan
//! UP7); hidden profiles: `create_hidden`, `open_hidden`, `hide`, `show`, `rename` (plan UP8); delete with the seeds' backups
//! checked, `delete_locked`, `rebuild_index`, the migration of the CLI's store into "default" and the refusal of every vault
//! call on it until it is sealed (plan UP9); the settings with the rule of spec §7.7, export, and import in two calls with
//! the keystore checked by the SDK's parser and `sdk.state`'s operations marked `imported` (plan UP10); wave 2: part
//! `pqchat`'s raw face [`UserProfile::pqchat_part`] (W1), the closers of [`UserProfile::on_lock`] and
//! [`UserProfile::matrix_store`] (W2), platform unlock (W3b), the settings applied to the chain profiles at
//! [`UserProfile::sdk`] (`apply`, W6). The calls added in wave 2 are Rust-only until plan W7's bindings. UNAUDITED.
pub use scaas_profile::settings::{
    Caps, ChainSettings, CredentialKind, CredentialRef, Endpoint, EndpointList, ReviewItem, Setting,
};
pub use scaas_profile::{
    check_name, keychain_name, name_key, same_name, Anchor, ConfirmDeleteUnreadable,
    ConfirmPurgeTombstones, ConfirmRebuildIndex, Core, CoreOpen, Error, Head, HiddenMatch, Item,
    KdfParams, Manifest, MatrixStore, Plain, ProfileEvent, ProfileInfo as UserProfileInfo,
    ProfileKeychain, ProfilePart, ProfileSettings, RawPart, Step, Verdict, WriteGuard, PART_MAX,
};

use crate::error::SdkError;
use crate::platform::Authenticator;
use crate::vault::store::blocking;
use crate::vault::{
    FileStore, Keystore, SecureStore, StoreError, StoreLock, StorePolicy, StoredItem, HEAD,
    KEYSTORE,
};
use crate::{ChainProfile, Clock, Event, GasTable, Limits, RuntimeChoice, Sdk, SdkConfig};
use async_trait::async_trait;
use scaas_profile::{OpenProfile, PoolTree, Profiles};

use scaas_ua::wallet::SecretBytes;
use std::sync::Arc;
use zeroize::Zeroizing;

mod apply;

/// What [`UserProfiles::new`] takes (spec §11).
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
pub struct ProfilesConfig {
    /// the profile root, a directory on every platform (on mobile the app's private directory)
    pub root: String,
    /// anchors and the `protected` marker; `None`: files beside the profile (spec §7.2)
    pub keychain: Option<Arc<dyn ProfileKeychain>>,
    /// the authenticator every profile's `Sdk` gets
    pub authenticator: Option<Arc<dyn Authenticator>>,
    /// every profile's `Sdk` limits; `max_concurrent_heavy` is also the profiles' own Argon2id limiter
    pub limits: Limits,
    /// this device's largest Argon2id memory in KiB (spec §7.5): 1,048,576 (1 GiB) on a desktop, 262,144 (256 MiB) on a phone
    /// and in a browser; the default is the desktop's, so a mobile app sets it (a binding's caller always states it: review D-1)
    pub kdf_max_kib: u32,
    /// the CLI's data directory of today's single store (spec §12), migrated into "default" at start; the caller computes it
    /// (the SDK reads no environment)
    pub legacy: Option<String>,
    /// the CLI's overlay (`$XDG_CONFIG_HOME/scaas/overlay.json`, else `~/.config/scaas/overlay.json`), moved into "default"'s
    /// settings by the migration; the caller computes it
    pub legacy_overlay: Option<String>,
    /// whether an open writes the index's `last` (spec §6, §13; review E-5): true by default (an app, a TUI instance); the CLI
    /// sets false (it never follows `last`, so it never writes it)
    pub write_last: bool,
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl ProfilesConfig {
    /// `root` with no keychain, no authenticator, the default limits and the desktop KDF maximum.
    pub fn new(root: String) -> ProfilesConfig {
        ProfilesConfig {
            root,
            keychain: None,
            authenticator: None,
            limits: Limits::default(),
            kdf_max_kib: KdfParams::MAX_KIB,
            legacy: None,
            legacy_overlay: None,
            write_last: true,
        }
    }
}

/// `delete`'s name typed again (spec §10), compared by `name_key`.
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct ConfirmDeleteProfile {
    pub name: Arc<SecretBytes>,
}

/// The second marker of `delete`, for a profile holding a seed whose backup is `pending` (the crate's: the store refuses a
/// delete of a profile holding a keystore without it, review E-3).
pub use scaas_profile::ConfirmDeleteUnbacked;

/// What a delete loses (spec §10): the seeds of the profile's keystore and how many have no backup (`backup: pending`).
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeletePreview {
    pub seeds: u32,
    pub unbacked: u32,
}

/// The seeds a migrated "default" moves into the profile at `set_passphrase` (owner 2026-11-28, review G-3), from the keystore's
/// public fields: their count and labels, shown to the user before sealing.
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigratedSeeds {
    pub seeds: u32,
    pub labels: Vec<String>,
}

/// `set_passphrase`'s confirm of a migrated "default"'s seeds: the count the user was shown ([`UserProfile::migrated_seeds`]).
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfirmMigratedSeeds {
    pub seeds: u32,
}

/// `export`'s name typed again (spec §10.1), compared by `name_key`.
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct ConfirmExportProfile {
    pub name: Arc<SecretBytes>,
}

/// Where an export goes (spec §10.1): a new file at a path (native); the share sheet of mobile and wasm is wave 2.
// FRB: the Dart surface takes the path itself (freezed 4 generates a broken `copyWith` for a one-variant union)
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ExportTarget {
    Path(String),
}

/// An import's file: a path, or its bytes (at most the file bound, [`scaas_profile::FILE_MAX`]).
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ImportSource {
    Path(String),
    Bytes(Vec<u8>),
}

/// What [`UserProfiles::import`] applies: the review's settings confirmed by item id, and the new passphrase's KDF
/// parameters (`None`: 64 MiB / 3).
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
pub struct ImportChoices {
    pub confirm: Vec<u32>,
    pub kdf: Option<KdfParams>,
}

/// An opened export (spec §10.1): the store's review (its payload in memory only, wiped at drop) with the seed and account
/// counts of its keystore. No `Debug`.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct ImportReview {
    review: scaas_profile::ImportReview,
    // read through `seeds()` / `accounts()`: a public field gave FRB setters on the counts the user confirms (review D-6)
    seeds: u32,
    accounts: u32,
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl ImportReview {
    /// The seeds of its keystore.
    pub fn seeds(&self) -> u32 {
        self.seeds
    }

    /// The accounts of its keystore.
    pub fn accounts(&self) -> u32 {
        self.accounts
    }

    pub fn name(&self) -> &str {
        self.review.name()
    }

    pub fn hidden(&self) -> bool {
        self.review.hidden()
    }

    /// What the user is told before the import: [`crate::OTHER_STORE`], of any export.
    pub fn warnings(&self) -> Vec<String> {
        vec![crate::OTHER_STORE.into()]
    }

    /// Every setting with its item id; the kept ones marked (credential references are never listed).
    pub fn settings(&self) -> Vec<ReviewItem> {
        self.review.settings()
    }

    /// The item ids (ascending) of its endpoints over plain `http`. Rust-only.
    pub fn plain_http(&self) -> Vec<u32> {
        self.review.plain_http()
    }
}

const STATE: &str = "sdk.state";

/// How a protected profile opens (spec §11): its passphrase, typed, or its platform wrap through the configured
/// authenticator's platform secret (plan W3b, spec §7.6).
#[cfg_attr(frb_expand, doc = frb_hint!(non_opaque))]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum ProfileUnlock {
    Passphrase(Arc<SecretBytes>),
    Platform,
}

/// The platform secret of profile `id`'s key `scaas.profile.<id>.unlock` with `salt`, written by `auth` into a fresh 32-byte
/// secret: `AuthenticatorRefused` for no authenticator, a refusal or a secret the app never wrote (all zero, `prf.rs`).
async fn platform_secret(
    auth: &Option<Arc<dyn Authenticator>>,
    id: &str,
    salt: Vec<u8>,
    policy: Option<crate::platform::KeyPolicy>,
) -> Result<Arc<SecretBytes>, SdkError> {
    let auth = auth.clone().ok_or(SdkError::AuthenticatorRefused)?;
    let out = Arc::new(SecretBytes::new(32)?);
    let reason = match policy {
        Some(_) => "enable profile unlock",
        None => "unlock profile",
    };
    auth.platform_secret(
        keychain_name(id, "unlock"),
        salt,
        reason.into(),
        policy,
        out.clone(),
    )
    .await
    .map_err(|_| SdkError::AuthenticatorRefused)?;
    crate::vault::prf::written(&out)?;
    Ok(out)
}

/// What [`UserProfile::sdk`] takes: the store and the authenticator are the profile's.
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
pub struct ProfileSdkConfig {
    pub chain_profiles: Vec<ChainProfile>,
    pub rp_id: Option<String>,
    pub runtime: RuntimeChoice,
    pub clock: Option<Clock>,
    pub gas_tables: Vec<GasTable>,
    /// this `Sdk`'s limits (ARCH-POS-0033); `None` the profiles' ([`ProfilesConfig::limits`]); either way the profile's settings
    /// only lower them
    pub limits: Option<Limits>,
}

/// A crate call on a blocking thread, its code the SDK's.
async fn run<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, Error> + Send + 'static,
) -> Result<T, SdkError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|_| SdkError::Internal)?
        .map_err(SdkError::from)
}

/// A crate event as the SDK's of the same name.
fn event(e: ProfileEvent) -> Event {
    match e {
        ProfileEvent::ProfileIndexMismatch => Event::ProfileIndexMismatch,
        ProfileEvent::ProfileRollback => Event::ProfileRollback,
        ProfileEvent::ProfileDamaged => Event::ProfileDamaged,
        ProfileEvent::ProfileKeychainStale => Event::ProfileKeychainStale,
    }
}

/// The profiles of one root (spec §10, §11). No `Debug`.
pub struct UserProfiles {
    profiles: Arc<Profiles>,
    authenticator: Option<Arc<dyn Authenticator>>,
    limits: Limits,
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl UserProfiles {
    /// Start (spec §10): the root checked, the journal, the clean-up, the index rebuilt when lost; first run "default".
    pub async fn new(config: ProfilesConfig) -> Result<Arc<UserProfiles>, SdkError> {
        let mut c = scaas_profile::ProfilesConfig::new(config.root.into());
        c.keychain = config.keychain;
        c.kdf_max_kib = config.kdf_max_kib;
        c.max_concurrent_heavy = config.limits.max_concurrent_heavy as usize;
        c.legacy = config.legacy.map(Into::into);
        c.legacy_overlay = config.legacy_overlay.map(Into::into);
        c.write_last = config.write_last;
        let profiles = Arc::new(run(move || Profiles::new(c)).await?);
        Ok(Arc::new(UserProfiles {
            profiles,
            authenticator: config.authenticator,
            limits: config.limits,
        }))
    }

    /// The visible profiles.
    pub async fn list(&self) -> Result<Vec<UserProfileInfo>, SdkError> {
        let p = self.profiles.clone();
        run(move || p.list()).await
    }

    /// A new unprotected profile.
    pub async fn create(&self, name: String) -> Result<UserProfileInfo, SdkError> {
        let p = self.profiles.clone();
        run(move || p.create(&name)).await
    }

    /// Opens profile `id` (spec §10 "open"): a protected one with its passphrase (`Argument` without one).
    pub async fn open(
        &self,
        id: String,
        unlock: Option<ProfileUnlock>,
    ) -> Result<Arc<UserProfile>, SdkError> {
        let p = self.profiles.clone();
        let secret = match unlock {
            Some(ProfileUnlock::Platform) => {
                let (q, i) = (p.clone(), id.clone());
                let salt = run(move || q.platform_salt(&i)).await?;
                let salt = salt.ok_or(SdkError::ProfileOpen)?;
                Some(platform_secret(&self.authenticator, &id, salt, None).await?)
            }
            _ => None,
        };
        let open = run(move || match (unlock, secret) {
            (_, Some(s)) => s.with(|b| p.open_platform(&id, b)),
            (Some(ProfileUnlock::Passphrase(pass)), _) => pass.with(|b| p.open(&id, Some(b))),
            _ => p.open(&id, None),
        })
        .await?;
        Ok(self.profile(open))
    }

    /// A new hidden profile, open (spec §8): its name and passphrase typed; `kdf` `None` the default (64 MiB / 3).
    /// `ProfileNameTaken` (a hidden profile with this name and passphrase), `ProfileHiddenLimit`, `ProfileLimit`,
    /// `ProfilePassphraseWeak`, `ProfileNameInvalid`. Writes no index byte.
    pub async fn create_hidden(
        &self,
        name: Arc<SecretBytes>,
        passphrase: Arc<SecretBytes>,
        kdf: Option<KdfParams>,
    ) -> Result<Arc<UserProfile>, SdkError> {
        let p = self.profiles.clone();
        let open = run(move || name.with2(&passphrase, |n, s| p.create_hidden(n, s, kdf))).await?;
        Ok(self.profile(open))
    }

    /// Opens a hidden profile by its name and passphrase (spec §8): the counted search over the profile directories;
    /// `ProfileOpen` for every failure but `ProfileInUse`, `ProfileSearchTooLarge`, `ProfileKdfOutOfMemory` and
    /// `ProfileHiddenAmbiguous` (two or more match: [`UserProfiles::hidden_matches`], owner 2026-11-28).
    pub async fn open_hidden(
        &self,
        name: Arc<SecretBytes>,
        passphrase: Arc<SecretBytes>,
    ) -> Result<Arc<UserProfile>, SdkError> {
        let p = self.profiles.clone();
        let open = run(move || name.with2(&passphrase, |n, s| p.open_hidden(n, s))).await?;
        Ok(self.profile(open))
    }

    /// The hidden profiles `name` and `passphrase` open, as opaque choices (owner 2026-11-28; after `open_hidden`'s
    /// `ProfileHiddenAmbiguous`): their place and creation time, no id; none opened.
    pub async fn hidden_matches(
        &self,
        name: Arc<SecretBytes>,
        passphrase: Arc<SecretBytes>,
    ) -> Result<Vec<HiddenMatch>, SdkError> {
        let p = self.profiles.clone();
        run(move || name.with2(&passphrase, |n, s| p.hidden_matches(n, s))).await
    }

    /// Opens the hidden profile `choice` names among those `name` and `passphrase` open (owner 2026-11-28): the search run
    /// again, a choice that no longer holds `ProfileOpen`.
    pub async fn open_hidden_match(
        &self,
        name: Arc<SecretBytes>,
        passphrase: Arc<SecretBytes>,
        choice: HiddenMatch,
    ) -> Result<Arc<UserProfile>, SdkError> {
        let p = self.profiles.clone();
        let open =
            run(move || name.with2(&passphrase, |n, s| p.open_hidden_match(n, s, choice))).await?;
        Ok(self.profile(open))
    }

    /// Deletes the visible profile `id` without opening it (spec §10, a lost passphrase): its name typed again and
    /// `ConfirmDeleteUnreadable` (the client said the data cannot be opened and is lost). `ProfileInUse`, `ProfileUnknown`
    /// (also a hidden profile: no call deletes it by id), `ConfirmationMissing`.
    pub async fn delete_locked(
        &self,
        id: String,
        confirm: ConfirmDeleteProfile,
        unreadable: ConfirmDeleteUnreadable,
    ) -> Result<(), SdkError> {
        let p = self.profiles.clone();
        run(move || confirm.name.with(|n| p.delete_locked(&id, n, unreadable))).await
    }

    /// The index rebuilt from the envelopes on demand (spec §6).
    pub async fn rebuild_index(&self, confirm: ConfirmRebuildIndex) -> Result<(), SdkError> {
        let p = self.profiles.clone();
        run(move || p.rebuild_index(confirm)).await
    }

    /// Every tombstone marker removed (owner 2026-11-28, review G-1): a profile directory put back under a deleted id is
    /// refused (`ProfileRollback`) until this call, after which it opens again.
    pub async fn purge_tombstones(&self, confirm: ConfirmPurgeTombstones) -> Result<(), SdkError> {
        let p = self.profiles.clone();
        run(move || p.purge_tombstones(confirm)).await
    }

    /// Opens an export (spec §10.1, the first call): read and verified whole in memory, nothing written; its keystore checked
    /// by the SDK's parser and its seeds and accounts counted; its `sdk.state`, whose operations the store marked `imported`,
    /// read by the SDK's own parser of the item (review C-5). Every refusal is
    /// `ProfileImportOpen` (the store's local reason: `last_import_refusal`), but `ProfileKdfTooLarge` and
    /// `ProfileKdfOutOfMemory`.
    pub async fn import_preview(
        &self,
        source: ImportSource,
        export_passphrase: Arc<SecretBytes>,
    ) -> Result<Arc<ImportReview>, SdkError> {
        let p = self.profiles.clone();
        let r = run(move || {
            export_passphrase.with(|e| match &source {
                ImportSource::Path(s) => {
                    p.import_preview(scaas_profile::ImportSource::Path(s.as_ref()), e)
                }
                ImportSource::Bytes(b) => {
                    p.import_preview(scaas_profile::ImportSource::Bytes(b), e)
                }
            })
        })
        .await?;
        let ks = match r.item(KEYSTORE) {
            Some(b) => Keystore::parse(b).map_err(|_| SdkError::ProfileImportOpen)?,
            None => Keystore::default(),
        };
        if let Some(b) = r.item(STATE) {
            crate::op::state::check(b).map_err(|_| SdkError::ProfileImportOpen)?;
        }
        let n = |c: usize| u32::try_from(c).unwrap_or(u32::MAX);
        Ok(Arc::new(ImportReview {
            seeds: n(ks.seeds.len()),
            accounts: n(ks.seeds.iter().map(|s| s.accounts.len()).sum()),
            review: r,
        }))
    }

    /// Imports a reviewed export (spec §10.1, the second call) as a new protected profile under `profile_passphrase` (a new
    /// id; `name` `None`: the file's), with the settings kept without a confirm and those `choices` confirms by item id, never
    /// a credential reference. Not opened. `ProfilePassphraseWeak`, `ProfileNameTaken`, `ProfileLimit`, `ProfileHiddenLimit`.
    pub async fn import(
        &self,
        review: Arc<ImportReview>,
        choices: ImportChoices,
        profile_passphrase: Arc<SecretBytes>,
        name: Option<String>,
    ) -> Result<UserProfileInfo, SdkError> {
        let p = self.profiles.clone();
        // a hidden one's name: wiped when the call is done
        let name = name.map(Zeroizing::new);
        run(move || {
            profile_passphrase.with(|s| {
                let name = name.as_ref().map(|n| n.as_bytes());
                p.import(&review.review, &choices.confirm, s, name, choices.kdf)
            })
        })
        .await
    }

    fn profile(&self, open: OpenProfile) -> Arc<UserProfile> {
        Arc::new(UserProfile {
            open: Arc::new(open),
            profiles: self.profiles.clone(),
            sdk: tokio::sync::Mutex::new(None),
            authenticator: self.authenticator.clone(),
            limits: self.limits.clone(),
            closers: std::sync::Mutex::new(Some(vec![])),
        })
    }

    /// The events since the last call (no id, no name).
    pub fn events(&self) -> Vec<Event> {
        self.profiles
            .drain_events()
            .into_iter()
            .map(event)
            .collect()
    }
}

/// An open profile (spec §11): its `Sdk`, its stores, its lock. No `Debug`. Call `lock` when done with it (wave-2 review D-4): a
/// profile object a garbage-collected language drops without it keeps the instance lock until its last handle is collected,
/// so a re-open is `ProfileInUse` meanwhile.
pub struct UserProfile {
    open: Arc<OpenProfile>,
    profiles: Arc<Profiles>,
    sdk: tokio::sync::Mutex<Option<Arc<Sdk>>>,
    authenticator: Option<Arc<dyn Authenticator>>,
    limits: Limits,
    /// the closers of [`UserProfile::on_lock`]; `None` once `lock` or `delete` began (review D-4: one taking, so a closer
    /// registered later is refused, never kept unrun)
    closers: std::sync::Mutex<Option<Vec<Closer>>>,
}

/// What [`UserProfile::on_lock`] keeps: a future run once at lock.
type Closer = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// The bound of one closer at `lock` and `delete` (review D-5): the Matrix client's `close` waits at most 5 s for its setup
/// task and 5 s for its store files.
const CLOSER_BOUND: std::time::Duration = std::time::Duration::from_secs(15);

type Closers = std::sync::Mutex<Option<Vec<Closer>>>;

fn closers(m: &Closers) -> std::sync::MutexGuard<'_, Option<Vec<Closer>>> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Drop for UserProfile {
    /// Dropped without `lock` (review C-4: its `Sdk` may keep the store open): the closers left spawned on the caller's
    /// runtime.
    fn drop(&mut self) {
        let all = closers(&self.closers).take().unwrap_or_default();
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            for c in all {
                h.spawn(c);
            }
        }
    }
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl UserProfile {
    /// The `Sdk` on this profile (its part `sdk` the store); a second call returns the same `Sdk`, opened with the first call's
    /// config: a later call's config, its limits too, is not read (wave-2 review B-7; lock and open the profile again to change
    /// them). `ProfileLocked` after lock.
    pub async fn sdk(&self, config: ProfileSdkConfig) -> Result<Arc<Sdk>, SdkError> {
        let mut held = self.sdk.lock().await;
        self.open.core().live()?;
        if let Some(s) = held.as_ref() {
            return Ok(s.clone());
        }
        // review E-7: the profile's settings applied to the chain profiles and the limits; review H-1: an unprotected
        // profile's only where they strengthen; review B-8: a credential file's read on a blocking thread
        let open = self.open.clone();
        let (mut chain_profiles, mut limits) = (
            config.chain_profiles,
            config.limits.unwrap_or_else(|| self.limits.clone()),
        );
        let (chain_profiles, limits) = tokio::task::spawn_blocking(move || {
            let s = open.settings()?;
            apply::apply(
                &s,
                &mut chain_profiles,
                &mut limits,
                open.core().protected(),
            )?;
            Ok::<_, SdkError>((chain_profiles, limits))
        })
        .await
        .map_err(|_| SdkError::Internal)??;
        let s = Sdk::open(SdkConfig {
            chain_profiles,
            store: PartStore::new(self.open.core().clone(), ProfilePart::Sdk)?,
            authenticator: self.authenticator.clone(),
            rp_id: config.rp_id,
            runtime: config.runtime,
            limits,
            clock: config.clock,
            gas_tables: config.gas_tables,
        })
        .await?;
        // the gate of spec §7.6: while the profile is unprotected, every secret-creating call is `ProfilePassphraseRequired`;
        // the `Sdk` holds the open profile, so its instance lock lives as long as the `Sdk` (review C-4)
        let _ = s.profile.set(self.open.clone());
        *held = Some(s.clone());
        Ok(s)
    }

    /// The seeds a migrated "default" (`migration: pending`, a keystore moved in) would seal at `set_passphrase` (owner
    /// 2026-11-28, review G-3): their count and labels from the keystore as stored (no unlock); `None` for any other profile.
    pub async fn migrated_seeds(&self) -> Result<Option<MigratedSeeds>, SdkError> {
        let core = self.open.core().clone();
        if !core.migration_pending() || core.protected() {
            return Ok(None);
        }
        let Some((pt, _)) = run(move || core.get(ProfilePart::Sdk, KEYSTORE)).await? else {
            return Ok(None);
        };
        let ks = Keystore::parse(&pt)?;
        Ok(Some(MigratedSeeds {
            seeds: u32::try_from(ks.seeds.len()).unwrap_or(u32::MAX),
            labels: ks.seeds.into_iter().map(|e| e.label).collect(),
        }))
    }

    /// Protects this unprotected profile under `passphrase` (spec §7.3, §7.6): `kdf` `None` the default (64 MiB / 3);
    /// `keep_settings` the `settings` item's bytes to seal (what the user kept of the settings shown), `None` drops them. A
    /// migrated "default" with a keystore needs `migrated`, the seed count the user confirmed of [`UserProfile::migrated_seeds`]
    /// (owner 2026-11-28, review G-3): `ConfirmationMissing` without it or for another count, nothing written. From the
    /// commit on, this profile's `Sdk` creates secrets. `ProfilePassphraseWeak`, `ProfileFormat` / `ProfileKdfTooLarge` (the
    /// parameters), `Argument` on a protected profile, `ProfileBusy`, `ProfileKdfOutOfMemory`.
    pub async fn set_passphrase(
        &self,
        passphrase: Arc<SecretBytes>,
        kdf: Option<KdfParams>,
        keep_settings: Option<Vec<u8>>,
        migrated: Option<ConfirmMigratedSeeds>,
    ) -> Result<(), SdkError> {
        let confirmed = match self.migrated_seeds().await? {
            None => None,
            Some(m) if migrated.is_some_and(|c| c.seeds == m.seeds) => {
                Some(scaas_profile::ConfirmMigratedKeystore {})
            }
            Some(_) => return Err(SdkError::ConfirmationMissing),
        };
        let open = self.open.clone();
        let keep = keep_settings.map(Zeroizing::new);
        run(move || {
            passphrase
                .with(|p| open.set_passphrase(p, kdf, keep.as_deref().map(|k| &k[..]), confirmed))
        })
        .await
    }

    /// A new passphrase (and a new `DEK_p`) on this protected profile (spec §7.3): `old` checked against the wrap
    /// (`ProfileOpen`); `kdf` `None` keeps the parameters, the same passphrase with new parameters raises them. Writers of
    /// every part wait for the commit, then write into the new generation. `Argument` on an unprotected profile.
    pub async fn change_passphrase(
        &self,
        old: Arc<SecretBytes>,
        new: Arc<SecretBytes>,
        kdf: Option<KdfParams>,
    ) -> Result<(), SdkError> {
        let open = self.open.clone();
        run(move || old.with2(&new, |o, n| open.change_passphrase(o, n, kdf))).await
    }

    /// Hides this protected, visible profile (spec §8): `passphrase` typed, checked against its wrap and used for the
    /// duplicate search (controller call UP8: the spec's `hide()` runs that search with the resulting name and passphrase);
    /// the public name and its row dropped, the label re-sealed hidden, the wraps untouched.
    pub async fn hide(&self, passphrase: Arc<SecretBytes>) -> Result<(), SdkError> {
        let (p, open) = (self.profiles.clone(), self.open.clone());
        run(move || passphrase.with(|s| p.hide(&open, s))).await
    }

    /// Turns on platform unlock of this open, protected, visible profile on this device (spec §7.6, O4, O11): `policy` must have
    /// `biometry_current_set` and `invalidated_by_enrollment` both (`Argument`, nothing asked); a hidden profile `Argument`;
    /// `passphrase` typed, checked against the wrap (`ProfileOpen`, nothing asked); then the authenticator's platform secret of the key
    /// `scaas.profile.<id>.unlock` under `policy` with a fresh 32-byte salt (`AuthenticatorRefused`: none, a refusal, a secret
    /// the app never wrote), then the `platform` wrap written. The client says first: "every fingerprint or face enrolled in
    /// this OS account opens this profile on this device". Rust-only until plan W7's bindings.
    pub async fn enable_platform_unlock(
        &self,
        passphrase: Arc<SecretBytes>,
        policy: crate::platform::KeyPolicy,
    ) -> Result<(), SdkError> {
        if !(policy.biometry_current_set && policy.invalidated_by_enrollment) {
            return Err(SdkError::Argument);
        }
        let info = self.open.info();
        self.open.core().live()?;
        if !info.protected {
            return Err(SdkError::ProfilePassphraseRequired);
        }
        if info.hidden {
            return Err(SdkError::Argument);
        }
        // review B-5: the passphrase checked before the authenticator is asked (no platform key made, no prompt, on a wrong
        // one); `enable_platform` checks it again under its lock
        let (open, pass) = (self.open.clone(), passphrase.clone());
        run(move || pass.with(|p| open.verify_passphrase(p))).await?;
        let salt = scaas_ua::wallet::ProfileKeys::random_bytes(32)?;
        let secret =
            platform_secret(&self.authenticator, &info.id, salt.to_vec(), Some(policy)).await?;
        let open = self.open.clone();
        run(move || passphrase.with(|p| secret.with(|s| open.enable_platform(p, &salt, s)))).await
    }

    /// Turns platform unlock off (spec §7.6): the `platform` wrap and the keychain item `scaas.profile.<id>.unlock` dropped.
    /// No passphrase. Rust-only until plan W7's bindings.
    pub async fn disable_platform_unlock(&self) -> Result<(), SdkError> {
        let open = self.open.clone();
        run(move || open.disable_platform()).await
    }

    /// Shows this hidden profile (spec §8): its public name and row written (`ProfileNameTaken` when a visible profile has
    /// the name). No passphrase.
    pub async fn show(&self) -> Result<(), SdkError> {
        let (p, open) = (self.profiles.clone(), self.open.clone());
        run(move || p.show(&open)).await
    }

    /// Renames this profile (spec §10): the label re-sealed, the wraps untouched; a visible one's hint and row (no
    /// passphrase); a hidden one needs `passphrase` (`Argument` without) for its duplicate search.
    pub async fn rename(
        &self,
        name: Arc<SecretBytes>,
        passphrase: Option<Arc<SecretBytes>>,
    ) -> Result<(), SdkError> {
        let (p, open) = (self.profiles.clone(), self.open.clone());
        run(move || {
            name.with(|n| match &passphrase {
                Some(s) => s.with(|s| p.rename(&open, n, Some(s))),
                None => p.rename(&open, n, None),
            })
        })
        .await
    }

    /// The seeds a delete loses (spec §10), from the keystore as stored (no unlock; a migrated "default"'s too).
    pub async fn delete_preview(&self) -> Result<DeletePreview, SdkError> {
        let core = self.open.core().clone();
        let ks = match run(move || core.get(ProfilePart::Sdk, KEYSTORE)).await? {
            Some((pt, _)) => Keystore::parse(&pt)?,
            None => Keystore::default(),
        };
        let n = |c: usize| u32::try_from(c).unwrap_or(u32::MAX);
        Ok(DeletePreview {
            seeds: n(ks.seeds.len()),
            unbacked: n(ks.seeds.iter().filter(|e| e.backup == "pending").count()),
        })
    }

    /// Deletes this profile (spec §10): with a seed whose backup is `pending` `unbacked` is required, and the name typed again
    /// (`ConfirmationMissing` for either, nothing changed); then the profile is locked as by [`UserProfile::lock`] (its closers,
    /// then its `Sdk` closed, in that order: review D-4) and removed by tombstone. The keychain items go with it. A store
    /// failure after that returns its code with the profile locked (the store's delete locks it first; review B-9).
    pub async fn delete(
        self: Arc<Self>,
        confirm: ConfirmDeleteProfile,
        unbacked: Option<ConfirmDeleteUnbacked>,
    ) -> Result<(), SdkError> {
        if self.delete_preview().await?.unbacked > 0 && unbacked.is_none() {
            return Err(SdkError::ConfirmationMissing);
        }
        let name = self.open.info().name;
        let typed = confirm
            .name
            .with(|t| std::str::from_utf8(t).is_ok_and(|t| scaas_profile::same_name(&name, t)));
        if !typed {
            return Err(SdkError::ConfirmationMissing);
        }
        self.run_closers().await;
        if let Some(s) = self.sdk.lock().await.as_ref() {
            s.close().await;
        }
        let (p, open) = (self.profiles.clone(), self.open.clone());
        // the backups checked above: the store's own refusal of a profile holding a keystore is passed
        run(move || {
            confirm
                .name
                .with(|n| p.delete(&open, n, Some(ConfirmDeleteUnbacked {})))
        })
        .await
    }

    /// The profile's settings (spec §5): none stored, the defaults.
    pub async fn settings(&self) -> Result<ProfileSettings, SdkError> {
        let open = self.open.clone();
        run(move || open.settings()).await
    }

    /// Replaces the settings (spec §7.7): on a protected profile a change that could weaken it needs `passphrase`, typed
    /// (`Argument` without it, `ProfileOpen` when wrong); a change that only strengthens needs none. [`UserProfile::sdk`]
    /// applies them to the chain profiles and limits its `Sdk` opens with (review E-7); an open `Sdk` keeps those it opened with.
    pub async fn set_settings(
        &self,
        s: ProfileSettings,
        passphrase: Option<Arc<SecretBytes>>,
    ) -> Result<(), SdkError> {
        let open = self.open.clone();
        run(move || match &passphrase {
            Some(p) => p.with(|p| open.set_settings(&s, Some(p))),
            None => open.set_settings(&s, None),
        })
        .await
    }

    /// Exports this protected profile to a new file (spec §10.1): its name typed again (`ConfirmationMissing`), the export
    /// passphrase under the profile passphrase's rule (`ProfilePassphraseWeak`), the profile passphrase (`ProfileOpen`); an
    /// existing file or a symlink at the path `Argument`.
    pub async fn export(
        &self,
        confirm: ConfirmExportProfile,
        profile_passphrase: Arc<SecretBytes>,
        export_passphrase: Arc<SecretBytes>,
        kdf: Option<KdfParams>,
        target: ExportTarget,
    ) -> Result<(), SdkError> {
        let open = self.open.clone();
        let ExportTarget::Path(t) = target;
        run(move || {
            confirm.name.with(|n| {
                profile_passphrase.with2(&export_passphrase, |pp, xp| {
                    open.export(n, pp, xp, kdf, t.as_ref())
                })
            })
        })
        .await
    }

    /// The `SecureStore` face of part `part` for an app core (the part `profile` is the manifests' and no `ProfilePart`). The part
    /// `sdk` is the profile's own `Sdk`'s, reached only through [`UserProfile::sdk`]: `Argument` (review C-6); the part `pqchat`
    /// is the raw face's alone, [`UserProfile::pqchat_part`]: `Argument` (plan W1).
    pub fn part_store(&self, part: ProfilePart) -> Result<Arc<dyn SecureStore>, SdkError> {
        if matches!(part, ProfilePart::Sdk | ProfilePart::PqChat) {
            return Err(SdkError::Argument);
        }
        self.open.core().live()?;
        Ok(PartStore::new(self.open.core().clone(), part)?)
    }

    /// Part `pqchat` through the store's raw face (plan W1, review E-1): pqchat-core's `ProfileStore` is built over it (spec
    /// §11's `pqchat_store`, which would make the SDK depend on pqchat-core). The part's only writer: its stored rev is
    /// pqchat-core's revision. Rust-only; its calls are blocking work. `ProfileLocked` after lock (and every call of a handle
    /// taken before); `ProfilePassphraseRequired` on an unprotected profile (the part is sealed only; review C-2).
    pub fn pqchat_part(&self) -> Result<RawPart, SdkError> {
        let core = self.open.core();
        core.live()?;
        if !core.protected() {
            return Err(SdkError::ProfilePassphraseRequired);
        }
        Ok(RawPart::new(core.clone(), ProfilePart::PqChat))
    }

    /// Accepts the item `name` of `part` as it is stored after `Event::ProfileRollback` (spec §7.2: it reads, and writes to
    /// it are refused until the user accepts, as the keystore's `accept_rollback`): its manifest entry re-anchored at its
    /// current rev. An item not rolled back: nothing. Part `pqchat`: `Argument` (review H-2: a counter re-anchored below one
    /// used would be used twice, CTR-CHAT-0012; pqchat-core's remedy is `start_device` with a new device id), as the store's.
    pub async fn accept_rollback(&self, part: ProfilePart, name: String) -> Result<(), SdkError> {
        if part == ProfilePart::PqChat {
            return Err(SdkError::Argument);
        }
        let core = self.open.core().clone();
        run(move || core.accept_rollback(part, &name)).await
    }

    /// The Matrix store's directory `p/<id>/matrix/` and its 32-byte key, a sealed item of part `sdk` made once (CLI-UPR-0029,
    /// spec §5, §7.2): every call gives the same key until the profile is deleted, across lock, reopen and re-seal. The one key
    /// that leaves the arena: hand it to `scaas_matrix::StoreKey::from_bytes(&mut store.key)`, which wipes this copy; one
    /// Matrix client per open profile, its `close` registered by [`UserProfile::on_lock`]. `ProfileLocked` after lock,
    /// `ProfilePassphraseRequired` on an unprotected profile. Blocking work (review D-8): the first call writes the item under
    /// the store write lock (up to 120 s while a re-seal runs), every call reads and unseals it; call it off the async threads.
    pub fn matrix_store(&self) -> Result<MatrixStore, SdkError> {
        Ok(self.open.matrix_store()?)
    }

    /// Registers `closer`, run once when this profile locks (plan W2; spec §10 "lock" and "switch", CLI-UPR-0029, CLI-PQC-0020):
    /// at [`UserProfile::lock`] and [`UserProfile::delete`] the closers run in order, before the `sdk` mutex is taken,
    /// `Sdk::close` and the stores close (so the profile's Matrix client, registered here with its `close`, is closed first,
    /// while `matrix_store()` and `sdk()` still answer); each as its own task awaited at most 15 s (review D-5: one that
    /// panics or overruns is dropped there, and the lock goes on); at a drop without `lock` (review C-4) they are spawned on the
    /// caller's Tokio runtime (none without one). A closer must not wait on this profile's `lock()`. Rust-only.
    /// `ProfileLocked` after lock, and once `lock` or `delete` began (review D-4).
    pub fn on_lock(
        &self,
        closer: impl std::future::Future<Output = ()> + Send + 'static,
    ) -> Result<(), SdkError> {
        self.open.core().live()?;
        closers(&self.closers)
            .as_mut()
            .ok_or(SdkError::ProfileLocked)?
            .push(Box::pin(closer));
        Ok(())
    }

    /// Every registered closer, run once in order (taken out first, so none runs twice and none registers after), each a
    /// task awaited at most [`CLOSER_BOUND`] (aborted past it; a panic ends at its join).
    async fn run_closers(&self) {
        let all = closers(&self.closers).take().unwrap_or_default();
        for c in all {
            let task = tokio::spawn(c);
            let abort = task.abort_handle();
            if tokio::time::timeout(CLOSER_BOUND, task).await.is_err() {
                abort.abort();
            }
        }
    }

    /// Locks the profile (spec §10 "lock"): the closers of [`UserProfile::on_lock`] first (the Matrix client), then
    /// `Sdk::close` (its closed flag first, then every seed and hidden set locked: review C-1), then the stores closed (a write
    /// in flight waited for, on a blocking thread), the arena destroyed and the instance lock released. Returns the abandoned
    /// hidden operations. Again: nothing more.
    pub async fn lock(self: Arc<Self>) -> Vec<String> {
        self.run_closers().await;
        let held = self.sdk.lock().await;
        let mut out = vec![];
        if let Some(s) = held.as_ref() {
            out = s.close().await;
        }
        let open = self.open.clone();
        // a failed join still leaves the profile locked: the drop of the last `OpenProfile` locks it
        let _ = run(move || {
            open.lock();
            Ok(())
        })
        .await;
        out
    }
}

/// Test-only (feature `test-hooks`, never in a release build).
#[cfg(feature = "test-hooks")]
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl UserProfile {
    /// The profile's store core (its call counter, its hooks).
    pub fn core(&self) -> Arc<Core> {
        self.open.core().clone()
    }

    /// The store's re-seal hook (`OpenProfile::reseal_hook`): `f` runs after each step of the next re-seals, may block there
    /// (a re-seal holding the store write lock), and `true` stops it as if the process died (plan W1: pqchat-core's writer
    /// through `change_passphrase`).
    pub fn reseal_hook(&self, f: Box<dyn FnMut(scaas_profile::Step) -> bool + Send>) {
        self.open.reseal_hook(f)
    }
}

/// Test-only (feature `test-hooks`): `hook` called at the named points of `sdk`'s unlocks and hidden opens (`unlock` after the
/// KDF, `unlock.done` after the wallet kept or refused) and of its `close` (`close` between the closed flag and the seeds'
/// lock), to drive review C-1's race.
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
#[cfg(feature = "test-hooks")]
pub fn set_sdk_hook(sdk: &Sdk, hook: Arc<dyn Fn(&'static str) + Send + Sync>) {
    *sdk.test_hook
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
}

/// Test-only (feature `test-hooks`): the seeds and hidden sets open in `sdk`'s session.
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
#[cfg(feature = "test-hooks")]
pub fn open_sets(sdk: &Sdk) -> usize {
    use std::sync::PoisonError;
    let open = sdk
        .open
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .len();
    open + sdk
        .hidden
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .len()
}

/// A store code as the SDK's: the code of the same name.
impl From<Error> for SdkError {
    fn from(e: Error) -> SdkError {
        match e {
            Error::Argument => SdkError::Argument,
            Error::VaultIo => SdkError::VaultIo,
            Error::VaultFormat => SdkError::VaultFormat,
            Error::StoreConflict => SdkError::StoreConflict,
            Error::ProfileFormat => SdkError::ProfileFormat,
            Error::ProfileLocked => SdkError::ProfileLocked,
            Error::ProfilePassphraseRequired => SdkError::ProfilePassphraseRequired,
            Error::ProfileRollback => SdkError::ProfileRollback,
            Error::ProfileDamaged => SdkError::ProfileDamaged,
            Error::ProfileBusy => SdkError::ProfileBusy,
            Error::ProfilePartFull => SdkError::ProfilePartFull,
            Error::ProfileInUse => SdkError::ProfileInUse,
            Error::ProfileOpen => SdkError::ProfileOpen,
            Error::ProfileUnknown => SdkError::ProfileUnknown,
            Error::ProfileNameTaken => SdkError::ProfileNameTaken,
            Error::ProfileNameInvalid => SdkError::ProfileNameInvalid,
            Error::ProfileLimit => SdkError::ProfileLimit,
            Error::ProfileRootUnsafe => SdkError::ProfileRootUnsafe,
            Error::ProfileVersion => SdkError::ProfileVersion,
            Error::ProfileKdfTooLarge => SdkError::ProfileKdfTooLarge,
            Error::ProfileKdfOutOfMemory => SdkError::ProfileKdfOutOfMemory,
            Error::ProfilePassphraseWeak => SdkError::ProfilePassphraseWeak,
            Error::ProfileHiddenLimit => SdkError::ProfileHiddenLimit,
            Error::ProfileSearchTooLarge => SdkError::ProfileSearchTooLarge,
            Error::ConfirmationMissing => SdkError::ConfirmationMissing,
            Error::ProfileImportOpen => SdkError::ProfileImportOpen,
            Error::ProfileExportTooLarge => SdkError::ProfileExportTooLarge,
            Error::ProfileHiddenAmbiguous => SdkError::ProfileHiddenAmbiguous,
        }
    }
}

/// A store code as the face's (CLI-UPR-0022 names `StoreError`'s codes): `ProfileFormat` is `VaultFormat` at the store;
/// `ProfileBusy` and `ProfilePartFull` by name (owner 2026-11-28; they were `Unavailable`).
fn store_code(e: Error) -> StoreError {
    match e {
        Error::StoreConflict => StoreError::Conflict,
        Error::VaultFormat | Error::ProfileFormat => StoreError::VaultFormat,
        Error::ProfileLocked => StoreError::ProfileLocked,
        Error::ProfilePassphraseRequired => StoreError::ProfilePassphraseRequired,
        Error::ProfileRollback => StoreError::ProfileRollback,
        Error::ProfileDamaged => StoreError::ProfileDamaged,
        Error::ProfileBusy => StoreError::ProfileBusy,
        Error::ProfilePartFull => StoreError::ProfilePartFull,
        // the profile-level codes never come from a store call: `Io`
        Error::Argument
        | Error::VaultIo
        | Error::ProfileInUse
        | Error::ProfileOpen
        | Error::ProfileUnknown
        | Error::ProfileNameTaken
        | Error::ProfileNameInvalid
        | Error::ProfileLimit
        | Error::ProfileRootUnsafe
        | Error::ProfileVersion
        | Error::ProfileKdfTooLarge
        | Error::ProfileKdfOutOfMemory
        | Error::ProfilePassphraseWeak
        | Error::ProfileHiddenLimit
        | Error::ProfileSearchTooLarge
        | Error::ConfirmationMissing
        | Error::ProfileImportOpen
        | Error::ProfileExportTooLarge
        | Error::ProfileHiddenAmbiguous => StoreError::Io,
    }
}

/// The SDK's `SecureStore` over one part of the core (spec §7.2 "One store core, two faces"), each call on `spawn_blocking`.
/// In part `sdk`, `keystore.head` passes through unsealed to the profile directory (public by contract).
#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
pub struct PartStore {
    core: Arc<Core>,
    part: ProfilePart,
    head: Option<Arc<FileStore>>,
}

#[cfg_attr(frb_expand, doc = frb_hint!(ignore))]
impl PartStore {
    pub fn new(core: Arc<Core>, part: ProfilePart) -> Result<Arc<PartStore>, SdkError> {
        let head = match part {
            ProfilePart::Sdk => Some(FileStore::new(core.dir()).map_err(crate::vault::io)?),
            _ => None,
        };
        Ok(Arc::new(PartStore { core, part, head }))
    }

    /// Spec §12: a migrated "default" (unprotected, `migration: pending`) holds the CLI's keystore in clear, so every call of
    /// part `sdk` but `settings` is `ProfilePassphraseRequired` until `set_passphrase` seals it. Every vault call reads or
    /// writes the keystore through here, so each is refused before any store call (controller call UP9).
    fn gate(&self, name: &str) -> Result<(), StoreError> {
        let migrated = self.core.migration_pending() && !self.core.protected();
        match migrated && self.part == ProfilePart::Sdk && name != "settings" {
            true => Err(StoreError::ProfilePassphraseRequired),
            false => Ok(()),
        }
    }

    /// `keystore.head`'s pass-through in part `sdk`, refused once the store is closed.
    fn head(&self, name: &str) -> Result<Option<&Arc<FileStore>>, StoreError> {
        match self.head.as_ref().filter(|_| name == HEAD) {
            Some(h) => self.core.live().map(|()| Some(h)).map_err(store_code),
            None => Ok(None),
        }
    }

    /// CLI-UPR-0019: part `sdk`'s pool items (ZAP-0078, PQP-0117; `confidential::pool_shelf`'s names) go to their pool's tree,
    /// indexed outside part `sdk`'s list: 32 hex digits, a PQZ pool's after a `q`, which no other item of the part has.
    fn pool_tree(&self, name: &str) -> Option<PoolTree> {
        let (tree, digits) = match name.strip_prefix('q') {
            Some(d) => (PoolTree::Pqz, d),
            None => (PoolTree::Zether, name),
        };
        let hex = digits
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        (self.part == ProfilePart::Sdk && digits.len() == 32 && hex).then_some(tree)
    }

    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Core, ProfilePart) -> Result<T, Error> + Send + 'static,
    ) -> Result<T, StoreError> {
        let (core, part) = (self.core.clone(), self.part);
        blocking(move || f(&core, part).map_err(store_code)).await
    }
}

#[async_trait]
impl SecureStore for PartStore {
    async fn get(&self, name: String, reason: String) -> Result<Option<StoredItem>, StoreError> {
        self.gate(&name)?;
        if let Some(h) = self.head(&name)? {
            return h.get(name, reason).await;
        }
        let got = match self.pool_tree(&name) {
            Some(t) => self.run(move |c, _| c.pool_get(t, &name)).await?,
            None => self.run(move |c, p| c.get(p, &name)).await?,
        };
        Ok(got.map(|(pt, rev)| StoredItem {
            bytes: pt.to_vec(),
            rev,
        }))
    }

    async fn put_if(
        &self,
        name: String,
        prev_rev: Option<u64>,
        bytes: Vec<u8>,
        policy: StorePolicy,
    ) -> Result<(), StoreError> {
        self.gate(&name)?;
        if let Some(h) = self.head(&name)? {
            return h.put_if(name, prev_rev, bytes, policy).await;
        }
        let bytes = Zeroizing::new(bytes);
        match self.pool_tree(&name) {
            Some(t) => {
                self.run(move |c, _| c.pool_put_if(t, &name, prev_rev, &bytes))
                    .await
            }
            None => {
                self.run(move |c, p| c.put_if(p, &name, prev_rev, &bytes))
                    .await
            }
        }
    }

    async fn delete(&self, name: String) -> Result<(), StoreError> {
        self.gate(&name)?;
        if let Some(h) = self.head(&name)? {
            return h.delete(name).await;
        }
        match self.pool_tree(&name) {
            Some(t) => self.run(move |c, _| c.pool_delete(t, &name)).await,
            None => self.run(move |c, p| c.delete(p, &name)).await,
        }
    }

    async fn lock(&self, name: String) -> Result<Arc<StoreLock>, StoreError> {
        self.gate(&name)?;
        if let Some(h) = self.head(&name)? {
            return h.lock(name).await;
        }
        let f = self.run(move |c, p| c.lock_item(p, &name)).await?;
        Ok(StoreLock::new(Box::new(f)))
    }

    async fn settle(&self) -> Result<(), StoreError> {
        self.run(|c, _| c.settle_anchor()).await
    }
}

#[cfg(test)]
mod tests {
    /// Owner 2026-11-28 (CLI-UPR-0022's Change): the store codes reach the face by name, `ProfileBusy` and `ProfilePartFull`
    /// among them (no longer `Unavailable`); `ProfileFormat` is the store's `VaultFormat`.
    #[test]
    fn store_codes_by_name() {
        use super::{store_code, Error};
        for e in [
            Error::ProfileBusy,
            Error::ProfilePartFull,
            Error::ProfileLocked,
            Error::ProfilePassphraseRequired,
            Error::ProfileRollback,
            Error::ProfileDamaged,
            Error::VaultFormat,
        ] {
            assert_eq!(format!("{:?}", store_code(e)), e.code());
        }
        assert_eq!(
            format!("{:?}", store_code(Error::ProfileFormat)),
            "VaultFormat"
        );
    }
}
