// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The UniFFI surface of the user profiles (user-profiles plan W7, spec §11; features `uniffi` and `user-profile`), read by the
//! same generators as `crate::binding`: the objects `UserProfiles` and `UserProfile` over the SDK's, every call with its
//! `<call>_blocking` twin (the async call without `sync-api`, the twin with it, as `binding`'s `surface!`), each run on the
//! profiles' own runtime ([`ProfilesRt`]: a binding owns no Tokio runtime, and the store's calls run on its blocking threads);
//! the opening ([`user_profiles_new`]) over the app's keychain ([`ProfileKeychain`], a synchronous foreign interface in both
//! surfaces) and authenticator, with the load check of `binding::open`; the remote declarations of the store crate's records
//! (`scaas-profile`: the infos, KDF parameters, settings, review items, hidden matches) and its confirm markers (a `bool` that
//! lifts only as `true`, as `AllowOpaqueCall`). `UserProfile::sdk` gives the profile's `Sdk` as `binding::Sdk`; after `lock`
//! every call of it is `ProfileLocked`. Rust-only (outside this surface; `tests/binding.rs` lists them): `part_store`,
//! `pqchat_part` (the app cores are Rust), `matrix_store` (the store key never crosses a language boundary: matrix-sdk runs in
//! Rust), `on_lock`, `Sdk::close`, the test hooks; the CLI's migration inputs of `ProfilesConfig` (`legacy`,
//! `legacy_overlay`, `write_last`) keep their defaults here. No JS binding: the browser's store is PLANNED (spec §7.2).
//! Secrets cross as `Arc<SecretBytes>` handles only, as in `binding`. UNAUDITED.
#![allow(clippy::too_many_arguments)]
// as `binding`: no unsafe in this module (UniFFI's expansions carry none here)
#![deny(unsafe_code)]

#[cfg(not(feature = "sync-api"))]
use crate::binding::ForeignAuthenticator;
use crate::binding::Sdk;
use crate::platform::{Authenticator, KeyPolicy};
#[cfg(feature = "sync-api")]
use crate::sync_cpp::{CancelToken, SyncAuthenticator};
use crate::user_profile::{
    Caps, ChainSettings, ConfirmDeleteProfile, ConfirmDeleteUnbacked, ConfirmDeleteUnreadable,
    ConfirmExportProfile, ConfirmMigratedSeeds, ConfirmPurgeTombstones, ConfirmRebuildIndex,
    CredentialKind, CredentialRef, DeletePreview, Endpoint, EndpointList, ExportTarget,
    HiddenMatch, ImportChoices, ImportReview, ImportSource, KdfParams, MigratedSeeds, ProfilePart,
    ProfileSettings, ProfileUnlock, ReviewItem, Setting, UserProfileInfo,
};
use crate::vault::StoreError;
use crate::{ChainProfile, Event, GasTable, Limits, SdkError};
use scaas_profile::ProfileInfo;
use scaas_ua::wallet::SecretBytes;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::Arc;

#[uniffi::remote(Record)]
#[uniffi(name = "UserProfileInfo")]
pub struct ProfileInfo {
    pub id: String,
    pub name: String,
    pub protected: bool,
    pub hidden: bool,
}

#[uniffi::remote(Record)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
}

#[uniffi::remote(Record)]
pub struct HiddenMatch {
    pub index: u32,
    pub created_ms: u64,
}

#[uniffi::remote(Enum)]
pub enum ProfilePart {
    Sdk,
    PqChat,
    PqVault,
}

#[uniffi::remote(Enum)]
pub enum EndpointList {
    Rpc,
    Gateways,
    Verifiers,
}

#[uniffi::remote(Record)]
pub struct Endpoint {
    pub list: EndpointList,
    pub label: String,
    pub url: String,
    pub first: bool,
}

#[uniffi::remote(Record)]
pub struct Caps {
    pub max_fee_per_gas: Option<String>,
    pub max_gas: Option<u64>,
    pub max_cost: Option<String>,
}

#[uniffi::remote(Record)]
pub struct ChainSettings {
    pub endpoints: Vec<Endpoint>,
    pub strict_majority: bool,
    pub caps: Caps,
}

#[uniffi::remote(Enum)]
pub enum CredentialKind {
    Bearer,
    Hmac,
    Header(String),
}

#[uniffi::remote(Record)]
pub struct CredentialRef {
    pub chain_profile: String,
    pub list: EndpointList,
    pub label: String,
    pub kind: CredentialKind,
    pub file: Option<String>,
    pub env: Option<String>,
}

/// The settings' chain profiles by key: a map of every binding (UniFFI has no ordered map; the store sorts the keys).
type ChainSettingsMap = BTreeMap<String, ChainSettings>;

uniffi::custom_type!(ChainSettingsMap, HashMap<String, ChainSettings>, {
    remote,
    lower: |m| m.into_iter().collect(),
    try_lift: |m| Ok(m.into_iter().collect()),
});

#[uniffi::remote(Record)]
pub struct ProfileSettings {
    pub rev: u64,
    pub chains: ChainSettingsMap,
    pub caps: Caps,
    pub default_chain: Option<String>,
    pub idle_lock_s: Option<u64>,
    pub clipboard: bool,
    pub credentials: Vec<CredentialRef>,
}

#[uniffi::remote(Enum)]
pub enum Setting {
    Caps {
        chain: Option<String>,
        caps: Caps,
    },
    DefaultChain(String),
    StrictMajority(String),
    Endpoint {
        chain: String,
        list: EndpointList,
        label: String,
        host: Option<String>,
    },
    First {
        chain: String,
        list: EndpointList,
        label: String,
    },
    IdleLock(u64),
    Clipboard,
}

#[uniffi::remote(Record)]
pub struct ReviewItem {
    pub id: u32,
    pub kept: bool,
    pub setting: Setting,
}

// the store's confirm markers: `true` lifts the marker, `false` is `ConfirmationMissing` (the caller never confirmed)
macro_rules! marker {
    ($($t:ident),*) => {$(
        uniffi::custom_type!($t, bool, {
            remote,
            lower: |_m| true,
            try_lift: |b| if b { Ok($t {}) } else { Err(SdkError::ConfirmationMissing.into()) },
        });
    )*};
}

marker!(
    ConfirmDeleteUnreadable,
    ConfirmDeleteUnbacked,
    ConfirmRebuildIndex,
    ConfirmPurgeTombstones
);

/// The runtime every call of the profile objects runs on (spec §14's rule for a binding: the caller's executor polls only),
/// one per [`user_profiles_new`], shared by its profiles; shut down in the background when the last of them goes.
pub struct ProfilesRt(crate::Rt);

impl ProfilesRt {
    fn new() -> Result<Arc<ProfilesRt>, SdkError> {
        let rt = crate::runtime(crate::RuntimeChoice::Own)?.ok_or(SdkError::Internal)?;
        Ok(Arc::new(ProfilesRt(rt)))
    }

    /// `f` as a task of this runtime, awaited (a panic `Internal`); a dropped caller future leaves it to complete.
    #[cfg(not(feature = "sync-api"))]
    async fn run<T: Send + 'static>(
        &self,
        f: impl Future<Output = Result<T, SdkError>> + Send + 'static,
    ) -> Result<T, SdkError> {
        self.0
            .handle
            .spawn(f)
            .await
            .unwrap_or(Err(SdkError::Internal))
    }

    /// `f` as a task of this runtime, the foreign thread blocked for it (as a `*_blocking` twin of `binding`: `Internal` on a
    /// runtime thread, `Cancelled` at the token's cancel while `f` goes on). A cancelled call that commits (a passphrase set
    /// or changed, a hide, a show, a rename, a delete, settings written, an import) may have completed (wave-2 review D-4):
    /// `list`, or an `open` with each passphrase, tells which.
    #[cfg(feature = "sync-api")]
    fn block<T: Send + 'static>(
        &self,
        cancel: Option<Arc<CancelToken>>,
        f: impl Future<Output = Result<T, SdkError>> + Send + 'static,
    ) -> Result<T, SdkError> {
        let h = self.0.handle.clone();
        crate::sync_cpp::block_on(&self.0.handle, cancel, async move {
            h.spawn(f).await.unwrap_or(Err(SdkError::Internal))
        })
    }
}

/// The app's keychain (spec §11; `scaas-profile`'s `ProfileKeychain`): the store's anchors, the `protected` marker and the
/// platform key's item, small items named `scaas.profile.<id>.<what>`. Synchronous in both surfaces (the store calls it on a
/// blocking thread); `remove` is the item's delete (a C++ keyword), and of an item that is not there succeeds (a protected open
/// retries a stale item's removal and says it again while it fails: review F-8). Any error, a foreign exception too, is the
/// store's `VaultIo`.
#[uniffi::export(with_foreign)]
pub trait ProfileKeychain: Send + Sync {
    fn get(&self, name: String) -> Result<Option<Vec<u8>>, StoreError>;
    fn put(&self, name: String, bytes: Vec<u8>) -> Result<(), StoreError>;
    fn remove(&self, name: String) -> Result<(), StoreError>;
}

struct KeychainAdapter(Arc<dyn ProfileKeychain>);

impl crate::user_profile::ProfileKeychain for KeychainAdapter {
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>, crate::user_profile::Error> {
        self.0
            .get(name.into())
            .map_err(|_| crate::user_profile::Error::VaultIo)
    }
    fn put(&self, name: &str, bytes: &[u8]) -> Result<(), crate::user_profile::Error> {
        self.0
            .put(name.into(), bytes.to_vec())
            .map_err(|_| crate::user_profile::Error::VaultIo)
    }
    fn delete(&self, name: &str) -> Result<(), crate::user_profile::Error> {
        self.0
            .remove(name.into())
            .map_err(|_| crate::user_profile::Error::VaultIo)
    }
}

/// What [`user_profiles_new`] takes (spec §11): the load check (as `BindingConfig`), the root, every profile's `Sdk` limits
/// (`max_concurrent_heavy` also the profiles' Argon2id limiter) and this device's largest Argon2id memory in KiB.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ProfilesConfig {
    pub expect_api: u32,
    pub need_features: u64,
    pub root: String,
    pub limits: Limits,
    /// this device's largest Argon2id memory in KiB (spec §7.5): 1,048,576 (1 GiB) on a desktop, 262,144 (256 MiB) on a phone
    /// and in a browser (review D-1); an envelope or an export above it is `ProfileKdfTooLarge` before any KDF runs
    pub kdf_max_kib: u32,
}

/// What `UserProfile::sdk` takes: the chain profiles, the passkey RP ID, the module gas tables, the limits (`None` the
/// profiles'; the profile's settings only lower them); the runtime is the `Sdk`'s own and the clock the device's (as
/// `BindingConfig`).
#[derive(Debug, Clone, uniffi::Record)]
pub struct ProfileSdkConfig {
    pub chain_profiles: Vec<ChainProfile>,
    pub rp_id: Option<String>,
    pub gas_tables: Vec<GasTable>,
    pub limits: Option<Limits>,
}

impl From<ProfileSdkConfig> for crate::user_profile::ProfileSdkConfig {
    fn from(c: ProfileSdkConfig) -> Self {
        crate::user_profile::ProfileSdkConfig {
            chain_profiles: c.chain_profiles,
            rp_id: c.rp_id,
            runtime: crate::RuntimeChoice::Own,
            clock: None,
            gas_tables: c.gas_tables,
            limits: c.limits,
        }
    }
}

/// The opening's shared part: the load check, the runtime, the crate's configuration.
fn config(
    c: ProfilesConfig,
    keychain: Option<Arc<dyn ProfileKeychain>>,
    authenticator: Option<Arc<dyn Authenticator>>,
) -> Result<(Arc<ProfilesRt>, crate::user_profile::ProfilesConfig), SdkError> {
    crate::load_check(c.expect_api, c.need_features)?;
    let mut p = crate::user_profile::ProfilesConfig::new(c.root);
    p.keychain = keychain.map(|k| Arc::new(KeychainAdapter(k)) as _);
    p.authenticator = authenticator;
    p.limits = c.limits;
    p.kdf_max_kib = c.kdf_max_kib;
    Ok((ProfilesRt::new()?, p))
}

/// Starts the profiles of `config.root` (spec §10): the root checked, the clean-up, first run "default"; over the app's
/// keychain (`None`: files beside each profile, spec §7.2) and authenticator (platform unlock, and every profile's `Sdk`).
/// `AbiMismatch` is the load check (spec §16.3), run first.
#[cfg(not(feature = "sync-api"))]
#[uniffi::export]
pub async fn user_profiles_new(
    config: ProfilesConfig,
    keychain: Option<Arc<dyn ProfileKeychain>>,
    authenticator: Option<Arc<dyn ForeignAuthenticator>>,
) -> Result<Arc<UserProfiles>, SdkError> {
    let auth = authenticator.map(crate::binding::authenticator);
    let (rt, c) = self::config(config, keychain, auth)?;
    let m = rt.run(crate::user_profile::UserProfiles::new(c)).await?;
    Ok(Arc::new(UserProfiles { m, rt }))
}

/// [`user_profiles_new`] over a sync authenticator; blocks the calling thread (never a UI thread).
#[cfg(feature = "sync-api")]
#[uniffi::export]
pub fn user_profiles_new_blocking(
    config: ProfilesConfig,
    keychain: Option<Arc<dyn ProfileKeychain>>,
    authenticator: Option<Arc<dyn SyncAuthenticator>>,
) -> Result<Arc<UserProfiles>, SdkError> {
    let auth = authenticator.map(crate::sync_cpp::authenticator);
    let (rt, c) = self::config(config, keychain, auth)?;
    let m = rt.block(None, crate::user_profile::UserProfiles::new(c))?;
    Ok(Arc::new(UserProfiles { m, rt }))
}

/// A call's answer as the binding's: an opened profile as this surface's object on the same runtime.
fn profile(
    rt: &Arc<ProfilesRt>,
    r: Result<Arc<crate::user_profile::UserProfile>, SdkError>,
) -> Result<Arc<UserProfile>, SdkError> {
    Ok(Arc::new(UserProfile {
        m: r?,
        rt: rt.clone(),
    }))
}

/// The profile's `Sdk` as `binding::Sdk` (its calls on its own runtime).
fn sdk(_: &Arc<ProfilesRt>, r: Result<Arc<crate::Sdk>, SdkError>) -> Result<Arc<Sdk>, SdkError> {
    r.map(Sdk::new)
}

/// A call that cannot fail (`lock`).
fn ok<T>(_: &Arc<ProfilesRt>, v: T) -> Result<T, SdkError> {
    Ok(v)
}

/// The profile objects and their calls, declared once: `async <call> / <call>_blocking (args) -> T [=> wrap];` is, without
/// `sync-api`, the async call on [`ProfilesRt`], with it the twin taking a cancel token last; each argument goes in by `into`
/// (the binding's `ProfileSdkConfig` is the SDK's), the answer through `wrap` when named (else as it is).
macro_rules! calls {
    ($(
        $(#[doc = $doc:literal])*
        object $obj:ident = $inner:path {
            $( async $f:ident / $fb:ident ( $($a:ident : $t:ty),* ) -> $r:ty $(=> $w:ident)? ; )*
        }
    )*) => {
        $(
            $(#[doc = $doc])*
            #[derive(uniffi::Object)]
            pub struct $obj {
                m: Arc<$inner>,
                rt: Arc<ProfilesRt>,
            }

            #[cfg(not(feature = "sync-api"))]
            #[uniffi::export]
            #[allow(clippy::useless_conversion)]
            impl $obj {
                $(
                    pub async fn $f(&self, $($a: $t),*) -> Result<$r, SdkError> {
                        let (m, _rt) = (self.m.clone(), self.rt.clone());
                        self.rt.run(async move {
                            let out = m.$f($($a.into()),*).await;
                            calls!(@out _rt out $($w)?)
                        }).await
                    }
                )*
            }

            #[cfg(feature = "sync-api")]
            #[uniffi::export]
            #[allow(clippy::useless_conversion)]
            impl $obj {
                $(
                    pub fn $fb(&self, $($a: $t,)* cancel: Option<Arc<CancelToken>>) -> Result<$r, SdkError> {
                        let (m, _rt) = (self.m.clone(), self.rt.clone());
                        self.rt.block(cancel, async move {
                            let out = m.$f($($a.into()),*).await;
                            calls!(@out _rt out $($w)?)
                        })
                    }
                )*
            }
        )*
        /// Every call of the profile objects as `(object, call, twin)`: a part of `binding::surface()`.
        pub(crate) fn surface() -> Vec<(&'static str, &'static str, &'static str)> {
            vec![$($( (stringify!($obj), stringify!($f), stringify!($fb)), )*)*]
        }
    };
    (@out $rt:ident $out:ident) => { $out };
    (@out $rt:ident $out:ident $w:ident) => { $w(&$rt, $out) };
}

calls! {
    /// The profiles of one root (spec §10, §11). A `*_blocking` call cancelled by its token returns `Cancelled` while its
    /// work goes on: one that commits (a delete, an import) may have completed; `list` tells which (wave-2 review D-4).
    object UserProfiles = crate::user_profile::UserProfiles {
        async list / list_blocking () -> Vec<UserProfileInfo>;
        async create / create_blocking (name: String) -> UserProfileInfo;
        async open / open_blocking (id: String, unlock: Option<ProfileUnlock>) -> Arc<UserProfile> => profile;
        async create_hidden / create_hidden_blocking (name: Arc<SecretBytes>, passphrase: Arc<SecretBytes>, kdf: Option<KdfParams>) -> Arc<UserProfile> => profile;
        async open_hidden / open_hidden_blocking (name: Arc<SecretBytes>, passphrase: Arc<SecretBytes>) -> Arc<UserProfile> => profile;
        async hidden_matches / hidden_matches_blocking (name: Arc<SecretBytes>, passphrase: Arc<SecretBytes>) -> Vec<HiddenMatch>;
        async open_hidden_match / open_hidden_match_blocking (name: Arc<SecretBytes>, passphrase: Arc<SecretBytes>, choice: HiddenMatch) -> Arc<UserProfile> => profile;
        async delete_locked / delete_locked_blocking (id: String, confirm: ConfirmDeleteProfile, unreadable: ConfirmDeleteUnreadable) -> ();
        async rebuild_index / rebuild_index_blocking (confirm: ConfirmRebuildIndex) -> ();
        async purge_tombstones / purge_tombstones_blocking (confirm: ConfirmPurgeTombstones) -> ();
        async import_preview / import_preview_blocking (source: ImportSource, export_passphrase: Arc<SecretBytes>) -> Arc<ImportReview>;
        async import / import_blocking (review: Arc<ImportReview>, choices: ImportChoices, profile_passphrase: Arc<SecretBytes>, name: Option<String>) -> UserProfileInfo;
    }
    /// An open profile (spec §11): its `Sdk`, its settings, its lock. Call `lock` when done with it: a profile object a
    /// garbage-collected language drops without it keeps the instance lock until its last handle is collected, so a re-open
    /// is `ProfileInUse` meanwhile (wave-2 review D-4). `sdk`: a second call returns the same `Sdk`, opened with the first
    /// call's config; a later call's config, its limits too, is not read (lock and open the profile again to change them;
    /// review B-7). A `*_blocking` call cancelled by its token returns `Cancelled` while its work goes on: one that commits (a
    /// passphrase set or changed, a hide, a show, a rename, a delete, settings written) may have completed; `list`, or an
    /// `open` with each passphrase, tells which (review D-4).
    object UserProfile = crate::user_profile::UserProfile {
        async sdk / sdk_blocking (config: ProfileSdkConfig) -> Arc<Sdk> => sdk;
        async migrated_seeds / migrated_seeds_blocking () -> Option<MigratedSeeds>;
        async set_passphrase / set_passphrase_blocking (passphrase: Arc<SecretBytes>, kdf: Option<KdfParams>, keep_settings: Option<Vec<u8>>, migrated: Option<ConfirmMigratedSeeds>) -> ();
        async change_passphrase / change_passphrase_blocking (old: Arc<SecretBytes>, new: Arc<SecretBytes>, kdf: Option<KdfParams>) -> ();
        async hide / hide_blocking (passphrase: Arc<SecretBytes>) -> ();
        async enable_platform_unlock / enable_platform_unlock_blocking (passphrase: Arc<SecretBytes>, policy: KeyPolicy) -> ();
        async disable_platform_unlock / disable_platform_unlock_blocking () -> ();
        async show / show_blocking () -> ();
        async rename / rename_blocking (name: Arc<SecretBytes>, passphrase: Option<Arc<SecretBytes>>) -> ();
        async delete_preview / delete_preview_blocking () -> DeletePreview;
        async delete / delete_blocking (confirm: ConfirmDeleteProfile, unbacked: Option<ConfirmDeleteUnbacked>) -> ();
        async settings / settings_blocking () -> ProfileSettings;
        async set_settings / set_settings_blocking (settings: ProfileSettings, passphrase: Option<Arc<SecretBytes>>) -> ();
        async export / export_blocking (confirm: ConfirmExportProfile, profile_passphrase: Arc<SecretBytes>, export_passphrase: Arc<SecretBytes>, kdf: Option<KdfParams>, target: ExportTarget) -> ();
        async accept_rollback / accept_rollback_blocking (part: ProfilePart, name: String) -> ();
        async lock / lock_blocking () -> Vec<String> => ok;
    }
}

#[uniffi::export]
impl UserProfiles {
    /// The events since the last call (no id, no name): `ProfileIndexMismatch`, `ProfileRollback`, `ProfileDamaged`,
    /// `ProfileKeychainStale` (review E-8: a list call, not a subscription).
    pub fn events(&self) -> Vec<Event> {
        self.m.events()
    }
}

#[uniffi::export]
impl ImportReview {
    /// The export's profile name, as a plain string of the foreign language (not wiped): for a hidden profile ([`Self::hidden`])
    /// that is its hidden name, which every other entry takes as a `SecretBytes` handle (wave-2 review F-7; the Rust API has
    /// the same shape); a caller drops it as soon as the user has seen it.
    #[uniffi::method(name = "name")]
    pub fn binding_name(&self) -> String {
        self.name().into()
    }
    /// Whether the exported profile was hidden.
    #[uniffi::method(name = "hidden")]
    pub fn binding_hidden(&self) -> bool {
        self.hidden()
    }
    /// What the user is told before the import, by code.
    #[uniffi::method(name = "warnings")]
    pub fn binding_warnings(&self) -> Vec<String> {
        self.warnings()
    }
    /// Every setting with its item id, the kept ones marked (credential references are never listed).
    #[uniffi::method(name = "settings")]
    pub fn binding_settings(&self) -> Vec<ReviewItem> {
        self.settings()
    }
    /// The seeds of its keystore.
    #[uniffi::method(name = "seeds")]
    pub fn binding_seeds(&self) -> u32 {
        self.seeds()
    }
    /// The accounts of its keystore.
    #[uniffi::method(name = "accounts")]
    pub fn binding_accounts(&self) -> u32 {
        self.accounts()
    }
}
