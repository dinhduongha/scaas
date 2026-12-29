// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The FRB surface of the user profiles (user-profiles plan W7; spec §11). As for the SDK (`super`), only what FRB cannot take
//! from the SDK's source: the profiles' opening over the Dart side's keychain and authenticator (records of async closures;
//! the store calls its keychain on a blocking thread, which waits for the Dart answer), the two objects as handles with their
//! calls (FRB gives an `Arc<T>` no method of `T`), each call run on the profiles' own runtime (the store's calls need
//! Tokio's blocking threads; FRB's executor is not Tokio's), the mirrors of the store crate's records (`scaas-profile`), the
//! settings as their JSON text (UniFFI binds them field by field; FRB has no ordered map), an export to a path (freezed 4
//! cannot build a one-variant union), and an import review's accessors.
//! Rust-only, as in every binding: `part_store`, `pqchat_part`, `matrix_store`, `on_lock`, `Sdk::close`, the test hooks;
//! the CLI's migration inputs keep their defaults. Secrets cross as `Arc<SecretBytes>` handles only. UNAUDITED.
use super::{answer, AssertionAnswer, PasskeyAnswer, SdkHandle, SeKeyAnswer, SignAnswer};
use flutter_rust_bridge::{frb, DartFnFuture};
use scaas_sdk::frb::ClosureAuthenticator;
use scaas_sdk::platform::{AssertionRequest, AuthError, KeyPolicy};
pub use scaas_sdk::user_profile::{
    Caps, ConfirmDeleteProfile, ConfirmDeleteUnbacked, ConfirmDeleteUnreadable,
    ConfirmExportProfile, ConfirmMigratedSeeds, ConfirmPurgeTombstones, ConfirmRebuildIndex,
    DeletePreview, EndpointList, HiddenMatch, ImportChoices, ImportReview, ImportSource, KdfParams,
    MigratedSeeds, ProfilePart, ProfileSettings, ProfileUnlock, ReviewItem, Setting,
    UserProfileInfo,
};
use scaas_sdk::user_profile::{
    Error, ExportTarget, ProfileKeychain, ProfileSdkConfig, ProfilesConfig, UserProfile,
    UserProfiles,
};
use scaas_sdk::{ChainProfile, Event, GasTable, Limits, RuntimeChoice, SdkError};
use scaas_ua::wallet::SecretBytes;
use std::future::Future;
use std::sync::Arc;

#[frb(mirror(UserProfileInfo))]
pub struct _UserProfileInfo {
    pub id: String,
    pub name: String,
    pub protected: bool,
    pub hidden: bool,
}

#[frb(mirror(KdfParams))]
pub struct _KdfParams {
    pub m_kib: u32,
    pub t: u32,
}

#[frb(mirror(HiddenMatch))]
pub struct _HiddenMatch {
    pub index: u32,
    pub created_ms: u64,
}

#[frb(mirror(ProfilePart))]
pub enum _ProfilePart {
    Sdk,
    PqChat,
    PqVault,
}

#[frb(mirror(EndpointList))]
pub enum _EndpointList {
    Rpc,
    Gateways,
    Verifiers,
}

#[frb(mirror(Caps))]
pub struct _Caps {
    pub max_fee_per_gas: Option<String>,
    pub max_gas: Option<u64>,
    pub max_cost: Option<String>,
}

#[frb(mirror(Setting))]
pub enum _Setting {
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

#[frb(mirror(ReviewItem))]
pub struct _ReviewItem {
    pub id: u32,
    pub kept: bool,
    pub setting: Setting,
}

#[frb(mirror(ConfirmDeleteUnreadable))]
pub struct _ConfirmDeleteUnreadable {}

#[frb(mirror(ConfirmDeleteUnbacked))]
pub struct _ConfirmDeleteUnbacked {}

#[frb(mirror(ConfirmRebuildIndex))]
pub struct _ConfirmRebuildIndex {}

#[frb(mirror(ConfirmPurgeTombstones))]
pub struct _ConfirmPurgeTombstones {}

/// The profiles' runtime, shut down in the background when the last handle goes (never dropped inside one of its tasks).
struct Rt(Option<tokio::runtime::Runtime>);

impl Drop for Rt {
    fn drop(&mut self) {
        if let Some(rt) = self.0.take() {
            rt.shutdown_background();
        }
    }
}

impl Rt {
    fn handle(&self) -> Result<&tokio::runtime::Handle, SdkError> {
        self.0
            .as_ref()
            .map(|r| r.handle())
            .ok_or(SdkError::Internal)
    }
    /// `f` as a task of this runtime, awaited (a panic `Internal`).
    async fn run<T: Send + 'static>(
        &self,
        f: impl Future<Output = Result<T, SdkError>> + Send + 'static,
    ) -> Result<T, SdkError> {
        self.handle()?
            .spawn(f)
            .await
            .unwrap_or(Err(SdkError::Internal))
    }
}

/// The Dart side's keychain (spec §11): `get` answers `found` and the bytes; `put` and `remove` answer whether they did it.
/// A failure (`ok` false) is the store's `VaultIo`.
pub struct KeychainAnswer {
    pub ok: bool,
    pub found: bool,
    pub bytes: Vec<u8>,
}

type Kc<A, T> = Box<dyn Fn(A) -> DartFnFuture<T> + Send + Sync>;

/// The keychain as the store's: each call waits on its blocking thread for the Dart answer.
struct Keychain {
    get: Kc<String, KeychainAnswer>,
    put: Kc<(String, Vec<u8>), bool>,
    remove: Kc<String, bool>,
    handle: tokio::runtime::Handle,
}

/// One Dart answer awaited on the store's blocking thread; a Dart exception (FRB's generated code panics on it, through the raw
/// `profilesNew` that `openProfiles` does not wrap) is `VaultIo`, as UniFFI maps a foreign error, never an unwind out of a
/// re-seal's committed step (wave-2 review F-5).
fn dart_answer<T>(h: &tokio::runtime::Handle, f: DartFnFuture<T>) -> Result<T, Error> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| h.block_on(f)))
        .map_err(|_| Error::VaultIo)
}

impl ProfileKeychain for Keychain {
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>, Error> {
        let a = dart_answer(&self.handle, (self.get)(name.into()))?;
        match (a.ok, a.found) {
            (true, true) => Ok(Some(a.bytes)),
            (true, false) => Ok(None),
            _ => Err(Error::VaultIo),
        }
    }
    fn put(&self, name: &str, bytes: &[u8]) -> Result<(), Error> {
        let ok = dart_answer(&self.handle, (self.put)((name.into(), bytes.to_vec())))?;
        ok.then_some(()).ok_or(Error::VaultIo)
    }
    fn delete(&self, name: &str) -> Result<(), Error> {
        let ok = dart_answer(&self.handle, (self.remove)(name.into()))?;
        ok.then_some(()).ok_or(Error::VaultIo)
    }
}

/// The profiles of one root (spec §10).
#[frb(opaque)]
pub struct ProfilesHandle {
    m: Arc<UserProfiles>,
    rt: Arc<Rt>,
}

/// An open profile (spec §11). Call `lock` when done with it: a handle the garbage collector drops without it keeps the
/// instance lock until it is collected, so a re-open is `ProfileInUse` meanwhile (wave-2 review D-4).
#[frb(opaque)]
pub struct ProfileHandle {
    m: Arc<UserProfile>,
    rt: Arc<Rt>,
}

/// Starts the profiles of `root` (spec §10): the load check first, in Rust (`AbiMismatch`, as `sdk_open`); the root checked,
/// the clean-up, first run "default". `keychain` false: no keychain (files beside each profile, spec §7.2), its three
/// closures never called. The authenticator's closures as `sdk_open`'s (platform unlock, every profile's `Sdk`).
#[allow(clippy::too_many_arguments)]
pub async fn profiles_new(
    expect_api: u32,
    need_features: u64,
    root: String,
    limits: Limits,
    kdf_max_kib: u32,
    keychain: bool,
    keychain_get: impl Fn(String) -> DartFnFuture<KeychainAnswer> + Send + Sync + 'static,
    keychain_put: impl Fn(String, Vec<u8>) -> DartFnFuture<bool> + Send + Sync + 'static,
    keychain_remove: impl Fn(String) -> DartFnFuture<bool> + Send + Sync + 'static,
    auth_create_passkey: impl Fn(String, String, Vec<Vec<u8>>) -> DartFnFuture<PasskeyAnswer>
        + Send
        + Sync
        + 'static,
    auth_get_assertion: impl Fn(AssertionRequest, u64) -> DartFnFuture<AssertionAnswer>
        + Send
        + Sync
        + 'static,
    auth_platform_secret: impl Fn(String, Vec<u8>, String, Option<KeyPolicy>, u64) -> DartFnFuture<Option<AuthError>>
        + Send
        + Sync
        + 'static,
    auth_p256_generate: impl Fn(KeyPolicy) -> DartFnFuture<SeKeyAnswer> + Send + Sync + 'static,
    auth_p256_sign: impl Fn(String, Vec<u8>, String) -> DartFnFuture<SignAnswer> + Send + Sync + 'static,
) -> Result<ProfilesHandle, SdkError> {
    scaas_sdk::load_check(expect_api, need_features)?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| SdkError::Internal)?;
    let rt = Arc::new(Rt(Some(rt)));
    let mut c = ProfilesConfig::new(root);
    if keychain {
        c.keychain = Some(Arc::new(Keychain {
            get: Box::new(keychain_get),
            put: Box::new(move |(n, b)| keychain_put(n, b)),
            remove: Box::new(keychain_remove),
            handle: rt.handle()?.clone(),
        }));
    }
    c.authenticator = Some(Arc::new(ClosureAuthenticator {
        create_passkey: Box::new(move |(rp, user, exclude)| {
            let f = auth_create_passkey(rp, user, exclude);
            Box::pin(async move {
                let a = f.await;
                answer(a.created, a.error)
            })
        }),
        get_assertion: Box::new(move |(req, prf_out)| {
            let f = auth_get_assertion(req, prf_out);
            Box::pin(async move {
                let a = f.await;
                answer(a.assertion, a.error)
            })
        }),
        platform_secret: Box::new(move |(h, salt, reason, policy, out)| {
            let f = auth_platform_secret(h, salt, reason, policy, out);
            Box::pin(async move { f.await.map_or(Ok(()), Err) })
        }),
        p256_generate: Box::new(move |policy| {
            let f = auth_p256_generate(policy);
            Box::pin(async move {
                let a = f.await;
                answer(a.public, a.error)
            })
        }),
        p256_sign: Box::new(move |(h, msg, reason)| {
            let f = auth_p256_sign(h, msg, reason);
            Box::pin(async move {
                let a = f.await;
                a.error.map_or(Ok(a.signature), Err)
            })
        }),
    }));
    c.limits = limits;
    c.kdf_max_kib = kdf_max_kib;
    let m = rt.run(UserProfiles::new(c)).await?;
    Ok(ProfilesHandle { m, rt })
}

impl ProfilesHandle {
    fn of(&self, m: Arc<UserProfile>) -> ProfileHandle {
        ProfileHandle {
            m,
            rt: self.rt.clone(),
        }
    }
    pub async fn list(&self) -> Result<Vec<UserProfileInfo>, SdkError> {
        let m = self.m.clone();
        self.rt.run(async move { m.list().await }).await
    }
    pub async fn create(&self, name: String) -> Result<UserProfileInfo, SdkError> {
        let m = self.m.clone();
        self.rt.run(async move { m.create(name).await }).await
    }
    pub async fn open(
        &self,
        id: String,
        unlock: Option<ProfileUnlock>,
    ) -> Result<ProfileHandle, SdkError> {
        let m = self.m.clone();
        let p = self.rt.run(async move { m.open(id, unlock).await }).await?;
        Ok(self.of(p))
    }
    pub async fn create_hidden(
        &self,
        name: Arc<SecretBytes>,
        passphrase: Arc<SecretBytes>,
        kdf: Option<KdfParams>,
    ) -> Result<ProfileHandle, SdkError> {
        let m = self.m.clone();
        let p = self
            .rt
            .run(async move { m.create_hidden(name, passphrase, kdf).await })
            .await?;
        Ok(self.of(p))
    }
    pub async fn open_hidden(
        &self,
        name: Arc<SecretBytes>,
        passphrase: Arc<SecretBytes>,
    ) -> Result<ProfileHandle, SdkError> {
        let m = self.m.clone();
        let p = self
            .rt
            .run(async move { m.open_hidden(name, passphrase).await })
            .await?;
        Ok(self.of(p))
    }
    pub async fn hidden_matches(
        &self,
        name: Arc<SecretBytes>,
        passphrase: Arc<SecretBytes>,
    ) -> Result<Vec<HiddenMatch>, SdkError> {
        let m = self.m.clone();
        self.rt
            .run(async move { m.hidden_matches(name, passphrase).await })
            .await
    }
    pub async fn open_hidden_match(
        &self,
        name: Arc<SecretBytes>,
        passphrase: Arc<SecretBytes>,
        choice: HiddenMatch,
    ) -> Result<ProfileHandle, SdkError> {
        let m = self.m.clone();
        let p = self
            .rt
            .run(async move { m.open_hidden_match(name, passphrase, choice).await })
            .await?;
        Ok(self.of(p))
    }
    pub async fn delete_locked(
        &self,
        id: String,
        confirm: ConfirmDeleteProfile,
        unreadable: ConfirmDeleteUnreadable,
    ) -> Result<(), SdkError> {
        let m = self.m.clone();
        self.rt
            .run(async move { m.delete_locked(id, confirm, unreadable).await })
            .await
    }
    pub async fn rebuild_index(&self, confirm: ConfirmRebuildIndex) -> Result<(), SdkError> {
        let m = self.m.clone();
        self.rt
            .run(async move { m.rebuild_index(confirm).await })
            .await
    }
    pub async fn purge_tombstones(&self, confirm: ConfirmPurgeTombstones) -> Result<(), SdkError> {
        let m = self.m.clone();
        self.rt
            .run(async move { m.purge_tombstones(confirm).await })
            .await
    }
    pub async fn import_preview(
        &self,
        source: ImportSource,
        export_passphrase: Arc<SecretBytes>,
    ) -> Result<Arc<ImportReview>, SdkError> {
        let m = self.m.clone();
        self.rt
            .run(async move { m.import_preview(source, export_passphrase).await })
            .await
    }
    pub async fn import(
        &self,
        review: Arc<ImportReview>,
        choices: ImportChoices,
        profile_passphrase: Arc<SecretBytes>,
        name: Option<String>,
    ) -> Result<UserProfileInfo, SdkError> {
        let m = self.m.clone();
        self.rt
            .run(async move { m.import(review, choices, profile_passphrase, name).await })
            .await
    }
    /// The events since the last call (review E-8: a list call).
    #[frb(sync)]
    pub fn events(&self) -> Vec<Event> {
        self.m.events()
    }
}

impl ProfileHandle {
    /// The profile's `Sdk` (`ProfileLocked` after lock): its chain profiles, passkey RP ID, module gas tables and limits
    /// (`None` the profiles'; the profile's settings only lower them); its own runtime, the device's clock. A second call
    /// returns the same `Sdk`, opened with the first call's arguments: a later call's, its limits too, are not read (lock and
    /// open the profile again to change them; review B-7).
    pub async fn sdk(
        &self,
        chain_profiles: Vec<ChainProfile>,
        rp_id: Option<String>,
        gas_tables: Vec<GasTable>,
        limits: Option<Limits>,
    ) -> Result<SdkHandle, SdkError> {
        let m = self.m.clone();
        let c = ProfileSdkConfig {
            chain_profiles,
            rp_id,
            runtime: RuntimeChoice::Own,
            clock: None,
            gas_tables,
            limits,
        };
        Ok(SdkHandle(self.rt.run(async move { m.sdk(c).await }).await?))
    }
    pub async fn migrated_seeds(&self) -> Result<Option<MigratedSeeds>, SdkError> {
        let m = self.m.clone();
        self.rt.run(async move { m.migrated_seeds().await }).await
    }
    pub async fn set_passphrase(
        &self,
        passphrase: Arc<SecretBytes>,
        kdf: Option<KdfParams>,
        keep_settings: Option<Vec<u8>>,
        migrated: Option<ConfirmMigratedSeeds>,
    ) -> Result<(), SdkError> {
        let m = self.m.clone();
        self.rt
            .run(async move {
                m.set_passphrase(passphrase, kdf, keep_settings, migrated)
                    .await
            })
            .await
    }
    pub async fn change_passphrase(
        &self,
        old: Arc<SecretBytes>,
        new: Arc<SecretBytes>,
        kdf: Option<KdfParams>,
    ) -> Result<(), SdkError> {
        let m = self.m.clone();
        self.rt
            .run(async move { m.change_passphrase(old, new, kdf).await })
            .await
    }
    pub async fn hide(&self, passphrase: Arc<SecretBytes>) -> Result<(), SdkError> {
        let m = self.m.clone();
        self.rt.run(async move { m.hide(passphrase).await }).await
    }
    pub async fn enable_platform_unlock(
        &self,
        passphrase: Arc<SecretBytes>,
        policy: KeyPolicy,
    ) -> Result<(), SdkError> {
        let m = self.m.clone();
        self.rt
            .run(async move { m.enable_platform_unlock(passphrase, policy).await })
            .await
    }
    pub async fn disable_platform_unlock(&self) -> Result<(), SdkError> {
        let m = self.m.clone();
        self.rt
            .run(async move { m.disable_platform_unlock().await })
            .await
    }
    pub async fn show(&self) -> Result<(), SdkError> {
        let m = self.m.clone();
        self.rt.run(async move { m.show().await }).await
    }
    pub async fn rename(
        &self,
        name: Arc<SecretBytes>,
        passphrase: Option<Arc<SecretBytes>>,
    ) -> Result<(), SdkError> {
        let m = self.m.clone();
        self.rt
            .run(async move { m.rename(name, passphrase).await })
            .await
    }
    pub async fn delete_preview(&self) -> Result<DeletePreview, SdkError> {
        let m = self.m.clone();
        self.rt.run(async move { m.delete_preview().await }).await
    }
    pub async fn delete(
        &self,
        confirm: ConfirmDeleteProfile,
        unbacked: Option<ConfirmDeleteUnbacked>,
    ) -> Result<(), SdkError> {
        let m = self.m.clone();
        self.rt
            .run(async move { m.delete(confirm, unbacked).await })
            .await
    }
    pub async fn settings(&self) -> Result<ProfileSettings, SdkError> {
        let m = self.m.clone();
        self.rt.run(async move { m.settings().await }).await
    }
    pub async fn set_settings(
        &self,
        settings: ProfileSettings,
        passphrase: Option<Arc<SecretBytes>>,
    ) -> Result<(), SdkError> {
        let m = self.m.clone();
        self.rt
            .run(async move { m.set_settings(settings, passphrase).await })
            .await
    }
    pub async fn export(
        &self,
        confirm: ConfirmExportProfile,
        profile_passphrase: Arc<SecretBytes>,
        export_passphrase: Arc<SecretBytes>,
        kdf: Option<KdfParams>,
        path: String,
    ) -> Result<(), SdkError> {
        let m = self.m.clone();
        self.rt
            .run(async move {
                m.export(
                    confirm,
                    profile_passphrase,
                    export_passphrase,
                    kdf,
                    ExportTarget::Path(path),
                )
                .await
            })
            .await
    }
    pub async fn accept_rollback(&self, part: ProfilePart, name: String) -> Result<(), SdkError> {
        let m = self.m.clone();
        self.rt
            .run(async move { m.accept_rollback(part, name).await })
            .await
    }
    /// Locks the profile (spec §10 "lock"): its `Sdk` closed (every later call of it `ProfileLocked`), the stores closed,
    /// the instance lock released; the abandoned hidden operations. Call it when done: dropping the handle does not release
    /// the instance lock before the garbage collector collects it (review D-4).
    pub async fn lock(&self) -> Result<Vec<String>, SdkError> {
        let m = self.m.clone();
        self.rt.run(async move { Ok(m.lock().await) }).await
    }
}

/// A profile's settings from their JSON text (the stored form, checked as the store checks it; `Argument` otherwise).
#[frb(sync)]
pub fn profile_settings_from_json(text: String) -> Result<ProfileSettings, SdkError> {
    ProfileSettings::parse(text.as_bytes()).map_err(|_| SdkError::Argument)
}

/// A profile's settings as their JSON text.
#[frb(sync)]
pub fn profile_settings_json(s: &ProfileSettings) -> Result<String, SdkError> {
    let b = s.json().map_err(|_| SdkError::Argument)?;
    String::from_utf8(b.to_vec()).map_err(|_| SdkError::Argument)
}

/// An import review's profile name, a plain Dart string (not wiped): for a hidden profile its hidden name, which every other
/// entry takes as a `SecretBytes` handle (wave-2 review F-7); drop it once the user has seen it.
#[frb(sync)]
pub fn import_review_name(r: &Arc<ImportReview>) -> String {
    r.name().into()
}

/// Whether the exported profile was hidden.
#[frb(sync)]
pub fn import_review_hidden(r: &Arc<ImportReview>) -> bool {
    r.hidden()
}

/// The review's settings with their item ids (credential references never listed).
#[frb(sync)]
pub fn import_review_settings(r: &Arc<ImportReview>) -> Vec<ReviewItem> {
    r.settings()
}

/// The seed and account counts of the export's keystore.
#[frb(sync)]
pub fn import_review_counts(r: &Arc<ImportReview>) -> (u32, u32) {
    (r.seeds(), r.accounts())
}
