// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The sync surface (spec §16.1 (a′); plan T20b; feature `sync-api`): the runner of the `*_blocking` twins that
//! `crate::binding`'s `surface!` declares, the cancel token, and the sync platform interfaces (run on a blocking thread).
//! UNAUDITED.
// review B6: no unsafe in this module, held in every build that compiles it (UniFFI's expansions carry none here)
#![deny(unsafe_code)]
use crate::binding::{self, BindingConfig};
use crate::platform::{
    Assertion, AssertionRequest, AuthError, Authenticator, KeyPolicy, PasskeyCreated, SePublic,
};
use crate::vault::{SecureStore, StoreError, StoreLock, StorePolicy, StoredItem};
use crate::SdkError;
use async_trait::async_trait;
use scaas_ua::wallet::SecretBytes;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::Notify;

/// A cancel token (spec §16.1): cancelled from another thread, the call returns `Cancelled` at once and its work goes on on
/// the SDK's runtime, the effect of a dropped future (spec §13.4).
#[derive(uniffi::Object, Default)]
pub struct CancelToken {
    flag: AtomicBool,
    notify: Notify,
}

#[uniffi::export]
impl CancelToken {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(CancelToken::default())
    }
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }
    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }
}

impl CancelToken {
    async fn cancelled(&self) {
        loop {
            let n = self.notify.notified();
            tokio::pin!(n);
            n.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            n.await;
        }
    }
}

/// Runs `f` on the SDK's runtime and blocks the foreign thread for its result (`Internal` on a runtime thread: a twin never
/// blocks one). As the async call (`Sdk::spawn`): a panic is `Internal`; a cancelled token returns `Cancelled` at once and `f`
/// goes on on the runtime, the effect of a dropped future (spec §13.4).
pub(crate) fn block<T: Send + 'static>(
    sdk: &Arc<crate::Sdk>,
    cancel: Option<Arc<CancelToken>>,
    f: impl Future<Output = Result<T, SdkError>> + Send + 'static,
) -> Result<T, SdkError> {
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err(SdkError::Internal);
    }
    let h = sdk.rt.as_ref().ok_or(SdkError::Internal)?.handle.clone();
    block_on(&h, cancel, sdk.spawn(f))
}

/// Blocks the foreign thread on `spawned` (a task's join) within runtime `h`: `Internal` on a runtime thread, `Cancelled` at
/// once when `cancel` fires (the task goes on). [`block`]'s, and the user profile objects' (`crate::profile_binding`).
pub(crate) fn block_on<T>(
    h: &tokio::runtime::Handle,
    cancel: Option<Arc<CancelToken>>,
    spawned: impl Future<Output = Result<T, SdkError>>,
) -> Result<T, SdkError> {
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err(SdkError::Internal);
    }
    h.block_on(async move {
        match cancel {
            Some(c) => tokio::select! {
                biased;
                () = c.cancelled() => Err(SdkError::Cancelled),
                r = spawned => r,
            },
            None => spawned.await,
        }
    })
}

/// The app's store (spec §6.9) as a sync foreign interface, called by the SDK on a blocking thread. `remove` is the store's
/// `delete` (a C++ keyword).
#[uniffi::export(with_foreign)]
pub trait SyncStore: Send + Sync {
    fn get(&self, name: String, reason: String) -> Result<Option<StoredItem>, StoreError>;
    fn put_if(
        &self,
        name: String,
        prev_rev: Option<u64>,
        bytes: Vec<u8>,
        policy: StorePolicy,
    ) -> Result<(), StoreError>;
    fn remove(&self, name: String) -> Result<(), StoreError>;
    fn lock(&self, name: String) -> Result<u64, StoreError>;
    fn unlock(&self, token: u64);
}

/// The app's authenticator (spec §6.10) as a sync foreign interface, called on a blocking thread; secret outputs through the
/// copy calls into the secret whose id it is given.
#[uniffi::export(with_foreign)]
pub trait SyncAuthenticator: Send + Sync {
    fn create_passkey(
        &self,
        rp_id: String,
        user_name: String,
        exclude: Vec<Vec<u8>>,
    ) -> Result<PasskeyCreated, AuthError>;
    fn get_assertion(&self, req: AssertionRequest, prf_out: u64) -> Result<Assertion, AuthError>;
    /// `key_handle`: the platform key's handle (named as in the async `ForeignAuthenticator`)
    fn platform_secret(
        &self,
        key_handle: String,
        salt: Vec<u8>,
        reason: String,
        policy: Option<KeyPolicy>,
        out: u64,
    ) -> Result<(), AuthError>;
    fn p256_generate(&self, policy: KeyPolicy) -> Result<SePublic, AuthError>;
    fn p256_sign(
        &self,
        key_handle: String,
        ua_msg: Vec<u8>,
        reason: String,
    ) -> Result<Vec<u8>, AuthError>;
}

/// `f` on a blocking thread; a `JoinError` (a panic) is `e`.
async fn off<T: Send + 'static, E: Send + 'static>(
    e: E,
    f: impl FnOnce() -> Result<T, E> + Send + 'static,
) -> Result<T, E> {
    tokio::task::spawn_blocking(f).await.unwrap_or(Err(e))
}

struct StoreAdapter(Arc<dyn SyncStore>);

struct Release(u64, Arc<dyn SyncStore>);

impl Drop for Release {
    fn drop(&mut self) {
        // review T26 C-7: on a thread of its own, run to its end (never a blocking task a runtime's shutdown drops), and where
        // no runtime runs too
        let (token, store) = (self.0, self.1.clone());
        let _ = std::thread::Builder::new()
            .name("scaas-store-unlock".into())
            .spawn(move || store.unlock(token));
    }
}

#[async_trait]
impl SecureStore for StoreAdapter {
    async fn get(&self, name: String, reason: String) -> Result<Option<StoredItem>, StoreError> {
        let s = self.0.clone();
        off(StoreError::Unexpected, move || s.get(name, reason)).await
    }
    async fn put_if(
        &self,
        name: String,
        prev_rev: Option<u64>,
        bytes: Vec<u8>,
        policy: StorePolicy,
    ) -> Result<(), StoreError> {
        let s = self.0.clone();
        off(StoreError::Unexpected, move || {
            s.put_if(name, prev_rev, bytes, policy)
        })
        .await
    }
    async fn delete(&self, name: String) -> Result<(), StoreError> {
        let s = self.0.clone();
        off(StoreError::Unexpected, move || s.remove(name)).await
    }
    async fn lock(&self, name: String) -> Result<Arc<StoreLock>, StoreError> {
        let s = self.0.clone();
        let token = off(StoreError::Unexpected, move || s.lock(name)).await?;
        Ok(StoreLock::new(Box::new(Release(token, self.0.clone()))))
    }
}

struct AuthAdapter(Arc<dyn SyncAuthenticator>);

/// The app's sync authenticator as the SDK's (the user profiles' opening too).
pub(crate) fn authenticator(a: Arc<dyn SyncAuthenticator>) -> Arc<dyn Authenticator> {
    Arc::new(AuthAdapter(a))
}

#[async_trait]
impl Authenticator for AuthAdapter {
    async fn create_passkey(
        &self,
        rp_id: String,
        user_name: String,
        exclude: Vec<Vec<u8>>,
    ) -> Result<PasskeyCreated, AuthError> {
        let a = self.0.clone();
        off(AuthError::Unexpected, move || {
            a.create_passkey(rp_id, user_name, exclude)
        })
        .await
    }
    async fn get_assertion(
        &self,
        req: AssertionRequest,
        prf_out: Arc<SecretBytes>,
    ) -> Result<Assertion, AuthError> {
        let (a, id) = (self.0.clone(), prf_out.id());
        off(AuthError::Unexpected, move || a.get_assertion(req, id)).await
    }
    async fn platform_secret(
        &self,
        handle: String,
        salt: Vec<u8>,
        reason: String,
        policy: Option<KeyPolicy>,
        out: Arc<SecretBytes>,
    ) -> Result<(), AuthError> {
        let (a, id) = (self.0.clone(), out.id());
        off(AuthError::Unexpected, move || {
            a.platform_secret(handle, salt, reason, policy, id)
        })
        .await
    }
    async fn p256_generate(&self, policy: KeyPolicy) -> Result<SePublic, AuthError> {
        let a = self.0.clone();
        off(AuthError::Unexpected, move || a.p256_generate(policy)).await
    }
    async fn p256_sign(
        &self,
        handle: String,
        ua_msg: Vec<u8>,
        reason: String,
    ) -> Result<Vec<u8>, AuthError> {
        let a = self.0.clone();
        off(AuthError::Unexpected, move || {
            a.p256_sign(handle, ua_msg, reason)
        })
        .await
    }
}

/// Opens the SDK (spec §4) over the app's sync store and authenticator; blocks the calling thread (never a UI thread).
#[uniffi::export]
pub fn open_blocking(
    config: BindingConfig,
    store: Arc<dyn SyncStore>,
    authenticator: Option<Arc<dyn SyncAuthenticator>>,
) -> Result<Arc<binding::Sdk>, SdkError> {
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err(SdkError::Internal);
    }
    let auth = authenticator.map(self::authenticator);
    let config = config.sdk_config(Arc::new(StoreAdapter(store)), auth)?;
    // the opening's keystore read needs a runtime before the SDK's own exists: a current-thread one for that call
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| SdkError::Internal)?;
    let sdk = rt.block_on(crate::Sdk::open(config))?;
    Ok(binding::Sdk::new(sdk))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A sync store counting its unlocks.
    #[derive(Default)]
    struct Count(std::sync::atomic::AtomicU32);

    impl SyncStore for Count {
        fn get(&self, _: String, _: String) -> Result<Option<StoredItem>, StoreError> {
            Ok(None)
        }
        fn put_if(
            &self,
            _: String,
            _: Option<u64>,
            _: Vec<u8>,
            _: StorePolicy,
        ) -> Result<(), StoreError> {
            Ok(())
        }
        fn remove(&self, _: String) -> Result<(), StoreError> {
            Ok(())
        }
        fn lock(&self, _: String) -> Result<u64, StoreError> {
            Ok(7)
        }
        fn unlock(&self, token: u64) {
            assert_eq!(token, 7);
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    /// Review T26 C-7: the store's lock is released wherever it is dropped: on a thread where no runtime runs, and (the twin)
    /// inside the runtime that took it, which then shuts down at once.
    #[test]
    fn a_lock_is_released_wherever_it_is_dropped() {
        let unlocks = |c: &Count| {
            for _ in 0..100 {
                if c.0.load(Ordering::SeqCst) > 0 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            c.0.load(Ordering::SeqCst)
        };
        let rt = tokio::runtime::Builder::new_multi_thread().build().unwrap();
        let c = Arc::new(Count::default());
        let lock = rt
            .block_on(StoreAdapter(c.clone()).lock("keystore".into()))
            .unwrap();
        rt.shutdown_background();
        drop(lock);
        assert_eq!(unlocks(&c), 1, "dropped where no runtime runs");
        let rt = tokio::runtime::Builder::new_multi_thread().build().unwrap();
        let c = Arc::new(Count::default());
        rt.block_on(async {
            let lock = StoreAdapter(c.clone())
                .lock("keystore".into())
                .await
                .unwrap();
            drop(lock);
        });
        rt.shutdown_background();
        assert_eq!(
            unlocks(&c),
            1,
            "dropped inside its runtime, which then shuts down"
        );
    }
}
