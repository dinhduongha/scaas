// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The crate's store (spec §7, CLI-PQC-09): a cache with no secret and no source of truth, behind a small interface the app
//! implements. Items are keyed apart, each with its own revision; a write replaces one item at its expected revision, and
//! the crate retries a changed item at most three times (`StoreConflict`). The app keeps the storage encrypted at rest under
//! its own store key and out of backups; the crate holds no key. With user profiles (feature `user-profile`) the store is the
//! profile's sealed part `pqchat` ([`crate::profile_store::ProfileStore`]; user-profiles spec §7.2): a synchronous face whose
//! calls [`Items`] runs on a blocking thread, and whose faults carry the profile store's code.
use crate::PqChatError;
use scaas_sdk::SdkError;
use serde::{de::DeserializeOwned, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

/// A stored item: its bytes and its revision (1 for the first write, then one more per write).
#[derive(Clone, PartialEq, Eq)]
pub struct Item {
    pub revision: u64,
    pub value: Vec<u8>,
}

/// The app's storage failed: the profile store's code (user-profiles spec §7.2: after a profile lock `ProfileLocked`, not
/// `StoreIo`), else `Io`. It carries nothing else: no key, no path, no text of the app's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreFault {
    /// any other failure: `StoreIo`
    Io,
    ProfileLocked,
    VaultFormat,
    ProfileRollback,
    ProfileDamaged,
}

/// The storage interface the app implements.
pub trait PqChatStore: Send + Sync {
    /// The item `key`, `None` when absent.
    fn load(&self, key: &str) -> Result<Option<Item>, StoreFault>;
    /// Replaces the item `key` with `value` if its revision is `expected` (0: absent), then its revision is `expected + 1`;
    /// `Ok(false)` when the item's revision is another, nothing written. A fault keeps the old item.
    fn replace(&self, key: &str, expected: u64, value: &[u8]) -> Result<bool, StoreFault>;
    /// Whether the items are sealed in the user profile's store (CLI-PQC-18 F5: drafts are kept there only). Default false.
    fn sealed(&self) -> bool {
        false
    }
    /// A shared handle of this store when its calls block (file I/O, a lock wait): [`Items`] runs them on the runtime's
    /// blocking threads through it (feature `user-profile`). `None` (the default): called in place.
    fn blocking(&self) -> Option<Arc<dyn PqChatStore>> {
        None
    }
}

/// An in-memory store: the reference implementation of [`PqChatStore`] and the tests' store.
#[derive(Default)]
pub struct MemoryStore {
    items: Mutex<HashMap<String, Item>>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// A copy of every item (a copied data directory).
    pub fn copy(&self) -> Self {
        MemoryStore {
            items: Mutex::new(
                self.items
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
            ),
        }
    }
}

impl PqChatStore for MemoryStore {
    fn load(&self, key: &str) -> Result<Option<Item>, StoreFault> {
        Ok(self
            .items
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .cloned())
    }

    fn replace(&self, key: &str, expected: u64, value: &[u8]) -> Result<bool, StoreFault> {
        let mut items = self.items.lock().unwrap_or_else(PoisonError::into_inner);
        let revision = items.get(key).map_or(0, |i| i.revision);
        if revision != expected {
            return Ok(false);
        }
        items.insert(
            key.to_string(),
            Item {
                revision: expected + 1,
                value: value.to_vec(),
            },
        );
        Ok(true)
    }
}

/// How often a changed item is read again before `StoreConflict`.
pub const TRIES: usize = 3;

fn io(f: StoreFault) -> PqChatError {
    // the profile store's codes as the SDK's of the same name (spec §8: the SDK's codes pass through by their own names)
    let e = match f {
        StoreFault::Io => PqChatError::StoreIo,
        StoreFault::ProfileLocked => PqChatError::Sdk(SdkError::ProfileLocked),
        StoreFault::VaultFormat => PqChatError::Sdk(SdkError::VaultFormat),
        StoreFault::ProfileRollback => PqChatError::Sdk(SdkError::ProfileRollback),
        StoreFault::ProfileDamaged => PqChatError::Sdk(SdkError::ProfileDamaged),
    };
    tracing::debug!(code = e.code(), "store");
    e
}

/// One store call: on a blocking thread when the store has a [`PqChatStore::blocking`] handle and a Tokio runtime runs this
/// task (user-profiles spec §7.2: a synchronous face never waits on a future), else in place.
async fn call<R: Send + 'static>(
    store: &dyn PqChatStore,
    key: &str,
    f: impl FnOnce(&dyn PqChatStore, &str) -> Result<R, StoreFault> + Send + 'static,
) -> Result<R, PqChatError> {
    #[cfg(feature = "user-profile")]
    if let (Some(s), Ok(rt)) = (store.blocking(), tokio::runtime::Handle::try_current()) {
        let key = key.to_string();
        return rt
            .spawn_blocking(move || f(&*s, &key))
            .await
            .map_err(|_| io(StoreFault::Io))?
            .map_err(io);
    }
    f(store, key).map_err(io)
}

/// Typed items over the app's store: JSON values of the crate's own types (never signed bytes).
pub struct Items<'a>(pub &'a dyn PqChatStore);

impl Items<'_> {
    /// The item `key` as a `T`; an item that does not decode is `StoreIo`.
    pub async fn get<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>, PqChatError> {
        match call(self.0, key, |s, k| s.load(k)).await? {
            None => Ok(None),
            Some(i) => serde_json::from_slice(&i.value)
                .map(Some)
                .map_err(|_| io(StoreFault::Io)),
        }
    }

    /// Reads the item `key`, applies `f` and writes the result at the revision read; a changed item is read again, at most
    /// [`TRIES`] times (`StoreConflict`). `f`'s error writes nothing.
    pub async fn update<T, F>(&self, key: &str, mut f: F) -> Result<T, PqChatError>
    where
        T: Serialize + DeserializeOwned,
        F: FnMut(Option<T>) -> Result<T, PqChatError>,
    {
        for _ in 0..TRIES {
            let cur = call(self.0, key, |s, k| s.load(k)).await?;
            let (revision, old) = match cur {
                None => (0, None),
                Some(i) => (
                    i.revision,
                    Some(serde_json::from_slice(&i.value).map_err(|_| io(StoreFault::Io))?),
                ),
            };
            let new = f(old)?;
            let bytes = serde_json::to_vec(&new).map_err(|_| PqChatError::Internal)?;
            if call(self.0, key, move |s, k| s.replace(k, revision, &bytes)).await? {
                return Ok(new);
            }
        }
        tracing::debug!(code = "StoreConflict", "store");
        Err(PqChatError::StoreConflict)
    }
}
