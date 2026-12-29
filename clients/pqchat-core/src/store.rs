// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The crate's store (spec §7, CLI-PQC-0009): a cache with no secret and no source of truth, behind a small interface the app
//! implements. Items are keyed apart, each with its own revision; a write replaces one item at its expected revision, and
//! the crate retries a changed item at most three times (`StoreConflict`). The app keeps the storage encrypted at rest under
//! its own store key and out of backups; the crate holds no key. With user profiles (feature `user-profile`) the store is the
//! profile's sealed part `pqchat` ([`crate::profile_store::ProfileStore`]; user-profiles spec §7.2): a synchronous face whose
//! calls [`Items`] runs on a blocking thread, and whose faults carry the profile store's code.
use crate::model::Epoch;
use crate::PqChatError;
use scaas_sdk::SdkError;
use serde::{de::DeserializeOwned, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

/// A stored item: its bytes and its revision (1 for the first write, then one more per write).
#[derive(Clone, PartialEq, Eq)]
pub struct Item {
    pub revision: u64,
    // ponytail: a plain `Vec` (not wiped), so a draft's plaintext copied out of the profile store's `Zeroizing` buffer
    // stays until freed (review C-5 (d), user-profiles spec §7.2); `Zeroizing<Vec<u8>>` here if the store keeps more plaintext
    pub value: Vec<u8>,
}

/// The app's storage failed: the profile store's code by its own name (user-profiles spec §7.2, O21: after a profile lock
/// `ProfileLocked`, not `StoreIo`; review C-2), else `Io`. It carries nothing else: no key, no path, no text of the app's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreFault {
    /// any other failure: `StoreIo`
    Io,
    ProfileLocked,
    VaultFormat,
    ProfileRollback,
    ProfileDamaged,
    /// the profile part's 65,536 entries reached (user-profiles spec §7.2): by name, never a drop
    ProfilePartFull,
    /// the store write lock held past the writer's wait (user-profiles spec §7.3 step 1): nothing written, the caller retries
    ProfileBusy,
    /// an unprotected profile, which holds no part `pqchat` (user-profiles spec §7.1): a passphrase first
    ProfilePassphraseRequired,
    /// a value above the store's 16 MiB, or a name out of its form
    Argument,
}

/// The store name of an item of epoch `e` (user-profiles spec §7.2, CLI-PQC-0009): `e/<session>/<epoch number>/<rest>`, so
/// [`PqChatStore::prune`] removes it with its epoch.
pub fn epoch_item(e: &Epoch, rest: &str) -> String {
    format!("e/{}/{}/{rest}", e.session_id, e.epoch)
}

/// The session and epoch number of an [`epoch_item`] name; `None` for another name.
fn epoch_of(key: &str) -> Option<(&str, u64)> {
    let mut it = key.strip_prefix("e/")?.splitn(3, '/');
    Some((it.next()?, it.next()?.parse().ok()?))
}

/// Whether `key` is an item the crate rebuilds from other data, the only items [`Items::delete_unread`] takes (controller
/// 2026-11-29 call 5, CLI-PQC-0009), a closed list: `sessions` (rebuilt from the chain by recovery, `sessionsOf` /
/// `latestEpoch`) and `prefs/<session>` (the defaults). Never `device`, a counter or an [`epoch_item`]: a rolled-back one of
/// those stays fail closed (a new anchor at [`crate::PqChat::start_device`], or a fresh user profile).
pub fn rebuilt(key: &str) -> bool {
    key == "sessions"
        || key
            .strip_prefix("prefs/")
            .is_some_and(|s| !s.is_empty() && !s.contains('/'))
}

/// The storage interface the app implements.
pub trait PqChatStore: Send + Sync {
    /// The item `key`, `None` when absent.
    fn load(&self, key: &str) -> Result<Option<Item>, StoreFault>;
    /// Replaces the item `key` with `value` if its revision is `expected` (0: absent), then its revision is `expected + 1`;
    /// `Ok(false)` when the item's revision is another, nothing written. A fault keeps the old item.
    fn replace(&self, key: &str, expected: u64, value: &[u8]) -> Result<bool, StoreFault>;
    /// Removes the item `key` if its revision is `expected` (0: absent, nothing removed); `Ok(false)` when it is another. The
    /// default: `Io` (a store that cannot remove; only a sealed store's drafts are removed, CLI-PQC-0018 F5).
    fn delete(&self, _key: &str, _expected: u64) -> Result<bool, StoreFault> {
        Err(StoreFault::Io)
    }
    /// Removes the item `key` without reading it (a rolled-back one too), so that its old bytes put back are refused and its
    /// next write lands above them (in a profile: the raw face's unread delete, which keeps a tombstone; user-profiles spec
    /// §7.2). [`Items::delete_unread`] calls it only for a [`rebuilt`] item. The default: `Io`.
    fn delete_unread(&self, _key: &str) -> Result<(), StoreFault> {
        Err(StoreFault::Io)
    }
    /// Removes for good every [`epoch_item`] of `session` whose epoch number is at or below `epoch`, and refuses them from then
    /// on (a load, a replace, a delete: a fault); the session's watermark only rises (a lower `epoch` changes nothing). The
    /// default keeps everything: a store with no bound of its own.
    fn prune(&self, _session: &str, _epoch: u64) -> Result<(), StoreFault> {
        Ok(())
    }
    /// `session`'s watermark of [`PqChatStore::prune`], `None` before its first prune.
    fn pruned(&self, _session: &str) -> Result<Option<u64>, StoreFault> {
        Ok(None)
    }
    /// Whether the items are sealed in the user profile's store (CLI-PQC-0018 F5: drafts are kept there only). Default false.
    fn sealed(&self) -> bool {
        false
    }
    /// A shared handle of this store when its calls block (file I/O, a lock wait): [`Items`] runs them on the runtime's
    /// blocking threads through it (feature `user-profile`). `None` (the default): called in place. Only inside a Tokio
    /// runtime: a call polled outside one (a binding's own executor) runs in place even with a handle, and can block the
    /// caller's thread up to the profile store's 120 s write-lock wait (review C-7; the SDK's runtime handle instead is W7's).
    /// A caller future dropped while its call runs does not cancel the write: a counter it takes is then skipped, never used
    /// twice.
    fn blocking(&self) -> Option<Arc<dyn PqChatStore>> {
        None
    }
}

/// An in-memory store: the reference implementation of [`PqChatStore`] and the tests' store.
#[derive(Default)]
pub struct MemoryStore {
    items: Mutex<HashMap<String, Item>>,
    pruned: Mutex<HashMap<String, u64>>,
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
            pruned: Mutex::new(
                self.pruned
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
            ),
        }
    }

    /// How many items it holds.
    pub fn count(&self) -> usize {
        self.items
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// `Io` for an item of a pruned epoch.
    fn live(&self, key: &str) -> Result<(), StoreFault> {
        let pruned = self.pruned.lock().unwrap_or_else(PoisonError::into_inner);
        match epoch_of(key).is_some_and(|(s, e)| pruned.get(s).is_some_and(|w| e <= *w)) {
            true => Err(StoreFault::Io),
            false => Ok(()),
        }
    }
}

impl PqChatStore for MemoryStore {
    fn load(&self, key: &str) -> Result<Option<Item>, StoreFault> {
        self.live(key)?;
        Ok(self
            .items
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .cloned())
    }

    fn replace(&self, key: &str, expected: u64, value: &[u8]) -> Result<bool, StoreFault> {
        self.live(key)?;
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

    fn delete(&self, key: &str, expected: u64) -> Result<bool, StoreFault> {
        self.live(key)?;
        let mut items = self.items.lock().unwrap_or_else(PoisonError::into_inner);
        if items.get(key).map_or(0, |i| i.revision) != expected {
            return Ok(false);
        }
        items.remove(key);
        Ok(true)
    }

    fn delete_unread(&self, key: &str) -> Result<(), StoreFault> {
        self.live(key)?;
        self.items
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(key);
        Ok(())
    }

    fn prune(&self, session: &str, epoch: u64) -> Result<(), StoreFault> {
        let mut pruned = self.pruned.lock().unwrap_or_else(PoisonError::into_inner);
        let w = pruned.entry(session.to_string()).or_insert(epoch);
        *w = (*w).max(epoch);
        let w = *w;
        self.items
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|k, _| !epoch_of(k).is_some_and(|(s, e)| s == session && e <= w));
        Ok(())
    }

    fn pruned(&self, session: &str) -> Result<Option<u64>, StoreFault> {
        Ok(self
            .pruned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(session)
            .copied())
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
        StoreFault::ProfilePartFull => PqChatError::Sdk(SdkError::ProfilePartFull),
        StoreFault::ProfileBusy => PqChatError::Sdk(SdkError::ProfileBusy),
        StoreFault::ProfilePassphraseRequired => {
            PqChatError::Sdk(SdkError::ProfilePassphraseRequired)
        }
        StoreFault::Argument => PqChatError::Sdk(SdkError::Argument),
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

    /// Removes the item `key` (absent: nothing) at the revision read; a changed item is read again, at most [`TRIES`] times
    /// (`StoreConflict`).
    pub async fn delete(&self, key: &str) -> Result<(), PqChatError> {
        for _ in 0..TRIES {
            let Some(i) = call(self.0, key, |s, k| s.load(k)).await? else {
                return Ok(());
            };
            let r = i.revision;
            if call(self.0, key, move |s, k| s.delete(k, r)).await? {
                return Ok(());
            }
        }
        tracing::debug!(code = "StoreConflict", "store");
        Err(PqChatError::StoreConflict)
    }

    /// [`PqChatStore::delete_unread`] of `key`, only a [`rebuilt`] item (else `Argument`, nothing removed).
    pub async fn delete_unread(&self, key: &str) -> Result<(), PqChatError> {
        if !rebuilt(key) {
            return Err(io(StoreFault::Argument));
        }
        call(self.0, key, |s, k| s.delete_unread(k)).await
    }

    /// [`PqChatStore::prune`] of `session` at `epoch`.
    pub async fn prune(&self, session: &str, epoch: u64) -> Result<(), PqChatError> {
        call(self.0, session, move |s, k| s.prune(k, epoch)).await
    }

    /// [`PqChatStore::pruned`] of `session`.
    pub async fn pruned(&self, session: &str) -> Result<Option<u64>, PqChatError> {
        call(self.0, session, |s, k| s.pruned(k)).await
    }
}

impl crate::PqChat {
    /// After a store call on the [`rebuilt`] item `key` failed with `e`: a `ProfileRollback` deletes it unread (controller
    /// 2026-11-29 call 5, CLI-PQC-0009), tells the app (`Event::ItemReset`), and the caller goes on from its absence:
    /// `sessions` is rebuilt from the chain by recovery ([`crate::PqChat::sessions`], every session asked again as on a fresh
    /// device), `prefs/<session>` starts from the defaults. Any other error is returned as it is; another item is `Argument`
    /// ([`Items::delete_unread`]'s list).
    pub(crate) async fn reset_rolled_back(
        &self,
        key: &str,
        e: PqChatError,
    ) -> Result<(), PqChatError> {
        if !matches!(e, PqChatError::Sdk(SdkError::ProfileRollback)) {
            return Err(e);
        }
        Items(&*self.store).delete_unread(key).await?;
        self.event(crate::Event::ItemReset {
            session: key.strip_prefix("prefs/").map(str::to_string),
        });
        Ok(())
    }
}
