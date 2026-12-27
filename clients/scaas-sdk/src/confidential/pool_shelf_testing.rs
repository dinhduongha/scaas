// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What both pools' store tests share: a store that counts and keeps every write, an SDK over it. Test material only.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::found::is_index;
use crate::vault::{MemoryStore, SecureStore, StoreError, StoreLock, StorePolicy, StoredItem};
use crate::{Limits, RuntimeChoice, Sdk, SdkConfig};
use scaas_ua::wallet::SecretBytes;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

pub(crate) const PASS: &str = "river-otter-7 ünï";

/// A store (a memory store, or a user profile's part `sdk`) that counts writes, keeps every byte written, and can answer one
/// index write with a competing writer's (`Conflict`, that writer's index kept).
pub(crate) struct Recording {
    pub(crate) inner: Arc<dyn SecureStore>,
    pub(crate) writes: AtomicUsize,
    pub(crate) written: Mutex<Vec<(String, Vec<u8>)>>,
    pub(crate) rival: Mutex<Option<Vec<u8>>>,
    /// how many more writes and deletions there are before the process is gone (none: no such stop)
    pub(crate) left: Mutex<Option<usize>>,
}

impl Recording {
    pub(crate) fn over(inner: Arc<dyn SecureStore>) -> Recording {
        Recording {
            inner,
            writes: AtomicUsize::default(),
            written: Mutex::default(),
            rival: Mutex::default(),
            left: Mutex::default(),
        }
    }

    fn step(&self) -> Result<(), StoreError> {
        let mut left = self.left.lock().unwrap();
        match left.as_mut() {
            Some(0) => return Err(StoreError::Io),
            Some(n) => *n -= 1,
            None => {}
        }
        Ok(())
    }
}

impl Default for Recording {
    fn default() -> Recording {
        Recording::over(MemoryStore::new())
    }
}

#[async_trait::async_trait]
impl SecureStore for Recording {
    async fn get(&self, name: String, reason: String) -> Result<Option<StoredItem>, StoreError> {
        self.inner.get(name, reason).await
    }
    async fn put_if(
        &self,
        name: String,
        prev: Option<u64>,
        bytes: Vec<u8>,
        policy: StorePolicy,
    ) -> Result<(), StoreError> {
        let rival = match is_index(&name) {
            true => self.rival.lock().unwrap().take(),
            false => None,
        };
        if let Some(theirs) = rival {
            self.inner.put_if(name, prev, theirs, policy).await?;
            return Err(StoreError::Conflict);
        }
        self.step()?;
        self.writes.fetch_add(1, Ordering::SeqCst);
        self.written
            .lock()
            .unwrap()
            .push((name.clone(), bytes.clone()));
        self.inner.put_if(name, prev, bytes, policy).await
    }
    async fn delete(&self, name: String) -> Result<(), StoreError> {
        self.step()?;
        self.writes.fetch_add(1, Ordering::SeqCst);
        self.inner.delete(name).await
    }
    async fn lock(&self, name: String) -> Result<Arc<StoreLock>, StoreError> {
        self.inner.lock(name).await
    }
    async fn settle(&self) -> Result<(), StoreError> {
        self.inner.settle().await
    }
}

pub(crate) fn sec(s: &str) -> Arc<SecretBytes> {
    Arc::new(SecretBytes::from_zeroizing(Zeroizing::new(s.as_bytes().to_vec())).unwrap())
}

impl Recording {
    /// Whether any write so far holds `needle` in clear.
    pub(crate) fn holds_in_clear(&self, needle: &[u8]) -> bool {
        let w = self.written.lock().unwrap();
        w.iter().any(|(_, b)| holds(b, needle))
    }
}

pub(crate) async fn open(store: Arc<Recording>) -> Arc<Sdk> {
    Sdk::open(SdkConfig {
        chain_profiles: vec![],
        store,
        authenticator: None,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        limits: Limits::default(),
        clock: None,
        gas_tables: vec![],
    })
    .await
    .unwrap()
}

/// Whether `needle` occurs in `hay` raw, as hex, as the numbers serde writes a byte array as, as hex of a text that has it as
/// either, or as base64.
pub(crate) fn holds(hay: &[u8], needle: &[u8]) -> bool {
    use base64::Engine;
    let hex = |b: &[u8]| crate::text::hex(b).split_off(2).into_bytes();
    let numbers = needle.iter().map(u8::to_string).collect::<Vec<_>>();
    let numbers = numbers.join(",").into_bytes();
    let forms = [
        needle.to_vec(),
        hex(needle),
        hex(&hex(needle)),
        hex(&numbers),
        numbers,
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(needle)
            .into_bytes(),
        base64::engine::general_purpose::STANDARD_NO_PAD
            .encode(needle)
            .into_bytes(),
    ];
    forms
        .iter()
        .any(|f| hay.windows(f.len()).any(|w| w == f.as_slice()))
}
