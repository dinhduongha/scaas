// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The user profile's store (feature `user-profile`; user-profiles spec §7.2 "One store core, two faces", plan W1): the
//! [`PqChatStore`] face over the profile's part `pqchat` (`UserProfile::pqchat_part()`), the store's raw face whose stored
//! revision is the crate's own (0 absent, then +1). Sealed: every item under the profile's keys, its name an HMAC. Its calls
//! block (files, AEAD, a re-seal's write lock): [`crate::Items`] runs them on a blocking thread. A fault carries the store's
//! code by name (`ProfileLocked` after the profile's lock, `ProfileBusy`, `ProfilePartFull`, `ProfilePassphraseRequired`,
//! `Argument`, a rolled-back item's `ProfileRollback` on read as on write; review C-2, F-3), never `StoreIo`.
use crate::store::{Item, PqChatStore, StoreFault};
use scaas_sdk::user_profile::{Error, RawPart};
use std::sync::Arc;

/// `PqChatStore` over a profile's part `pqchat`. No `Debug`.
#[derive(Clone)]
pub struct ProfileStore(RawPart);

impl ProfileStore {
    pub fn new(part: RawPart) -> ProfileStore {
        ProfileStore(part)
    }
}

fn fault(e: Error) -> StoreFault {
    match e {
        Error::ProfileLocked => StoreFault::ProfileLocked,
        Error::VaultFormat | Error::ProfileFormat => StoreFault::VaultFormat,
        Error::ProfileRollback => StoreFault::ProfileRollback,
        Error::ProfileDamaged => StoreFault::ProfileDamaged,
        Error::ProfilePartFull => StoreFault::ProfilePartFull,
        Error::ProfileBusy => StoreFault::ProfileBusy,
        Error::ProfilePassphraseRequired => StoreFault::ProfilePassphraseRequired,
        Error::Argument => StoreFault::Argument,
        _ => StoreFault::Io,
    }
}

impl PqChatStore for ProfileStore {
    fn load(&self, key: &str) -> Result<Option<Item>, StoreFault> {
        // ponytail: the plaintext copied out of the store's `Zeroizing` buffer into a plain `Item.value` (review C-5 (d))
        Ok(self.0.get(key).map_err(fault)?.map(|(pt, revision)| Item {
            revision,
            value: pt.to_vec(),
        }))
    }

    fn replace(&self, key: &str, expected: u64, value: &[u8]) -> Result<bool, StoreFault> {
        match self.0.put(key, expected, value) {
            Ok(()) => Ok(true),
            Err(Error::StoreConflict) => Ok(false),
            Err(e) => Err(fault(e)),
        }
    }

    fn delete(&self, key: &str, expected: u64) -> Result<bool, StoreFault> {
        match self.0.delete(key, expected) {
            Ok(()) => Ok(true),
            Err(Error::StoreConflict) => Ok(false),
            Err(e) => Err(fault(e)),
        }
    }

    fn delete_unread(&self, key: &str) -> Result<(), StoreFault> {
        self.0.delete_unread(key).map_err(fault)
    }

    fn prune(&self, session: &str, epoch: u64) -> Result<(), StoreFault> {
        self.0.prune(session, epoch).map_err(fault)
    }

    fn pruned(&self, session: &str) -> Result<Option<u64>, StoreFault> {
        self.0.pruned(session).map_err(fault)
    }

    fn sealed(&self) -> bool {
        true
    }

    fn blocking(&self) -> Option<Arc<dyn PqChatStore>> {
        Some(Arc::new(self.clone()))
    }
}
