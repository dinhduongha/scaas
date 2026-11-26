// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Runner's side of the vault screens (plan T14 part A, spec §5.10; feature `pqvault`): it holds `pqvault-core`'s
//! `PqVault` scope and the vaults unlocked on this device by id, and turns its calls into view-model rows and codes. No vault
//! logic, no cryptography: P1 (CLI-PQV-06), verification, unlocking, opening and locking are `pqvault-core`'s through the
//! SDK. The passphrase crosses as the secret field's `Sec` (CLI-TUI-16) and is dropped after the call. An error crosses as its
//! code only (no plaintext, key or passphrase in any of them). UNAUDITED.

use crate::input::secret::Sec;
use crate::vm::vault::{Item, Row};
use pqvault_core::{Error, Instance, Passphrase, PqVault, Unlocked, VaultState, B32};
use scaas_sdk::op::KeyRef;
use std::collections::BTreeMap;
use tokio::sync::Mutex;

/// A `pqvault-core` error by code (`PassphraseWrong`, `SeedNotPqRooted`, ...); an SDK error by the SDK's code.
pub fn code(e: &Error) -> &'static str {
    match e {
        Error::SeedNotPqRooted => "SeedNotPqRooted",
        Error::UaKindNotPq => "UaKindNotPq",
        Error::PassphraseWrong => "PassphraseWrong",
        Error::PassphraseRequired => "PassphraseRequired",
        Error::PassphraseTooShort => "PassphraseTooShort",
        Error::PassphraseReused => "PassphraseReused",
        Error::PassphraseInvalid => "PassphraseInvalid",
        Error::PassKdfUnknown => "PassKdfUnknown",
        Error::EpochUnopenable { .. } => "EpochUnopenable",
        Error::ChainUnverified => "ChainUnverified",
        Error::Pending => "Pending",
        Error::Unreadable => "Unreadable",
        Error::Rollback => "Rollback",
        Error::Shape => "Shape",
        Error::NotAdmin => "NotAdmin",
        Error::NotMember => "NotMember",
        Error::Conflict(_) => "Conflict",
        Error::Sdk(e) => e.code(),
    }
}

/// The vaults of this process: the scope, the states last read (by vault id) and the unlocked ones.
pub struct Vaults {
    pub pv: PqVault,
    states: Mutex<BTreeMap<B32, (KeyRef, VaultState)>>,
    open: Mutex<BTreeMap<B32, Unlocked>>,
}

impl Vaults {
    pub fn new(pv: PqVault) -> Vaults {
        Vaults {
            pv,
            states: Mutex::new(BTreeMap::new()),
            open: Mutex::new(BTreeMap::new()),
        }
    }

    /// `vault list`: the user's vaults from state alone (P1 first, `SeedNotPqRooted` before any call), as rows.
    pub async fn list(&self, account: &KeyRef, at: &Instance) -> Result<Vec<Row>, &'static str> {
        let all = self.pv.recover(account, at).await.map_err(|e| code(&e))?;
        let rows = all.iter().map(Row::of).collect();
        let mut st = self.states.lock().await;
        for s in all {
            st.insert(s.vault_id, (account.clone(), s));
        }
        Ok(rows)
    }

    /// Keeps a state read elsewhere (a test's, a replica's) for [`Self::unlock`].
    pub async fn keep(&self, account: &KeyRef, s: VaultState) {
        self.states
            .lock()
            .await
            .insert(s.vault_id, (account.clone(), s));
    }

    /// `vault unlock`: a listed vault unlocked with the passphrase as typed (`None`: the vault has none), then its items
    /// opened. A pending vault is `Pending` and an unknown one `Argument`, before any call. The passphrase is dropped here.
    pub async fn unlock(&self, vault: B32, pass: Option<Sec>) -> Result<Vec<Item>, &'static str> {
        let (account, s) = self
            .states
            .lock()
            .await
            .get(&vault)
            .cloned()
            .ok_or("Argument")?;
        if s.pending {
            return Err("Pending");
        }
        let pass = pass.map_or(Passphrase::Off, |p| Passphrase::Given(p.0));
        let u = self
            .pv
            .unlock(&account, s, &pass)
            .await
            .map_err(|e| code(&e))?;
        drop(pass);
        let items = match self.pv.open_latest(&u).await {
            Ok(v) => v.iter().map(Item::of).collect(),
            Err(e) => {
                self.pv.lock(u);
                return Err(code(&e));
            }
        };
        if let Some(old) = self.open.lock().await.insert(vault, u) {
            self.pv.lock(old);
        }
        Ok(items)
    }

    /// The vaults unlocked now (their ids).
    pub async fn unlocked(&self) -> Vec<B32> {
        self.open.lock().await.keys().copied().collect()
    }

    /// A seed locked, the idle deadline, a hang-up, a suspend: every vault locked (its key handles wiped in `scaas-ua`).
    pub async fn lock_all(&self) {
        let all = std::mem::take(&mut *self.open.lock().await);
        for u in all.into_values() {
            self.pv.lock(u);
        }
    }
}
