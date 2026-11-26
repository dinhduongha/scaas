// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Runner: executes the App's commands against the SDK, each call spawned on the runtime, its result sent back as a
//! [`Msg`]; the event loop never awaits an SDK call (spec §3). UNAUDITED.

use crate::app::{Cmd, Msg};
use scaas_sdk::Sdk;
use std::sync::Arc;
use tokio::sync::mpsc::UnboundedSender;

pub struct Runner {
    sdk: Arc<Sdk>,
    tx: UnboundedSender<Msg>,
}

impl Runner {
    pub fn new(sdk: Arc<Sdk>, tx: UnboundedSender<Msg>) -> Runner {
        Runner { sdk, tx }
    }

    /// A command other than an exit (the event loop takes those), spawned; its result comes back as a `Msg`.
    pub fn run(&self, c: Cmd) {
        let (sdk, tx) = (self.sdk.clone(), self.tx.clone());
        match c {
            Cmd::Exit(_) => {}
            Cmd::VaultSeeds => {
                tokio::spawn(async move {
                    let r = sdk.vault().seeds().await.map_err(|e| e.code());
                    let _ = tx.send(Msg::Seeds(r));
                });
            }
            Cmd::VaultLockAll => {
                // the SDK's `SeedLocked` events bring the list up to date
                tokio::spawn(async move { sdk.vault().lock_all().await });
            }
        }
    }

    /// Every seed locked (before any exit, at `SIGTSTP`).
    pub async fn lock_all(&self) {
        self.sdk.vault().lock_all().await;
    }

    /// A result sent back to the App (a test hook's fake `Internal` comes this way).
    pub fn reply(&self, m: Msg) {
        let _ = self.tx.send(m);
    }
}
