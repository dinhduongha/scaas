// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The Runner: executes the App's commands against the SDK, each call spawned, its result sent back as a [`Msg`]. T1 holds
//! the lock at exit; plan T2 onwards adds the calls. UNAUDITED.

use crate::app::Msg;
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

    /// Every seed locked (before any exit, at `SIGTSTP`).
    pub async fn lock_all(&self) {
        self.sdk.vault().lock_all().await;
    }

    /// A result sent back to the App (a test hook's fake `Internal` comes this way).
    pub fn reply(&self, m: Msg) {
        let _ = self.tx.send(m);
    }
}
