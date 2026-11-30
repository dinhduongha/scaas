// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Plan B3a: the TUI's multi-PTY acceptance over one local chain and one Synapse (`tests/support/group.rs`; gate `tui-group`,
//! ignored by default: needs `anvil`, `forge`, `cast`, `smartcontracts/evm/lib` and Docker). A `dev-chain-profiles` build
//! with `pqchat` and `test-hooks`. Local only, never the SCaaS testnet.
//!
//! `two_ptys`, the harness's smoke: two real binaries, each on its own pseudo-terminal and data directory, each its seed
//! unlocked, its UA's chat view opened and its Matrix user signed in to the world's Synapse; the server holds one device of
//! each user's login (by the TUI's device name); both quit cleanly. Then each byte stream: no passphrase canary, no Matrix password, nothing outside the
//! allow-list (no OSC, DCS, APC, PM).
#![cfg(all(
    feature = "pqchat",
    feature = "dev-chain-profiles",
    feature = "test-hooks"
))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../../pqchat-core/tests/common/chain.rs"]
mod chain;
#[path = "support/group.rs"]
mod group;
#[path = "support/pty.rs"]
mod pty;
#[path = "../../pqchat-core/tests/e2e/matrix.rs"]
#[allow(dead_code)]
mod synapse;

use group::{Instance, World};
use pty::{contains, foreign_sequences};

/// The byte stream of a finished instance: no canary, no password; the positive control (its UA drawn) in it.
fn scanned(i: &Instance) {
    let b = i.p.bytes();
    assert!(
        contains(&b, &i.ua.as_bytes()[..18]),
        "[{}] the scan's control: the UA drawn",
        i.user
    );
    assert!(
        !contains(&b, i.pass.as_bytes()),
        "[{}] the passphrase reached the terminal",
        i.user
    );
    assert!(
        !contains(&b, synapse::PASSWORD.as_bytes()),
        "[{}] the Matrix password reached the terminal",
        i.user
    );
    assert_eq!(foreign_sequences(&b), Vec::<String>::new(), "[{}]", i.user);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs anvil, forge, cast, smartcontracts/evm/lib and Docker (gate tui-group)"]
async fn two_ptys() {
    let w = World::start(2).await;
    let mut a = w.instance(0).await;
    let mut b = w.instance(1).await;
    for i in [&mut a, &mut b] {
        i.unlock();
        i.chat();
        i.login(&w.synapse.base, synapse::PASSWORD);
        println!("[{}] signed in on its own PTY", i.user);
    }
    for i in [&a, &b] {
        // the login's device by the name the TUI gives it (the server also keeps the registration's and hidden ones)
        let devices = w.synapse.sql(
            "select count(*) from devices where user_id=? and display_name=? and not hidden",
            &[
                &format!("@{}:localhost", i.user),
                scaas_tui::vm::chat::DEVICE,
            ],
        );
        assert_eq!(devices, 1, "[{}] the TUI's device on the server", i.user);
    }
    for i in [&mut a, &mut b] {
        assert!(i.quit().success(), "[{}] exit", i.user);
        scanned(i);
    }
    println!("two_ptys: both signed in, both quit, both streams scanned");
}
