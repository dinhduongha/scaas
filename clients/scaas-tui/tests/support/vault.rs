// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The vault fixture of the e2e tests (`tests/e2e_vault.rs`, `tests/group.rs` `b3_vault`): a UA registered and a vault created
//! through the SDK and `pqvault-core` before a binary starts, each write followed to `Landed`. Local only.
#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

use pqvault_core::records::{MemberKey, Num, B32};
use pqvault_core::{Instance, Mode, Passphrase, PqVault, VaultInfo, VaultState};
use scaas_sdk::account::{PaymentKemAttrs, Register, RegisterAttrs};
use scaas_sdk::app_core::AppCall;
use scaas_sdk::op::{KeyRef, OpState};
use scaas_sdk::Sdk;
use std::sync::Arc;
use std::time::Duration;

async fn follow(sdk: &Arc<Sdk>, op: String) -> OpState {
    for _ in 0..240 {
        let s = sdk.op().state(op.clone()).await.unwrap();
        if s.is_terminal() {
            return s;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    sdk.op().state(op).await.unwrap()
}

/// The fixture's operations (their ids), told apart from the binary's on the activity screen.
pub static KNOWN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

pub fn known(op: &str) {
    KNOWN.lock().unwrap().push(op.to_string());
}

/// `key`'s UA registered with its KEM key through the SDK, each write followed to `Landed` (PqVault's e2e's `register`).
pub async fn register(sdk: &Arc<Sdk>, key: &KeyRef, payer: &KeyRef) {
    let acc = sdk.account();
    let reviewed = acc
        .review_register(Register {
            key: key.clone(),
            chain: "anvil".into(),
            attrs: RegisterAttrs {
                pqz_key: false,
                kem: true,
                payment_kem: PaymentKemAttrs::NONE,
            },
            payer: payer.clone(),
        })
        .await
        .unwrap();
    for w in acc.prepare_register(reviewed).await.unwrap() {
        // `None`: stored on chain already, no transaction
        let Some(q) = acc.quote_registry_write(w.clone()).await.unwrap() else {
            continue;
        };
        let op = acc.submit_registry_write(w.clone(), q).await.unwrap();
        known(&op);
        let s = follow(sdk, op).await;
        assert!(matches!(s, OpState::Landed { .. }), "{}: {s:?}", w.entry());
    }
}

pub async fn send(sdk: &Arc<Sdk>, call: AppCall) {
    let op = sdk.wallet().submit_native_send(call.quote).await.unwrap();
    known(&op);
    let s = follow(sdk, op).await;
    assert!(matches!(s, OpState::Landed { .. }), "{s:?}");
}

/// A vault of `key` alone at `at` (PqVault's e2e's `create`).
#[allow(clippy::too_many_arguments)]
pub async fn create(
    pv: &PqVault,
    sdk: &Arc<Sdk>,
    payer: &KeyRef,
    at: &Instance,
    key: &KeyRef,
    pass: &Passphrase,
    name: &str,
    shared: bool,
) -> VaultState {
    let me = MemberKey {
        ua: pv.ua(key).unwrap(),
        key_id: Num(0),
        via: B32::default(),
    };
    let info = VaultInfo {
        name: name.into(),
        shared,
        icon: None,
        settings: None,
    };
    let p = pv
        .create_vault(key, &info, &[me], at, Mode::Portable, pass, payer.clone())
        .await
        .unwrap();
    let c = pv.confirm(p).await.unwrap();
    send(sdk, c.call.unwrap()).await;
    let s = c.signed;
    let vid = pqvault_core::records::vault_id(
        s.record.creator,
        s.record.nonce.0,
        0,
        s.record.home_chain,
        s.record.home_vault_contract,
    );
    pv.load(at, vid, pv.ua(key).unwrap()).await.unwrap()
}
