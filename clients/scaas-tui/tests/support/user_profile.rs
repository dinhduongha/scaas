// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A run's user profile (plan T15): the "default" of the TUI's root under the run's data directory, protected under
//! [`PROFILE_PASS`] with the test KDF set, prepared through the SDK as the binary opens it.
#![allow(dead_code, clippy::unwrap_used)]

use scaas_sdk::user_profile::{
    KdfParams, ProfileSdkConfig, ProfileUnlock, ProfilesConfig, UserProfile, UserProfiles,
};
use scaas_sdk::{ChainProfile, RuntimeChoice, Sdk, SecretBytes};
use std::path::Path;
use std::sync::Arc;

/// The user profile's passphrase of a test run: a canary, never on a terminal nor in a log.
pub const PROFILE_PASS: &str = "amber-kiosk-29 user profile canary";

pub fn sec(s: &str) -> Arc<SecretBytes> {
    let b = zeroize::Zeroizing::new(s.as_bytes().to_vec());
    Arc::new(SecretBytes::from_zeroizing(b).unwrap())
}

/// The test set where the build has the hooks, else the SDK's default.
pub fn kdf() -> Option<KdfParams> {
    cfg!(feature = "test-hooks").then_some(KdfParams { m_kib: 8192, t: 1 })
}

/// The root under `dirs`.
pub async fn root(dirs: &Path) -> Arc<UserProfiles> {
    let r = dirs.join("data").join("scaas");
    let c = ProfilesConfig::new(r.to_str().unwrap().into());
    UserProfiles::new(c).await.unwrap()
}

/// "default" open and protected, made so at the first call; the caller locks it before the binary starts.
pub async fn default_open(dirs: &Path, chains: Vec<ChainProfile>) -> (Arc<UserProfile>, Arc<Sdk>) {
    let all = root(dirs).await;
    let i = all.list().await.unwrap().remove(0);
    let unlock = i
        .protected
        .then(|| ProfileUnlock::Passphrase(sec(PROFILE_PASS)));
    let p = all.open(i.id, unlock).await.unwrap();
    if !i.protected {
        p.set_passphrase(sec(PROFILE_PASS), kdf(), None, None)
            .await
            .unwrap();
    }
    let sdk = p.sdk(sdk_config(chains)).await.unwrap();
    (p, sdk)
}

pub fn sdk_config(chain_profiles: Vec<ChainProfile>) -> ProfileSdkConfig {
    ProfileSdkConfig {
        chain_profiles,
        rp_id: None,
        runtime: RuntimeChoice::Adopt(tokio::runtime::Handle::current()),
        clock: None,
        gas_tables: vec![],
        limits: None,
    }
}
