// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! Platform unlock (spec §7.1 `K_plat`, §7.6; plan W3b): the envelope's `platform` wrap, `{salt: 32 random bytes, wrap}`, `DEK_p`
//! under `K_plat = HKDF(platform secret, "scaas.profile.platform.v1")` with the wraps' public JSON in its AD (pinned format 4).
//! The platform secret is the app's (the key `scaas.profile.<id>.unlock` behind its biometric policy, asked by the SDK); this
//! crate takes it as bytes. Never on a hidden profile; `hide()`, a passphrase change and a KDF raise drop it (`hidden.rs`,
//! `reseal.rs`). UNAUDITED.
use crate::envelope::{Envelope, Platform, B64};
use crate::hidden::{unchanged, write_envelope};
use crate::profile::{open_code, read_envelope, OpenProfile, Profiles};
use crate::reseal::kdf_code;
use crate::{keychain_name, Error};
use base64::Engine;
use scaas_ua::wallet::ProfileKeys;
use std::sync::Arc;

/// The `platform` wrap of protected envelope `env` opened by `secret`: `ProfileOpen` without one or when it does not open.
pub(crate) fn unwrap(env: &Envelope, secret: &[u8]) -> Result<Arc<ProfileKeys>, Error> {
    let p = env.platform.as_ref().ok_or(Error::ProfileOpen)?;
    let wrap = B64.decode(&p.wrap).map_err(|_| Error::ProfileFormat)?;
    if wrap.len() != 60 {
        return Err(Error::ProfileFormat);
    }
    let keys = ProfileKeys::new();
    keys.open_platform(secret, &env.public_json()?, &wrap)
        .map_err(open_code)?;
    Ok(Arc::new(keys))
}

impl Profiles {
    /// The `platform.salt` of profile `id`'s envelope (public; `None` without a platform wrap): what the app's platform secret
    /// is asked with before [`Profiles::open_platform`]. `ProfileUnknown`, `ProfileFormat`.
    pub fn platform_salt(&self, id: &str) -> Result<Option<Vec<u8>>, Error> {
        if !crate::names::is_id(id) {
            return Err(Error::ProfileUnknown);
        }
        let (env, _) = read_envelope(&self.p.join(id), id)?.ok_or(Error::ProfileUnknown)?;
        env.platform
            .map(|p| B64.decode(p.salt).map_err(|_| Error::ProfileFormat))
            .transpose()
    }
}

impl OpenProfile {
    /// Adds the `platform` wrap (spec §7.6) on this open, protected (`ProfilePassphraseRequired`), visible (`Argument` on a
    /// hidden profile) profile: `passphrase` typed and checked against its wrap (`ProfileOpen`), `salt` the 32 bytes the app's
    /// platform secret `secret` was made with (else `Argument`), a secret that is not 32 bytes or is all zero `Argument`; one
    /// envelope write, the wrap replacing an earlier one, its label sealed with the name read under the store write lock
    /// (review A-5). `ProfileLocked` after lock.
    pub fn enable_platform(
        &self,
        passphrase: &[u8],
        salt: &[u8],
        secret: &[u8],
    ) -> Result<(), Error> {
        let core = self.core();
        core.live()?;
        let keys = core.keys().ok_or(Error::ProfilePassphraseRequired)?;
        if self.info().hidden || salt.len() != 32 {
            return Err(Error::Argument);
        }
        let id = self.info().id;
        let (env, bytes) = read_envelope(core.dir(), &id)?.ok_or(Error::ProfileFormat)?;
        self.check_pass(&env, passphrase)?;
        self.died(crate::Step::PlatformLocking);
        let w = core.write_lock()?;
        let mut env = unchanged(core, &id, &bytes)?;
        let info = self.info();
        if info.hidden {
            return Err(Error::Argument);
        }
        // review A-3: a lock between is `ProfileLocked`, a bad secret `Argument`
        let wrap = keys
            .wrap_platform(secret, &env.public_json()?)
            .map_err(kdf_code)?;
        env.platform = Some(Platform {
            salt: B64.encode(salt),
            wrap: B64.encode(wrap),
        });
        write_envelope(core, &w, &mut env, &info.name, false)
    }

    /// Drops the `platform` wrap (spec §7.6) in one envelope write and the keychain item `scaas.profile.<id>.unlock`; without a
    /// wrap only the item. No passphrase. `ProfileLocked` after lock.
    pub fn disable_platform(&self) -> Result<(), Error> {
        let core = self.core();
        core.live()?;
        self.died(crate::Step::PlatformLocking);
        let w = core.write_lock()?;
        // the name and the flag under the lock: a rename committed before it stays (review A-5)
        let info = self.info();
        let (mut env, _) = read_envelope(core.dir(), &info.id)?.ok_or(Error::ProfileFormat)?;
        if env.platform.take().is_some() {
            write_envelope(core, &w, &mut env, &info.name, info.hidden)?;
        }
        if let Some(kc) = &self.keychain {
            kc.delete(&keychain_name(&info.id, "unlock"))?;
        }
        Ok(())
    }
}
