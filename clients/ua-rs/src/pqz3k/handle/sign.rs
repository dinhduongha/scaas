// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The holder's signature of what its scoped handle built (CLI-SGN-0051, ARCH-POS-0033): a debit's `PqzAuth` over the proven
//! statement and its proof, and the rollover's `PqzRollOver` ([`super::roll`]). No caller gives a digest or a statement: the call
//! takes the handle's own product and what the wallet showed its user, and signs only when both agree. The signing key is a
//! single key of the handle's own UA, of the same wallet store; it signs outside every lease, so a signer that locks the wallet
//! waits for nothing of this call. UNAUDITED.
use super::debit::ProvenDebit;
use super::{PqzKeyHandle, Refused};
use crate::facade::pqz::pqz_auth_message;
use crate::ua_portable::UASig;
use crate::wallet::{
    one_store, pool_struct, scaas_purpose, scaas_typed_data, ua_sig, Error, KeyRef, Signer,
};
use serde_json::Value;

/// An `msig`'s kind: it holds no single key.
pub(super) const MSIG: u16 = 0x0120;

/// `key` is a single key of `ua`.
pub(crate) fn single_key_of(key: &dyn Signer, ua: &[u8; 32]) -> Result<(), Refused> {
    match key.key_ref() {
        KeyRef::Ua { kind: MSIG, .. } => Err(Refused::MsigSigner),
        KeyRef::Ua { kind, key_data } if crate::derive_ua(kind, &key_data, false) == Ok(*ua) => {
            Ok(())
        }
        _ => Err(Refused::NotThisUa),
    }
}

impl PqzKeyHandle {
    /// The `PqzAuth` signature of `b`, purpose `zether-auth`, by `key`: `shown` is what the wallet showed its user of the
    /// debit. Refused with nothing signed: another handle's debit (`NotThisHandle`), any difference between `shown` and what
    /// was built (`NotShown`), an `msig`'s key (`MsigSigner`), a key of another UA (`NotThisUa`), a key of another wallet's store
    /// or a debit that names the PQZ pool's sink (PQP-0005; `Wallet(Argument)`).
    pub fn sign_debit(
        &self,
        b: &ProvenDebit,
        shown: &super::debit::DebitShown,
        key: &dyn Signer,
    ) -> Result<UASig, Refused> {
        self.live()?;
        if b.handle != self.id {
            return Err(Refused::NotThisHandle);
        }
        if *shown != b.shown {
            return Err(Refused::NotShown);
        }
        let m =
            pqz_auth_message(b.op(), b.stmt(), b.proof(), b.auditor()).map_err(Refused::Wallet)?;
        self.holder_sig(key, "PqzAuth", &b.shown.token, b.shown.terms.chain_id, &m)
    }

    /// `key`'s signature of the token's typed `primary` with `message`, once it is a single key of this handle's UA and store.
    pub(super) fn holder_sig(
        &self,
        key: &dyn Signer,
        primary: &str,
        token: &[u8; 20],
        chain_id: u64,
        message: &Value,
    ) -> Result<UASig, Refused> {
        single_key_of(key, &self.ua)?;
        one_store(self.secret.store_id(), key.wallet_store()).map_err(Refused::Wallet)?;
        let sign = || {
            let td = scaas_typed_data(primary, None, token, chain_id, &self.chain_uid, message)?;
            if pool_struct(&td) {
                return Err(Error::Argument);
            }
            ua_sig(key, None, &scaas_purpose(&td)?, &td.digest()?)
        };
        sign().map_err(Refused::Wallet)
    }
}
