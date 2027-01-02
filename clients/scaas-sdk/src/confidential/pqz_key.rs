// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The holder's PQZ key of the class a token reads (PQP-0143 point 7; CTR-PQZ-0037, PQP-0142): the registry's key on a `PRECOMPILE`
//! token, the key of the token's own scope on an `OFFCHAIN` one of its own key. The token's words choose it, never the caller; what the
//! chain holds for the holder is compared by whoever read it (`LegKeyMismatch`). Under a key that the token's verifier can recover, an
//! operation that decrypts takes the holder's acceptance with its own request, and its review says so. UNAUDITED.
use super::pqz::{holder_ua, key_space, OwnPk};
use super::pqz_pool::keys::KeySpace;
use super::words::W;
use crate::op::{field, KeyRef, Prepared, ReviewField, Source};
use crate::text::{hex, unhex};
use crate::vault::OpenSeed;
use crate::{Sdk, SdkError};
use scaas_ua::facade::pqz::{
    AcceptTokenKeyExposure, BuildRead, KeyCache, Mode, PqzHolderKey, PqzKey, PqzTokenKey,
    ProvenSecond, ProvenSecondTax, ProvenTax, SecondTransfer, TaxError, TaxPayment,
};
use scaas_ua::pqz3k::{PqzKeyHandle, Scope};
use serde_json::{json, Value};
use std::sync::Arc;

/// The holder's acceptance of the exposure of its key of one token, `token` on the chain `chain_uid`, given with each request that
/// decrypts under that key: a token of its own key without the opening. That token's verifier can recover the key, and whoever holds it
/// reads every amount of the holder in that token. The caller's statement that the holder was shown this and agreed; the SDK keeps none,
/// takes none of another token or chain, and makes none for the holder.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[serde(deny_unknown_fields)]
pub struct AcceptPqzTokenKeyExposure {
    /// `0x` + 64 hex
    pub chain_uid: String,
    /// `0x` + 40 hex
    pub token: String,
}

/// The review's line of an operation under such a key.
pub(crate) const LINE: &str = "exposure.tokenKey";
/// What it says.
pub(crate) const EXPOSURE: &str =
    "This token's verifier can recover your key of this token, and whoever holds that key reads \
every amount you hold, receive and send in this token.";

/// The holder's word for the token `token` of `space` on `chain_uid`, asked before a word of the holder is read:
/// `TokenKeyExposureNotAccepted` where that key is exposed and `accept` is none or another token's. `None`: no key it is asked for.
pub(crate) fn accepted(
    space: &KeySpace,
    (chain_uid, token): (&W, &[u8; 20]),
    accept: Option<&AcceptPqzTokenKeyExposure>,
) -> Result<Option<AcceptTokenKeyExposure>, SdkError> {
    if !space.exposed() {
        return Ok(None);
    }
    let of = |a: &AcceptPqzTokenKeyExposure| {
        let low = |s: &str| unhex(&s.to_ascii_lowercase()).ok();
        low(&a.chain_uid).is_some_and(|u| u == chain_uid)
            && low(&a.token).is_some_and(|t| t == token)
    };
    match accept.is_some_and(of) {
        true => Ok(Some(AcceptTokenKeyExposure {
            chain_uid: *chain_uid,
            token: *token,
        })),
        false => Err(SdkError::TokenKeyExposureNotAccepted),
    }
}

/// `a` as a facade's body names it.
pub(crate) fn named(a: &AcceptTokenKeyExposure) -> Value {
    json!({"chainUid": hex(&a.chain_uid), "token": hex(&a.token)})
}

/// What the holder is shown of the acceptance `a`, before the confirm.
pub(crate) fn shown(a: &AcceptTokenKeyExposure) -> ReviewField {
    let of = format!(
        "{EXPOSURE} Token {} on chain {}.",
        hex(&a.token),
        hex(&a.chain_uid)
    );
    field(LINE, &of, &of, Source::Derived)
}

/// `ConfirmationMissing`: `p` decrypted under an exposed key and its review does not say so.
pub(crate) fn told(p: &Prepared) -> Result<(), SdkError> {
    let says = || p.review().iter().any(|f| f.name == LINE);
    match p.t.exposed.get().is_none() || says() {
        true => Ok(()),
        false => Err(SdkError::ConfirmationMissing),
    }
}

/// A proven payment whose holder's statement its builder alone signs, over exactly the terms it was built with (PTX-0042, SAU-0031).
pub(crate) enum Statement {
    Taxed(Box<ProvenTax>),
    Second(Box<ProvenSecond>),
    SecondTaxed(Box<ProvenSecondTax>),
}

impl Statement {
    pub(crate) fn sign(
        &self,
        key: &dyn scaas_ua::wallet::Signer,
    ) -> Result<scaas_ua::ua_portable::UASig, SdkError> {
        Ok(match self {
            Statement::Taxed(p) => p.sign(p.shown(), key)?,
            Statement::Second(p) => p.sign(p.shown(), key)?,
            Statement::SecondTaxed(p) => p.sign(p.shown(), key)?,
        })
    }
}

enum Of {
    Registry(PqzKey),
    Own(PqzTokenKey),
    /// with the opening: the token's own, or the one its chain's shared-key tokens read
    Opening(PqzKeyHandle),
}

/// Whose key a token reads and whether its holder accepted what decrypting under it exposes: asked of the token alone, before a word of
/// the holder is read and before its key is opened.
pub(crate) struct Opens {
    space: KeySpace,
    chain_uid: W,
    token: [u8; 20],
    accept: Option<AcceptTokenKeyExposure>,
}

impl Opens {
    /// `TokenKeyExposureNotAccepted` where `token` reads a key its verifier can recover and `accept` is none or another token's;
    /// `Argument`: a `signer` that may hold no PQZ key; the wallet's and the pool's codes.
    pub(crate) async fn of(
        sdk: &Sdk,
        signer: &KeyRef,
        (chain, token): (&str, &str),
        accept: Option<&AcceptPqzTokenKeyExposure>,
    ) -> Result<Opens, SdkError> {
        // a locked wallet asks nothing of a node
        holder_ua(sdk, signer)?;
        Self::over(key_space(sdk, chain, token).await?, accept)
    }

    /// [`Self::of`] over what was read of the token.
    pub(crate) fn over(
        (space, chain_uid, token): (KeySpace, W, [u8; 20]),
        accept: Option<&AcceptPqzTokenKeyExposure>,
    ) -> Result<Opens, SdkError> {
        let accept = accepted(&space, (&chain_uid, &token), accept)?;
        Ok(Opens {
            space,
            chain_uid,
            token,
            accept,
        })
    }

    /// Whether the token's payments carry a sealed opening for each reader.
    pub(crate) fn opening(&self) -> bool {
        self.space.opening
    }

    /// Whether the token's proofs are checked by its verifier and not by the chain.
    pub(crate) fn offchain(&self) -> bool {
        self.space.scope.is_some()
    }

    /// The UA of `signer` and its key of `version` as the token reads it.
    pub(crate) fn key(&self, sdk: &Sdk, by: (&KeyRef, u64)) -> Result<(W, HolderKey), SdkError> {
        let of = (&self.chain_uid, &self.token);
        let (ua, mut key) = HolderKey::open(sdk, by, &self.space, of)?;
        key.accept = self.accept;
        Ok((ua, key))
    }

    /// What the review says of the acceptance, where the operation needed one.
    pub(crate) fn shown(&self) -> Option<ReviewField> {
        self.accept.as_ref().map(shown)
    }

    /// `p`, which decrypts or decrypted under this token's key: its review is held to say so before it is signed ([`told`]).
    pub(crate) fn mark(&self, p: &Prepared) {
        if self.accept.is_some() {
            let _ = p.t.exposed.set(());
        }
    }
}

/// The holder's key, its seed kept open with it.
#[derive(Clone)]
pub(crate) struct HolderKey {
    pub(crate) seed: Arc<OpenSeed>,
    of: Arc<Of>,
    /// given with each call that decrypts under a token's own key ([`Opens`])
    accept: Option<AcceptTokenKeyExposure>,
}

impl HolderKey {
    /// The UA of `signer` and its key of `version` that the token `token` of `space` on `chain_uid` reads. `TokenUncatalogued`: a
    /// combination of key modes no token has (CTR-PQZ-0037); `Argument`: a signer that may hold none.
    pub(crate) fn open(
        sdk: &Sdk,
        (signer, version): (&KeyRef, u64),
        space: &KeySpace,
        (chain_uid, token): (&W, &[u8; 20]),
    ) -> Result<(W, HolderKey), SdkError> {
        let (ua, seed, account, index) = holder_ua(sdk, signer)?;
        let of = match (space.number(), space.opening) {
            (1, false) => Of::Registry(seed.wallet.pqz_key_version(account, index, version)?),
            (3, false) => Of::Own(
                seed.wallet
                    .pqz_token_key_without_opening(account, index, chain_uid, token, version)?,
            ),
            (n @ (2 | 3), true) => {
                let KeyRef::Ua { kind, .. } = signer else {
                    return Err(SdkError::Argument);
                };
                Of::Opening(seed.wallet.pqz_scoped_key(&Scope {
                    account,
                    index,
                    ua,
                    kind: *kind,
                    chain_uid: *chain_uid,
                    token: (n == 3).then_some(*token),
                    version,
                })?)
            }
            _ => return Err(SdkError::TokenUncatalogued),
        };
        Ok((ua, HolderKey::new(seed, of)))
    }

    /// The registry key `k` of a group's open set.
    pub(crate) fn registry(seed: Arc<OpenSeed>, k: PqzKey) -> HolderKey {
        HolderKey::new(seed, Of::Registry(k))
    }

    fn new(seed: Arc<OpenSeed>, of: Of) -> HolderKey {
        HolderKey {
            seed,
            of: Arc::new(of),
            accept: None,
        }
    }

    pub(crate) fn key(&self) -> PqzHolderKey<'_> {
        match &*self.of {
            Of::Registry(k) => k.into(),
            Of::Own(k) => k.into(),
            Of::Opening(k) => k.into(),
        }
    }

    /// What the registry must hold for this key.
    pub(crate) fn own_pk(&self) -> OwnPk {
        OwnPk {
            pk: self.key().pk(),
            open_kem: match &*self.of {
                Of::Opening(k) => k.open_kem_pk(),
                _ => vec![],
            },
        }
    }

    pub(crate) fn pk(&self) -> Vec<u8> {
        self.key().pk()
    }

    /// `cmd` of the PQZ facade on `req` under this key, off the async workers under `Limits::max_concurrent_heavy`; `slot0`, `psid`: the
    /// token's own words of the read `req` is of, to which a token's own key is held before it is used.
    pub(crate) async fn call(
        &self,
        sdk: &Sdk,
        (slot0, psid): (W, W),
        cmd: &'static str,
        req: &Value,
    ) -> Result<Value, SdkError> {
        let body = super::json_bytes(req)?;
        let k = self.clone();
        let out = sdk
            .heavy(move || {
                let out = match &*k.of {
                    Of::Registry(of) => of.call(cmd, &body)?,
                    Of::Own(of) => of.call(cmd, &slot0, &psid, &body, k.accept.as_ref())?,
                    // its words name the token's class and relation, which the key is held to
                    Of::Opening(of) => of.call(cmd, &body)?,
                };
                Ok(zeroize::Zeroizing::new(out))
            })
            .await?;
        serde_json::from_str(&out).map_err(|_| SdkError::Internal)
    }

    /// The facade's `balance` of the account `words` under this key ([`Self::call`]).
    pub(crate) async fn balance(
        &self,
        sdk: &Sdk,
        slots: (W, W),
        words: &Value,
    ) -> Result<Value, SdkError> {
        match &*self.of {
            Of::Opening(_) => {
                let req = json!({"account": words});
                self.call(sdk, slots, "balance", &req).await
            }
            _ => self.call(sdk, slots, "balance", words).await,
        }
    }

    /// [`PqzKey::payment_tag`] of this key.
    pub(crate) fn payment_tag(&self, data: &[u8]) -> Result<[u8; 48], SdkError> {
        Ok(match &*self.of {
            Of::Registry(k) => k.payment_tag(data)?,
            Of::Own(k) => k.payment_tag(data)?,
            Of::Opening(k) => k.payment_tag(data)?,
        })
    }

    /// [`PqzKey::is_payment_tag`] of this key.
    pub(crate) fn is_payment_tag(&self, tag: &[u8], data: &[u8]) -> Result<bool, SdkError> {
        Ok(match &*self.of {
            Of::Registry(k) => k.is_payment_tag(tag, data)?,
            Of::Own(k) => k.is_payment_tag(tag, data)?,
            Of::Opening(k) => k.is_payment_tag(tag, data)?,
        })
    }

    /// [`PqzKey::prove_tax_payment`] of this key, `slot0` and `psid` as [`Self::call`] takes them.
    pub(crate) fn prove_tax_payment(
        &self,
        (slot0, psid): (&W, &W),
        debit: &[u8],
        read: &BuildRead,
        pay: &TaxPayment,
        mode: Mode,
    ) -> Result<ProvenTax, TaxError> {
        let cache = &mut KeyCache::default();
        match &*self.of {
            Of::Registry(k) => k.prove_tax_payment(debit, read, pay, mode, cache),
            Of::Own(k) => {
                let accept = self.accept.as_ref();
                k.prove_tax_payment(slot0, psid, debit, read, pay, mode, cache, accept)
            }
            Of::Opening(k) => k.prove_tax_payment_of(debit, read, pay, mode, cache),
        }
    }

    /// The registry key, by which alone a payment with a second auditor is proven: one of an off-chain verifier's token is refused
    /// before ([`super::pqz_second::verdict_form`]).
    fn second(&self) -> Result<&PqzKey, TaxError> {
        match &*self.of {
            Of::Registry(k) => Ok(k),
            _ => Err(scaas_ua::wallet::Error::Argument.into()),
        }
    }

    /// The transfer `pay` with its second auditor ([`PqzKey::prove_transfer_second_auditor`]).
    pub(crate) fn prove_transfer_second_auditor(
        &self,
        debit: &[u8],
        read: &BuildRead,
        pay: &SecondTransfer,
        mode: Mode,
    ) -> Result<ProvenSecond, TaxError> {
        let cache = &mut KeyCache::default();
        let k = self.second()?;
        k.prove_transfer_second_auditor(debit, read, pay, mode, cache)
    }

    /// The taxed payment `pay` with the second auditor `second` ([`PqzKey::prove_tax_payment_second_auditor`]).
    pub(crate) fn prove_tax_payment_second_auditor(
        &self,
        debit: &[u8],
        read: &BuildRead,
        (pay, second): (&TaxPayment, &W),
        mode: Mode,
    ) -> Result<ProvenSecondTax, TaxError> {
        let cache = &mut KeyCache::default();
        let k = self.second()?;
        k.prove_tax_payment_second_auditor(debit, read, pay, second, mode, cache)
    }
}
