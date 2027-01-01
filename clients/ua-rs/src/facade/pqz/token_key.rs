// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The key of one `OFFCHAIN` token with its own key and WITHOUT the opening (class `offchain-token`, CTR-PQZ-0037; owner
//! 2026-11-13: an exposure the holder accepts per token): the facade's debits and the holder's reads under that key, no second prover. The seed is the
//! same with and without the opening, so the token's raw words decide at every call, before any key use: nothing here decrypts
//! for a token with the opening, whose key is [`crate::pqz3k::PqzKeyHandle`]'s; neither handle is made from the other.
//! UNAUDITED.
use super::*;

/// The holder's acceptance of the exposure of its key of one token, `token` on the chain `chain_uid`, given with each call that
/// decrypts under that key (PQP-0142): **the token's verifier can recover the holder's key of this token** from what the holder
/// does with crafted credits, and then every chain observer reads the holder's amounts in this token. Nothing else is exposed:
/// no other token's key, no funds (every debit still needs the holder's signature). It is the holder's word: nothing here keeps
/// one, takes one of another token or chain, or makes one for the holder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcceptTokenKeyExposure {
    pub chain_uid: [u8; 32],
    pub token: [u8; 20],
}

/// The commands of [`PqzTokenKey::call`] that decrypt.
const DECRYPTS: [&str; 6] = [
    "proveTransfer",
    "proveTransferMulti",
    "proveBurn",
    "proveRefresh",
    "balance",
    "openMemo",
];

/// See the module. Made by [`crate::wallet::Wallet::pqz_token_key_without_opening`] only, bound to its chain and token.
pub struct PqzTokenKey {
    key: PqzKey,
    chain_uid: Word,
    token: [u8; 20],
}

/// [`crate::wallet::Wallet::pqz_token_key_without_opening`].
pub(crate) fn derive(
    store: &Arc<SecretStore>,
    account: u32,
    index: u32,
    chain_uid: &Word,
    token: &[u8; 20],
    version: u64,
) -> Result<PqzTokenKey> {
    super::super::release_or_unlocked()?;
    let id = KeyId::PqzToken(account, index, *chain_uid, *token, version);
    let (secret, pk) = store.key(id, |seed| {
        let seed32 = crate::pqz3k::pqz_token_key_seed_without_opening(
            seed, account, index, chain_uid, token, version,
        );
        let pk = keygen(&seed32[..])?.0.pk.to_vec();
        Ok((Zeroizing::new(seed32.to_vec()), pk))
    })?;
    Ok(PqzTokenKey {
        key: PqzKey {
            account,
            index,
            version: Some(version),
            pk,
            secret,
            session: Default::default(),
        },
        chain_uid: *chain_uid,
        token: *token,
    })
}

impl PqzTokenKey {
    /// `pk = A·s + e`, `PK` bytes of this build's set.
    pub fn pk(&self) -> Vec<u8> {
        self.key.pk()
    }

    /// The key, for a call that decrypts under it: `TokenKeyExposureNotAccepted` unless `accept` names this handle's chain and
    /// token.
    pub(crate) fn accepted(&self, accept: Option<&AcceptTokenKeyExposure>) -> Result<&PqzKey> {
        match accept {
            Some(a) if (a.chain_uid, a.token) == (self.chain_uid, self.token) => Ok(&self.key),
            _ => Err(Error::TokenKeyExposureNotAccepted),
        }
    }

    /// [`PqzKey::call`] of `proveTransfer`, `proveTransferMulti`, `proveBurn`, `proveRefresh`, `balance` or `openMemo` on this handle's
    /// token; `pickDecoys`, which is of no token and uses no key, as [`PqzKey::call`] runs it.
    /// `slot0` and `slot2` are the token's raw storage words, read at the request's block. Before any key use: `Argument` unless
    /// `slot0` says `OFFCHAIN`, own key and no opening and the request's `token` and `chainUid` are the handle's;
    /// `PqzSetMismatch` unless `slot2` and the request's `psid` are `PQZL_ID`; `TokenKeyExposureNotAccepted` without `accept`.
    pub fn call(
        &self,
        cmd: &str,
        slot0: &Word,
        slot2: &Word,
        request_json: &[u8],
        accept: Option<&AcceptTokenKeyExposure>,
    ) -> Result<String> {
        if cmd == "pickDecoys" {
            return self.key.call(cmd, request_json);
        }
        if !DECRYPTS.contains(&cmd) {
            return Err(Error::Argument);
        }
        let c = self.admit(cmd, slot0, slot2, request_json)?;
        self.accepted(accept)?.run(&c, &Draw::os()?)
    }

    /// [`Self::call`]'s checks, then the key they were made for.
    pub(super) fn admitted(
        &self,
        cmd: &str,
        slot0: &Word,
        slot2: &Word,
        request_json: &[u8],
        accept: Option<&AcceptTokenKeyExposure>,
    ) -> Result<(PqzCmd, &PqzKey)> {
        let c = self.admit(cmd, slot0, slot2, request_json)?;
        Ok((c, self.accepted(accept)?))
    }

    /// The token's words and the request's, checked as [`Self::call`] says; no key use.
    fn admit(&self, cmd: &str, slot0: &Word, slot2: &Word, request_json: &[u8]) -> Result<PqzCmd> {
        if !TokenModes::of(slot0)?.own_without_opening() {
            return Err(Error::Argument);
        }
        if *slot2 != PQZL_ID {
            return Err(Error::PqzSetMismatch);
        }
        let c = PqzCmd::from_json(cmd, request_json)?;
        let f = Fields(&c.v);
        if f.word("psid")? != PQZL_ID {
            return Err(Error::PqzSetMismatch);
        }
        if f.arr::<20>("token")? != self.token || f.word("chainUid")? != self.chain_uid {
            return Err(Error::Argument);
        }
        Ok(c)
    }

    /// [`PqzKey::payment_tag`] of this key: it decrypts nothing.
    pub fn payment_tag(&self, data: &[u8]) -> Result<[u8; 48]> {
        self.key.payment_tag(data)
    }

    /// [`PqzKey::is_payment_tag`] of this key: it decrypts nothing.
    pub fn is_payment_tag(&self, tag: &[u8], data: &[u8]) -> Result<bool> {
        self.key.is_payment_tag(tag, data)
    }

    /// Whether this is the key of `token` on `chain_uid` (public words).
    pub(super) fn is_of(&self, chain_uid: &Word, token: &[u8; 20]) -> bool {
        (chain_uid, token) == (&self.chain_uid, &self.token)
    }

    /// The key version.
    pub fn version(&self) -> Option<u64> {
        self.key.version()
    }

    /// The key's store, as an identity.
    pub(super) fn store_id(&self) -> crate::wallet::StoreId {
        self.key.store_id()
    }

    /// The key, for a call that applies it to no ciphertext: the re-encryption of what this holder encrypted itself.
    pub(super) fn undecrypting(&self) -> &PqzKey {
        &self.key
    }

    /// The key, for an entry of this handle's own chain and token.
    pub(super) fn own(&self, chain_uid: &Word, token: &[u8; 20]) -> Result<&PqzKey> {
        if !self.is_of(chain_uid, token) {
            return Err(Error::Argument);
        }
        Ok(&self.key)
    }

    /// The key, for a token whose `slot0` says it is this handle's class, by the token's own words.
    pub(crate) fn of_words(
        &self,
        slot0: &Word,
        chain_uid: &Word,
        token: &[u8; 20],
    ) -> Result<&PqzKey> {
        if !TokenModes::of(slot0)?.own_without_opening() {
            return Err(Error::Argument);
        }
        self.own(chain_uid, token)
    }

    /// [`PqzKey::prove_tax_payment`] on this handle's token, `slot0` and `slot2` as [`Self::call`] takes them.
    #[allow(clippy::too_many_arguments)]
    pub fn prove_tax_payment(
        &self,
        slot0: &Word,
        slot2: &Word,
        debit: &[u8],
        r: &BuildRead,
        pay: &TaxPayment,
        mode: Mode,
        cache: &mut KeyCache,
        accept: Option<&AcceptTokenKeyExposure>,
    ) -> core::result::Result<ProvenTax, TaxError> {
        self.admit("proveRefresh", slot0, slot2, debit)?;
        if r.class != (TokenKeyClass::OffchainToken { opening: false }) {
            return Err(Error::Argument.into());
        }
        self.accepted(accept)?
            .prove_tax_drawn(debit, r, pay, mode, cache, &Draw::os()?)
    }

    /// [`PqzKey::prove_tax_payment_second_auditor`] on this handle's token, as [`Self::prove_transfer_second_auditor`] is a transfer's.
    #[allow(clippy::too_many_arguments)]
    pub fn prove_tax_payment_second_auditor(
        &self,
        slot0: &Word,
        slot2: &Word,
        debit: &[u8],
        r: &BuildRead,
        pay: &TaxPayment,
        second_auditor: &Word,
        mode: Mode,
        cache: &mut KeyCache,
        accept: Option<&AcceptTokenKeyExposure>,
    ) -> core::result::Result<ProvenSecondTax, TaxError> {
        self.admit("proveRefresh", slot0, slot2, debit)?;
        if r.class != (TokenKeyClass::OffchainToken { opening: false }) {
            return Err(Error::Argument.into());
        }
        self.accepted(accept)?.second_tax_drawn(
            debit,
            r,
            pay,
            second_auditor,
            mode,
            cache,
            &Draw::os()?,
        )
    }

    /// [`PqzKey::prove_transfer_second_auditor`] on this handle's token, `slot0` and `slot2` as [`Self::call`] takes them. C reads such a
    /// payment only with its proof (SAU-0040): [`SecondShown::proof_needed_by_second_auditor`] says so to the payer before it signs.
    #[allow(clippy::too_many_arguments)]
    pub fn prove_transfer_second_auditor(
        &self,
        slot0: &Word,
        slot2: &Word,
        debit: &[u8],
        r: &BuildRead,
        pay: &SecondTransfer,
        mode: Mode,
        cache: &mut KeyCache,
        accept: Option<&AcceptTokenKeyExposure>,
    ) -> core::result::Result<ProvenSecond, TaxError> {
        self.admit("proveRefresh", slot0, slot2, debit)?;
        if r.class != (TokenKeyClass::OffchainToken { opening: false }) {
            return Err(Error::Argument.into());
        }
        self.accepted(accept)?
            .second_drawn(debit, r, pay, mode, cache, &Draw::os()?)
    }
}

impl core::fmt::Debug for PqzTokenKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PqzTokenKey")
            .field("token", &self.token)
            .finish_non_exhaustive()
    }
}
