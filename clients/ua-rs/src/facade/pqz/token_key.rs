// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The key of one `OFFCHAIN` token with its own key and WITHOUT the opening (class `offchain-token`, CTR-PQZ-0037; owner
//! 2026-11-13: an exposure the holder accepts per token): the facade's debits under that key, no second prover. The seed is the
//! same with and without the opening, so the token's raw words decide at every call, before any key use: nothing here decrypts
//! for a token with the opening, whose key is [`crate::pqz3k::PqzKeyHandle`]'s; neither handle is made from the other.
//! UNAUDITED.
use super::*;

/// The explicit acceptance [`crate::wallet::Wallet::pqz_token_key_without_opening`] takes: **the token's verifier can recover
/// the holder's key of this token** from what the holder does with crafted credits, and then every chain observer reads the
/// holder's amounts in this token. Nothing else is exposed: no other token's key, no funds (every debit still needs the
/// holder's signature).
#[derive(Clone, Copy, Debug)]
pub struct AcceptTokenKeyExposure;

/// The commands of [`PqzTokenKey::call`].
const DEBITS: [&str; 4] = [
    "proveTransfer",
    "proveTransferMulti",
    "proveBurn",
    "proveRefresh",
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

    /// [`PqzKey::call`] of `proveTransfer`, `proveTransferMulti`, `proveBurn` or `proveRefresh` on this handle's token.
    /// `slot0` and `slot2` are the token's raw storage words, read at the request's block. Before any key use: `Argument` unless
    /// `slot0` says `OFFCHAIN`, own key and no opening and the request's `token` and `chainUid` are the handle's;
    /// `PqzSetMismatch` unless `slot2` and the request's `psid` are `PQZL_ID`.
    pub fn call(
        &self,
        cmd: &str,
        slot0: &Word,
        slot2: &Word,
        request_json: &[u8],
    ) -> Result<String> {
        let m = TokenModes::of(slot0)?;
        if !m.offchain || !m.own_key || m.opening || !DEBITS.contains(&cmd) {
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
        self.key.run(&c, &Draw::os()?)
    }
}

impl core::fmt::Debug for PqzTokenKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PqzTokenKey")
            .field("token", &self.token)
            .finish_non_exhaustive()
    }
}
