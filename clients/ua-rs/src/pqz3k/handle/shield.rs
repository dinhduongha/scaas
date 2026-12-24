// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A shield to a group's own record, at its cosigner (MOK-0003; spec docs/superpowers/specs/2026-12-23-pqz-msig-opening-keys.md):
//! what needs no secret of the group. UNAUDITED.
use super::held::landing;
use super::roll::opening_token;
use super::{GroupRecord, GroupWrite, Refused};

/// A shield to a group's own UA on a token with the opening, as a cosigner's wallet may sign it (MOK-0003): [`GroupShield::of`] its
/// own agreed read, taken by [`crate::wallet::sign_scaas_member`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupShield {
    pub(crate) ua: [u8; 32],
    pub(crate) chain_uid: [u8; 32],
    pub(crate) token: [u8; 20],
}

/// What a cosigner of such a shield is shown: that the group's operator holds the key the shield lands under is the word of
/// whoever asks; without that key the amount cannot move again.
pub const SHIELD_KEY_ON_WORD: &str = "PqzShieldKeyOnWordOfWhoAsks";

impl GroupShield {
    /// `r`: the group's record at its current version, in the scope of `token`, whose slot 0 word is `token_slot0`. `Unconfirmed`
    /// unless the read is agreed; `NoOpening`; `NotThisHandle` for a record of another scope, or not an `msig`'s; `NotCurrent`,
    /// `ProofNotStored`, `LaterRecord` as [`crate::wallet::Wallet::may_credit_group`]. The key itself it cannot test.
    pub fn of(r: &GroupRecord, token: [u8; 20], token_slot0: &[u8; 32]) -> Result<Self, Refused> {
        if !r.reads.strict_majority {
            return Err(Refused::Unconfirmed);
        }
        let own_key = opening_token(token_slot0)?.own_key;
        let scope = r.opening_scope().ok_or(Refused::NotThisHandle)?;
        if scope.token != own_key.then_some(token) {
            return Err(Refused::NotThisHandle);
        }
        landing(r, GroupWrite::Shield)?;
        Ok(Self {
            ua: r.ua,
            chain_uid: r.chain_uid,
            token,
        })
    }

    /// [`SHIELD_KEY_ON_WORD`], shown to the person before the signature.
    pub fn notice(&self) -> &'static str {
        SHIELD_KEY_ON_WORD
    }
}
