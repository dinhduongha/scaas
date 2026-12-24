// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! What a cosigner keeps of the proposals it verified, and an own part whose tag fails, opened by the proof of the debit that wrote it
//! (MOK-0017, MOK-0013; spec docs/superpowers/specs/2026-12-23-pqz-msig-opening-keys.md). The list is the application's to store,
//! each container as it came, sealed to this wallet: it is in no backup of the wallet. UNAUDITED.
use super::propose::opened_by;
use super::propose_debit::{Payload, PURPOSE_DEBIT};
use super::{GroupRecord, Own, PqzKeyHandle, Reads, Refused, NOT_CHECKED};
use crate::keccak;
use crate::wallet::{Error, KemKeyPair, RegistryId, SealedContainer};
use pqz_ffi::opening::pack;
use pqz_ffi::pqzl;
use pqz_ffi::stmt::{
    parse, u64_word, Stmt, H_CHAIN_UID, H_FROM, H_ID, H_SEND_COUNTER, H_TOKEN, PQZL_SPLIT_ID,
};

/// The container of a proposal this wallet verified and was asked to sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeptProposal {
    pub registry: RegistryId,
    /// The group.
    pub ua: [u8; 32],
    /// The token of a debit; the scope of a record, 0 for `offchain-shared`.
    pub token: [u8; 20],
    pub key_version: u64,
    /// The debit's `sendCounter`; `None`: the proposal of that key version's record.
    pub send_counter: Option<u64>,
    pub container: SealedContainer,
}

/// A debit's statement and proof, as they went on chain: public bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebitProof {
    pub op: u8,
    pub stmt: Vec<u8>,
    pub proof: Vec<u8>,
}

/// A group's account (its token and key version) as the wallet read it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountRead {
    pub registry: RegistryId,
    pub ua: [u8; 32],
    pub token: [u8; 20],
    pub key_version: u64,
    /// The counter of the account's last debit plus 1; 0: it never debited.
    pub last_debit: u64,
    pub reads: Reads,
}

impl KeptProposal {
    pub(super) fn keep(self, kept: &mut Vec<Self>) {
        if !kept.contains(&self) {
            kept.push(self);
        }
    }

    /// The statement and the proof in this debit's container, sealed to `kk`: what a cosigner hands to the group's operator, or to
    /// a member who rebuilt the key, for [`PqzKeyHandle::own_by_proof`]. The leg seed stays here.
    pub fn debit_proof(&self, kk: &KemKeyPair) -> Result<DebitProof, Refused> {
        self.send_counter.ok_or(Refused::Wallet(Error::Argument))?;
        let v = opened_by(
            kk,
            &self.container,
            PURPOSE_DEBIT,
            super::propose_debit::BOUNDS,
        )?;
        let x = Payload::of(&v).ok_or(Refused::Proposal)?;
        Ok(DebitProof {
            op: x.op().ok_or(Refused::Proposal)?,
            stmt: x.stmt,
            proof: x.proof,
        })
    }
}

/// Drops from `kept` the debits of account `a` that a later debit of it followed: the last one, landed or not, stays, and every
/// other account's. `Unconfirmed` unless a strict majority gave `a`: nothing dropped.
pub fn drop_followed_debits(kept: &mut Vec<KeptProposal>, a: &AccountRead) -> Result<(), Refused> {
    if !a.reads.strict_majority {
        return Err(Refused::Unconfirmed);
    }
    kept.retain(|k| {
        let same = (k.registry, k.ua, k.token, k.key_version)
            == (a.registry, a.ua, a.token, a.key_version);
        // the last debit's counter is `last_debit − 1`
        !(same
            && k.send_counter
                .is_some_and(|c| c.saturating_add(1) < a.last_debit))
    });
    Ok(())
}

/// Drops from `kept` the record proposals of `r`'s version on `registry` once state stores that version's proof. `Unconfirmed`
/// unless a strict majority gave `r`: nothing dropped.
pub fn drop_stored_record(
    kept: &mut Vec<KeptProposal>,
    registry: &RegistryId,
    r: &GroupRecord,
) -> Result<(), Refused> {
    if !r.reads.strict_majority {
        return Err(Refused::Unconfirmed);
    }
    kept.retain(|k| {
        let same = (k.registry, k.ua, k.token, k.key_version)
            == (*registry, r.ua, r.token, r.version)
            && r.chain_uid == registry.chain_uid;
        !(same && r.proof_stored && k.send_counter.is_none())
    });
    Ok(())
}

/// The holder's own part `(u_f, v_f)` of its last debit, whose proof this handle verified: made by [`PqzKeyHandle::own_by_proof`]
/// only, bound to the handle, the token, `lastDebit` and the bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnByProof {
    handle: [u8; 32],
    token: [u8; 20],
    last_debit: u64,
    content: [u8; 32],
}

fn content(own: &Own) -> [u8; 32] {
    keccak(&[own.pu, own.pvf])
}

impl PqzKeyHandle {
    /// `own`, the group's own part on `token` as the wallet read it with the account's `last_debit`, taken by the proof `p` of the
    /// debit that wrote it, for an own part whose tag fails (MOK-0017): `p` is of the group's last debit of that account (its
    /// UA, chain, token, counter and this handle's own key), writes `own` byte for byte, and verifies, with no secret used.
    /// `OwnPartUnproven` for any difference and for a proof that does not verify; [`NOT_CHECKED`] when the verification did not
    /// run. Only a holder of the key makes such a proof, so nobody else has bytes of its choice decrypted.
    pub fn own_by_proof(
        &self,
        token: &[u8; 20],
        last_debit: u64,
        own: &Own,
        p: &DebitProof,
    ) -> Result<OwnByProof, Refused> {
        self.live()?;
        if !self.group || !self.token_ok(token) {
            return Err(Refused::NotThisHandle);
        }
        let writes_own = || {
            let Stmt::Debit(d) = parse(p.op, &p.stmt).ok()? else {
                return None;
            };
            let mut at = [0u8; 32];
            at.get_mut(12..)?.copy_from_slice(token);
            let words = [
                (H_ID, PQZL_SPLIT_ID),
                (H_FROM, self.ua),
                (H_CHAIN_UID, self.chain_uid),
                (H_TOKEN, at),
                (H_SEND_COUNTER, u64_word(last_debit.checked_sub(1)?)),
            ];
            let same = words.iter().all(|(i, w)| d.header.get(*i) == Some(w))
                && *d.pk_f == self.pk[..]
                && pack(d.u_f.unwrap_or(d.u)) == own.pu
                && pack(d.v_f) == own.pvf;
            same.then_some(())
        };
        writes_own().ok_or(Refused::OwnPartUnproven)?;
        match pqzl::verify_fast(p.op, &p.stmt, &p.proof) {
            Err(_) => Err(Refused::Input(NOT_CHECKED)),
            Ok(false) => Err(Refused::OwnPartUnproven),
            Ok(true) => Ok(OwnByProof {
                handle: self.id,
                token: *token,
                last_debit,
                content: content(own),
            }),
        }
    }

    /// Whether `own` was taken by the proof of the debit that wrote it.
    pub(super) fn proven_own(&self, token: &[u8; 20], last_debit: u64, own: &Own) -> bool {
        own.by_proof.is_some_and(|a| {
            (a.handle, a.token, a.last_debit, a.content)
                == (self.id, *token, last_debit, content(own))
        })
    }
}
