// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! `poolLinkRead` (pqz-pool L3 Task 19; PQP-0112, PQP-0036, PQP-0029): the auditor reads the deposit number `n` of a linked
//! withdraw from its link record's raw words and the ciphertext at the record's pointer, located by the nullifier key the
//! token's pages name (never by `nf`, which no page holds).
//!
//! ```text
//! both        the record's slot is links[nullifierKey]'s; linked; the ciphertext the record's pointer's, canonical; the auditor of
//!             the record's epoch (at that epoch's slot) is this reader, at the record's key version
//! OFFCHAIN    a verifier's signature admitted the ciphertext, so the statement is rebuilt from these words with pk_a the handle's own
//!             key and `ctx` the hash of the op given, and its op-14 proof is verified here (super::verify) before the key is used;
//!             any `ctx` that verifies serves (PQP-0036: relayer, feeRecipient and validUntilBlock are in no record)
//! PRECOMPILE  the precompile admitted it: no proof, read as `auditRead`'s words
//! ```
//!
//! The mode is read from the token's own slot 0 and fixes the handle: the three-key handle reads an `OFFCHAIN` token's link only, so
//! it always asks for the proof, and so does the key of a token with its own key and no opening, on that token alone (CTR-PQZ-0037);
//! the registry key reads a `PRECOMPILE` token's only. UNAUDITED.
use super::exit::{link_statement, LinkParts};
use super::request::{
    agreed, instance, key_on_record, pqz_key_hash, PqzPoolKeyRecord, PqzPoolToken,
};
use super::typed::PqzPoolDomain;
use super::verify::verified;
use super::withdraw::{lanes, Hash};
use crate::facade::pqz::{
    auditor_slot, lo_addr, lo_u64, load, only_low, pool_slot, AcceptTokenKeyExposure, PqzKey,
    PqzTokenKey, POOL_LINKS,
};
use crate::facade::pqz_pack::{CTP, PKP};
use crate::pqz3k::{PqzKeyHandle, Refused};
use crate::wallet::{Error, Result};
use pqz_ffi::stmt::{coeffs_ok, u64_word};
use serde_json::Value;

type Word = [u8; 32];

/// The auditor of the record's epoch, from raw words: the PQZ namespace's slot 0 (`auditorMode` and `pqzVerifyMode` among its
/// fields) and the auditor's UA with the slot it was read at (7 for the current epoch, `auditorUAs[epoch]` at 25 otherwise).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqzPoolLinkAuditor {
    pub mode: [u8; 32],
    pub ua_slot: [u8; 32],
    pub ua: [u8; 32],
}

/// A link record as read, all of one read (module doc). Public words.
#[derive(Clone, Copy, Debug)]
pub struct PqzPoolLinkWords<'a> {
    pub token: &'a PqzPoolToken,
    /// `keccak256(abi.encode(nf))`, as `poolSpends` gives it.
    pub nullifier_key: [u8; 32],
    /// The record's first slot and its five words: `linkCommit` (2), `blob ‖ feeL ‖ auditorEpoch`,
    /// `linked ‖ keyVersion ‖ pqzVerifierEpoch`, `proofHash` (CTR-PQZ-0083: on every token; PFS-0031: the epoch 0 on a `PRECOMPILE` one).
    pub slot: [u8; 32],
    pub words: [[u8; 32]; 5],
    /// The SSTORE2 code read at `pointer`.
    pub pointer: [u8; 20],
    pub code: &'a [u8],
    pub auditor: PqzPoolLinkAuditor,
    /// The caller's statement that these reads met the decryption-read rule (ARCH-POS-0015); without it `Argument`.
    pub reads_agreed: bool,
}

impl PqzPoolLinkWords<'_> {
    /// The public checks both forms share, for the reader's `ua` and the token's `pqzVerifyMode`: the ciphertext as 64-bit lanes
    /// and the auditor's key version it is encrypted to.
    fn checked(&self, ua: &Word, offchain: bool) -> Result<(Vec<u8>, u64)> {
        agreed(self.reads_agreed)?;
        instance(self.token)?;
        let [_, _, at, landed, proof_hash] = &self.words;
        only_low(landed, 13)?;
        // CTR-PQZ-0083: every landed link holds its proof's hash; asked here of an `OFFCHAIN` token's, whose reader finds the proof by it
        if offchain && *proof_hash == [0; 32] {
            return Err(Error::Argument);
        }
        let (a, epoch) = (&self.auditor, lo_u64(at, 28, 4)?);
        if self.slot != pool_slot(&self.nullifier_key, POOL_LINKS)
            || lo_u64(landed, 0, 1)? != 1
            || lo_addr(at, 0)? != self.pointer
            || lo_u64(&a.mode, 22, 1)? != u64::from(offchain)
            || a.ua_slot != auditor_slot(&a.mode, epoch)?
            || a.ua != *ua
        {
            return Err(Error::Argument);
        }
        let data = match self.code.split_first() {
            Some((0, d)) if d.len() == CTP => d,
            _ => return Err(Error::Argument),
        };
        let ct = load(data, 0, PKP)?;
        if !coeffs_ok(&ct) {
            return Err(Error::Argument);
        }
        Ok((ct, lo_u64(landed, 1, 8)?))
    }
}

/// `n < 2^32` (PQP-0036: digits 8 to 15 zero).
fn number(n: u64) -> Result<u32> {
    u32::try_from(n).map_err(|_| Error::Argument)
}

/// The op-14 statement of `op` over `w`'s words, `ct` the ciphertext they locate, for the auditor's key `pk_a`.
fn statement(
    w: &PqzPoolLinkWords<'_>,
    ct: &[u8],
    pk_a: &[u8],
    domain: &PqzPoolDomain,
    op: &Value,
) -> Result<Vec<u8>> {
    let t = w.token;
    if (t.chain_uid, t.token) != (domain.chain_uid, domain.contract) {
        return Err(Error::Argument);
    }
    let [c0, c1, ..] = &w.words;
    let parts = LinkParts {
        link_commit: lanes(&[*c0, *c1].concat())?,
        pk_a,
        ct,
    };
    link_statement(t, u64_word(domain.chain_id), &Hash::of(t)?, op, &parts)
}

impl PqzTokenKey {
    /// [`PqzKeyHandle::pool_link_read`] under the token's own key, on a token without the opening: `record` is the key record of `ua`
    /// in the token's scope at the version the link record names, which this handle's key must be. Before the key: `Argument` for
    /// every public check, another class of token among them; `TokenKeyExposureNotAccepted` without `accept`, asked before the
    /// proof is verified.
    #[allow(clippy::too_many_arguments)]
    pub fn pool_link_read(
        &self,
        ua: &[u8; 32],
        w: &PqzPoolLinkWords<'_>,
        record: &PqzPoolKeyRecord,
        domain: &PqzPoolDomain,
        op: &Value,
        proof: &[u8],
        accept: Option<&AcceptTokenKeyExposure>,
    ) -> Result<u32> {
        let (ct, stmt) = self.pool_link_statement(ua, w, record, domain, op)?;
        let key = self.accepted(accept)?;
        verified(14, &stmt, proof)?;
        let n = key.landed_link(&ct).map_err(|e| match e {
            Error::KeyRevoked => e,
            _ => Error::InternalFault,
        })?;
        number(n).map_err(|_| Error::InternalFault)
    }

    /// [`PqzKeyHandle::pool_link_statement`] for this handle's public key, every public check of [`Self::pool_link_read`] made.
    pub(super) fn pool_link_statement(
        &self,
        ua: &[u8; 32],
        w: &PqzPoolLinkWords<'_>,
        record: &PqzPoolKeyRecord,
        domain: &PqzPoolDomain,
        op: &Value,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let (ct, version) = w.checked(ua, true)?;
        let t = w.token;
        let pk = self.of_words(&w.auditor.mode, &t.chain_uid, &t.token)?.pk();
        if (record.scope, record.version) != (3, version)
            || pqz_key_hash(&pk)? != record.pqz_key_hash
        {
            return Err(Error::Argument);
        }
        let stmt = statement(w, &ct, &pk, domain, op)?;
        Ok((ct, stmt))
    }
}

impl PqzKeyHandle {
    /// `poolLinkRead` on an `OFFCHAIN` token (module doc): `op` the `PqzPoolLinkOpen` and `proof` the op-14 proof of the link's
    /// transaction, or of the reader's kept evidence. The deposit number.
    ///
    /// Before the key: `Argument` for reads not agreed, words that are not this record's, a link that has not landed, another
    /// token's mode, a handle that is not the auditor of the record's epoch at its key version, a proof that does not verify over
    /// these words for this handle's key, or none; `PqzSetMismatch`; `InternalFault` when the verifier could not run, never a
    /// verdict on the link. Then `KeyRevoked`, `InternalFault`: a number past `uint32` among them, which no proof verified here
    /// has, so that no answer about the words is one the key gave.
    pub fn pool_link_read(
        &self,
        ua: &[u8; 32],
        w: &PqzPoolLinkWords<'_>,
        domain: &PqzPoolDomain,
        op: &Value,
        proof: &[u8],
    ) -> Result<u32> {
        let (ct, stmt) = self.pool_link_statement(ua, w, domain, op)?;
        verified(14, &stmt, proof)?;
        let n = self.proven_link(&ct).map_err(|e| match e {
            Refused::KeyRevoked => Error::KeyRevoked,
            _ => Error::InternalFault,
        })?;
        number(n).map_err(|_| Error::InternalFault)
    }

    /// The ciphertext of the link `w` and the op-14 statement of `op` over it, for this handle's public key: every public check of
    /// [`Self::pool_link_read`], its secret not used.
    pub(super) fn pool_link_statement(
        &self,
        ua: &[u8; 32],
        w: &PqzPoolLinkWords<'_>,
        domain: &PqzPoolDomain,
        op: &Value,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let (ct, version) = w.checked(ua, true)?;
        let t = w.token;
        if !self.is_of(ua, &t.chain_uid, &t.token, version) {
            return Err(Error::Argument);
        }
        let stmt = statement(w, &ct, &self.pk(), domain, op)?;
        Ok((ct, stmt))
    }
}

impl PqzKey {
    /// `poolLinkRead` on a `PRECOMPILE` token (module doc): `record` the registry key record of `ua` at the version the link
    /// record names, which this handle's key must be. The deposit number. `Argument` before the key for every public check, as
    /// [`PqzKeyHandle::pool_link_read`]'s; `PqzSetMismatch`; `KeyRevoked`.
    pub fn pool_link_read(
        &self,
        ua: &[u8; 32],
        w: &PqzPoolLinkWords<'_>,
        record: &PqzPoolKeyRecord,
    ) -> Result<u32> {
        let (ct, version) = w.checked(ua, false)?;
        key_on_record(1, &self.pk(), None, record)?;
        if record.version != version {
            return Err(Error::Argument);
        }
        number(self.landed_link(&ct)?)
    }
}
