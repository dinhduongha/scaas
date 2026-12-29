// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A group's scoped key record on a token with the opening (MOK-0013; spec
//! docs/superpowers/specs/2026-12-23-pqz-msig-opening-keys.md): its operator proposes the record of the key it holds, with the
//! registration proof, in a container its UA key signs; a cosigner verifies that proof with no secret, is shown whose word the
//! key and the opening key are, signs its slot and keeps the proof until state stores it. A new version is proposed and signed
//! only while the old one's value can move, or on the person's word. UNAUDITED.
use super::propose::{cosign_digest, opened, opened_by};
use super::roll::opening_token;
use super::{HeldOpeningKey, KeptProposal, KeyClass, Reads, Refused, Registration, NOT_CHECKED};
use crate::pqz3k::{purpose_pqz_scoped_key, scoped_key_record_digest, scoped_reg_message};
use crate::ua_portable::{Inner, MemberSig};
use crate::wallet::{
    from_hex, kem_pk_check, quorum, to_hex, Error, GroupRead, KemKeyPair, SealedContainer, Slot,
    UaKey, MAX_PT,
};
use crate::{keccak, Domain};
use pqz_ffi::pqzl;
use pqz_ffi::stmt::{check_pk, Form, Register, Stmt, PQZL_ID};
use serde_json::{json, Value};

/// The purpose of a record's proposal container.
pub const PURPOSE_RECORD: &str = "scaas/pqz-record/v1";
/// The notice of every proposed record: that the operator holds the key, and that the opening key is the one its seed gives, are the
/// proposer's word. A wrong one leaves the version without a holder, or lets another read its credits.
pub const RECORD_KEYS_ON_WORD: &str = "PqzRecordKeysOnProposersWord";
const BOUNDS: (usize, usize) = (MAX_PT, 2);
/// The key class of a token with a key of its own.
const CLASS: u8 = 3;

/// Why what the group's current version holds, or may still receive, could not move to a new one (MOK-0013 step 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RotationRisk {
    /// The group's op 1 does not fit a transaction of the chain.
    DebitDoesNotFit,
    /// The operator and the members that can check a debit do not reach the threshold: no quorum cosigns it.
    NoQuorum,
    /// The version has credits or a balance and nobody can prove for it. The operator's wallet knows; a cosigner's does not.
    NobodyProves,
}

/// The group's records in the scope of a token as the wallet read them at one block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordRead {
    pub token: [u8; 20],
    pub token_slot0: [u8; 32],
    /// Whether version 0's record is stored: `latest` reads 0 with it and without.
    pub first_stored: bool,
    pub latest: u64,
    /// Whether the group's op 1 fits a transaction of this chain, for the structure in force.
    pub debit_fits: bool,
    pub reads: Reads,
}

impl RecordRead {
    /// The version of the next record: 0 in an empty scope, else the one after `latest`.
    pub fn next_version(&self) -> Result<u64, Refused> {
        if !self.first_stored {
            return Ok(0);
        }
        let next = self.latest.checked_add(1);
        next.ok_or(Refused::Input("the next version"))
    }

    /// The causes a wallet reads of step 1, for the group's `operator`: shown before the first record, and to be confirmed by the person
    /// before any later one. The operator's wallet adds [`RotationRisk::NobodyProves`] itself.
    pub fn risks(
        &self,
        g: &GroupRead,
        inner: &[GroupRead],
        operator: &[u8; 32],
    ) -> Result<Vec<RotationRisk>, Refused> {
        let mut out = vec![];
        if !self.debit_fits {
            out.push(RotationRisk::DebitDoesNotFit);
        }
        if !quorum(g, inner, operator).map_err(Refused::Wallet)? {
            out.push(RotationRisk::NoQuorum);
        }
        Ok(out)
    }

    /// The scope of a group's record of the token, the token itself: `Input` for one without a key of its own, since the registry
    /// refuses an `msig`'s record of the shared scope (MOK-0015); `Unconfirmed` for a read no strict majority gave.
    fn scope(&self) -> Result<[u8; 20], Refused> {
        if !self.reads.strict_majority {
            return Err(Refused::Unconfirmed);
        }
        if !opening_token(&self.token_slot0)?.own_key {
            return Err(Refused::Input("a group's record of the shared scope"));
        }
        Ok(self.token)
    }
}

/// `Rotation` for the first of `risks` the person did not confirm; none is asked for before a first record.
fn confirmed(version: u64, risks: &[RotationRisk], by: &[RotationRisk]) -> Result<(), Refused> {
    match risks.iter().find(|r| !by.contains(r)) {
        Some(r) if version > 0 => Err(Refused::Rotation(*r)),
        _ => Ok(()),
    }
}

/// What a container carries: the record's fields that are not the reader's own, and the registration proof.
struct Payload {
    version: u64,
    pk: Vec<u8>,
    kem_pk: Vec<u8>,
    valid_until_block: u64,
    proof: Vec<u8>,
}
impl Payload {
    fn json(&self) -> Value {
        json!({"v": 1, "version": self.version, "pqzKey": to_hex(&self.pk), "openKem": to_hex(&self.kem_pk),
            "validUntilBlock": self.valid_until_block, "proof": to_hex(&self.proof)})
    }
    fn of(v: &Value) -> Option<Self> {
        let bytes = |k: &str| from_hex(v.get(k)?.as_str()?);
        let x = Self {
            version: v.get("version")?.as_u64()?,
            pk: bytes("pqzKey")?,
            kem_pk: bytes("openKem")?,
            valid_until_block: v.get("validUntilBlock")?.as_u64()?,
            proof: bytes("proof")?,
        };
        (x.json() == *v).then_some(x)
    }

    /// `pqzKeyHash`, once the proof verifies, with no secret, as the registration of this key for that record (`R_REG` under
    /// `PQZL_ID`). `Proposal` if it does not; [`NOT_CHECKED`] if the verification did not run.
    fn verified(
        &self,
        ua: &[u8; 32],
        chain_uid: &[u8; 32],
        scope: &[u8; 20],
    ) -> Result<[u8; 32], Refused> {
        let of = || {
            check_pk(&self.pk).ok()?;
            kem_pk_check(&self.kem_pk).ok()?;
            let hash = crate::key_hash_of(crate::PQZ_SCHEME, &self.pk).ok()??;
            let m = scoped_reg_message(ua, CLASS, chain_uid, scope, self.version, &hash).ok()?;
            let words = [Form::Register.op_tag(), PQZL_ID, m];
            let s = Stmt::Register(Register {
                words,
                pk: &self.pk,
            });
            Some((hash, s.encode().ok()?))
        };
        let (hash, stmt) = of().ok_or(Refused::Proposal)?;
        match pqzl::verify_fast(Form::Register.op(), &stmt, &self.proof) {
            Err(_) => Err(Refused::Input(NOT_CHECKED)),
            Ok(false) => Err(Refused::Proposal),
            Ok(true) => Ok(hash),
        }
    }
}

impl HeldOpeningKey {
    /// The proposal of this key's own record to `to`, one container each, signed by `sender`: the next version of the token's scope by
    /// the read `r`, its key and opening key this key's own, `reg` the proof [`Self::prove_reg`] made, verified again here.
    /// `sender`, `g`, `inner`, `to` as [`super::PqzKeyHandle::propose_roll_over`], whose refusals it has. Also `Unconfirmed`,
    /// `NoOpening`, `NotThisHandle` (a key of another scope), `NotNextVersion`, and `Rotation` for a later version while a cause
    /// of [`RecordRead::risks`], or `nobody_proves`, is not among `confirmed_risks`, the person's word. A missing backup is
    /// [`crate::wallet::Wallet::pqz_backup_warnings`]'s to say; it stops nothing.
    #[allow(clippy::too_many_arguments)]
    pub fn propose_record(
        &self,
        reg: &Registration,
        valid_until_block: u64,
        r: &RecordRead,
        nobody_proves: bool,
        confirmed_risks: &[RotationRisk],
        g: &GroupRead,
        inner: &[GroupRead],
        to: &[[u8; 32]],
        sender: &UaKey,
    ) -> Result<Vec<SealedContainer>, Refused> {
        let k = self.handle();
        k.propose(PURPOSE_RECORD, g, inner, to, sender, || {
            let scope = r.scope()?;
            if k.class() != KeyClass::OffchainToken || scope != k.scope() {
                return Err(Refused::NotThisHandle);
            }
            if r.next_version()? != self.version() {
                return Err(Refused::NotNextVersion);
            }
            let operator = sender.ua().ok_or(Refused::Wallet(Error::Argument))?;
            let mut risks = r.risks(g, inner, &operator)?;
            if nobody_proves {
                risks.push(RotationRisk::NobodyProves);
            }
            confirmed(self.version(), &risks, confirmed_risks)?;
            let x = Payload {
                version: self.version(),
                pk: self.pk(),
                kem_pk: self.open_kem_pk(),
                valid_until_block,
                proof: reg.proof.clone(),
            };
            x.verified(&g.ua, &g.registry.chain_uid, &scope)?;
            Ok(x.json())
        })
    }
}

/// What a cosigner's wallet shows its person before it signs a record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordShown {
    /// The member whose word the keys are: the container's signer.
    pub proposer: [u8; 32],
    pub token: [u8; 20],
    /// The token: a group has no record of the shared scope.
    pub scope: [u8; 20],
    pub version: u64,
    pub pqz_key_hash: [u8; 32],
    pub open_kem_hash: [u8; 32],
    pub pqz_pop_hash: [u8; 32],
    pub valid_until_block: u64,
    pub risks: Vec<RotationRisk>,
    pub notice: &'static str,
}

/// A proposed record whose registration proof this wallet verified ([`RecordProposal::open`]).
#[derive(Debug)]
pub struct RecordProposal<'a> {
    group: GroupRead<'a>,
    shown: RecordShown,
    container: SealedContainer,
}

impl<'a> RecordProposal<'a> {
    /// The proposal in `c`, sealed to `kk`, checked against this wallet's own reads: its signer a listed member of `g`
    /// (`Wallet(ReadNotAgreed)`, `Wallet(NotListedMember)`), `r` an agreed read (`Unconfirmed`) of a token with the opening
    /// (`NoOpening`), the record the next version of its scope (`NotNextVersion`), and the registration proof verified over
    /// the group, that scope and the proposed key (`Proposal`, [`NOT_CHECKED`]). No secret is used.
    pub fn open(
        kk: &KemKeyPair,
        c: &SealedContainer,
        g: &GroupRead<'a>,
        inner: &[GroupRead],
        r: &RecordRead,
    ) -> Result<Self, Refused> {
        let v = opened(kk, c, g, PURPOSE_RECORD, BOUNDS)?;
        let scope = r.scope()?;
        let x = Payload::of(&v).ok_or(Refused::Proposal)?;
        if x.version != r.next_version()? {
            return Err(Refused::NotNextVersion);
        }
        let pqz_key_hash = x.verified(&g.ua, &g.registry.chain_uid, &scope)?;
        Ok(Self {
            group: *g,
            container: c.clone(),
            shown: RecordShown {
                proposer: c.sender_ua,
                token: r.token,
                scope,
                version: x.version,
                pqz_key_hash,
                open_kem_hash: keccak(&[&x.kem_pk]),
                pqz_pop_hash: keccak(&[&x.proof]),
                valid_until_block: x.valid_until_block,
                risks: r.risks(g, inner, &c.sender_ua)?,
                notice: RECORD_KEYS_ON_WORD,
            },
        })
    }

    /// What the person is shown.
    pub fn shown(&self) -> &RecordShown {
        &self.shown
    }

    /// `slot`'s signature of the record, once `shown` is what the wallet showed (`NotShown`) and, for a version after the first, the
    /// person confirmed each of its risks (`Rotation`). The container, which has the proof, goes into `kept` first, for the
    /// application to store before the signature leaves the wallet. The rest as [`super::RollProposal::sign`].
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        &self,
        kept: &mut Vec<KeptProposal>,
        shown: &RecordShown,
        confirmed_risks: &[RotationRisk],
        first: &[u8],
        inner: &Inner,
        inner_reads: &[GroupRead],
        domain: Option<&Domain>,
        slot: &Slot,
    ) -> Result<MemberSig, Refused> {
        if *shown != self.shown {
            return Err(Refused::NotShown);
        }
        let s = &self.shown;
        confirmed(s.version, &s.risks, confirmed_risks)?;
        KeptProposal {
            registry: self.group.registry,
            ua: self.group.ua,
            token: s.scope,
            key_version: s.version,
            send_counter: None,
            container: self.container.clone(),
        }
        .keep(kept);
        let digest = scoped_key_record_digest(
            &self.group.ua,
            CLASS,
            &self.group.registry.chain_uid,
            &s.scope,
            s.version,
            &s.pqz_key_hash,
            &s.pqz_pop_hash,
            &s.open_kem_hash,
            s.valid_until_block,
        );
        let what = (purpose_pqz_scoped_key(), digest);
        cosign_digest(&self.group, what, first, inner, inner_reads, domain, slot)
    }
}

impl KeptProposal {
    /// The registration proof in this record's container, sealed to `kk`: any member sends it once the record is on chain, and until
    /// state stores it.
    pub fn registration_proof(&self, kk: &KemKeyPair) -> Result<Vec<u8>, Refused> {
        if self.send_counter.is_some() {
            return Err(Refused::Wallet(Error::Argument));
        }
        let v = opened_by(kk, &self.container, PURPOSE_RECORD, BOUNDS)?;
        Ok(Payload::of(&v).ok_or(Refused::Proposal)?.proof)
    }
}
