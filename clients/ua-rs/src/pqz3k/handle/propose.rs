// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A group's rollover and its marks (MOK-0007; spec docs/superpowers/specs/2026-12-23-pqz-msig-opening-keys.md): the operator's admitted
//! handle proposes `PqzRollOver` from its own outcomes, in a container its UA key signs; a cosigner opens it against its own
//! reads, sees that the outcomes are the proposer's word, and signs its slot. A cosigner uses no secret of the group: it cannot
//! tell a false mark. UNAUDITED.
use super::roll::{entries_of, marks_ok, opening_token, RollEntry, RollOver, RollShown};
use super::{PqzKeyHandle, Reads, Refused};
use crate::ua_portable::{Inner, MemberSig};
use crate::wallet::{
    bounded, cosigner, from_hex, listed, msig_slot_sig_current, now, one_store, open_from,
    scaas_purpose, scaas_typed_data, seal_container, to_hex, ContainerSigner, Error, GroupRead,
    KemKeyPair, SealedContainer, Signer, Slot, TypedData, UaKey,
};
use crate::Domain;
use serde_json::{json, Value};
use zeroize::Zeroizing;

/// The purpose of a rollover's proposal container.
pub const PURPOSE_ROLL_OVER: &str = "scaas/pqz-roll-over/v1";
/// The notices of every proposed rollover a cosigner is shown: a marked credit is lost for good; whether each credit is good is
/// the proposer's word, not checked by this wallet.
pub const MARKS_ARE_PERMANENT: &str = "PqzMarksArePermanent";
pub const OUTCOMES_NOT_CHECKED_HERE: &str = "PqzOutcomesNotCheckedHere";
/// The payload: at most 4 KiB of fields and 21 bytes for each mark.
const PAYLOAD_JSON: usize = 256 << 10;
const PAYLOAD_DEPTH: usize = 3;

/// A proposal's JSON: every string of it wiped on every exit, for one may be a leg seed.
pub(super) struct Wiped(pub(super) Value);
impl core::ops::Deref for Wiped {
    type Target = Value;
    fn deref(&self) -> &Value {
        &self.0
    }
}
impl Drop for Wiped {
    fn drop(&mut self) {
        bounded::wipe(&mut self.0);
    }
}

/// What a proposed rollover says of itself, before anything of it is checked: what a cosigner's wallet reads for
/// [`RollProposal::open`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollAsked {
    pub token: [u8; 20],
    pub key_version: u64,
    /// `n` entries from the account's `rolled` on are read, and each entry of `marks`.
    pub n: u64,
    pub marks: Vec<u64>,
}

/// The account as a cosigner's wallet read it at one block: the token with its slot 0 word, the key version of the
/// account read, `rollSeq` and `rolled`, and each entry of the call (`outcome` not used: a cosigner has none).
#[derive(Clone, Copy, Debug)]
pub struct RollRead<'a> {
    pub token: [u8; 20],
    pub token_slot0: [u8; 32],
    pub chain_id: u64,
    pub key_version: u64,
    pub roll_seq: u64,
    pub rolled: u64,
    pub entries: &'a [RollEntry<'a>],
    pub reads: Reads,
}

/// What a cosigner's wallet shows its person before it signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollProposalShown {
    /// The member whose word the outcomes are: the container's signer.
    pub proposer: [u8; 32],
    pub n: u64,
    pub mark_count: u64,
    pub marks: Vec<u64>,
    pub valid_until_block: u64,
    pub notices: [&'static str; 2],
}

/// A proposed rollover that agrees with this wallet's own reads ([`RollProposal::open`]).
#[derive(Debug)]
pub struct RollProposal<'a> {
    group: GroupRead<'a>,
    td: TypedData,
    shown: RollProposalShown,
}

impl PqzKeyHandle {
    /// The proposal of `r` to `to`, one container each, signed by `sender`: a rollover's fields as [`Self::sign_roll_over`] makes them
    /// from this handle's own outcomes (its refusals too), for a group's handle only (`NotThisHandle`). `sender`, of this
    /// wallet, and each of `to` are listed members of `g`, this wallet's read of the group (`Wallet(..)`: `ReadNotAgreed`,
    /// `NotListedMember`, `MemberKemRecord`), or, for `to`, a leaf of a member that is itself an `msig`, read in `inner`. One of `to` that fails
    /// seals to nobody: the caller drops it and proposes again. Nothing goes on chain by it: the group's threshold signs.
    pub fn propose_roll_over(
        &self,
        r: &RollOver,
        shown: &RollShown,
        g: &GroupRead,
        inner: &[GroupRead],
        to: &[[u8; 32]],
        sender: &UaKey,
    ) -> Result<Vec<SealedContainer>, Refused> {
        self.propose(PURPOSE_ROLL_OVER, g, inner, to, sender, || {
            let m = self.roll_message(r, shown)?;
            Ok(json!({"v": 1, "token": to_hex(&r.token), "chainId": r.chain_id, "message": m}))
        })
    }

    /// `payload` in one container of `purpose` to each of `to`, signed by `sender`, for the group of `g`: every read is agreed, `sender`
    /// is listed and each of `to` a cosigner whose KEM record passes its check, before `payload` runs.
    pub(super) fn propose(
        &self,
        purpose: &str,
        g: &GroupRead,
        inner: &[GroupRead],
        to: &[[u8; 32]],
        sender: &UaKey,
        payload: impl FnOnce() -> Result<Value, Refused>,
    ) -> Result<Vec<SealedContainer>, Refused> {
        self.live()?;
        if !self.group || g.ua != self.ua || g.registry.chain_uid != self.chain_uid {
            return Err(Refused::NotThisHandle);
        }
        let recipients = || -> crate::wallet::Result<Vec<_>> {
            one_store(self.secret.store_id(), sender.wallet_store())?;
            listed(&g.in_force()?, &sender.ua().ok_or(Error::Argument)?)?;
            to.iter().map(|u| cosigner(g, inner, u)).collect()
        };
        let to = recipients().map_err(Refused::Wallet)?;
        let pt = Zeroizing::new(Wiped(payload()?).to_string());
        let seal = || -> crate::wallet::Result<Vec<_>> {
            let (by, at) = (ContainerSigner::Key(sender), now()?);
            to.iter()
                .map(|to| seal_container(to, purpose, &by, at, pt.as_bytes(), None))
                .collect()
        };
        seal().map_err(Refused::Wallet)
    }
}

/// The payload of the proposal in `c`, sealed to `kk`, whose signer the agreed read `g` lists (`ReadNotAgreed`, `NotListedMember`).
pub(super) fn opened(
    kk: &KemKeyPair,
    c: &SealedContainer,
    g: &GroupRead,
    purpose: &str,
    (max, depth): (usize, usize),
) -> Result<Wiped, Refused> {
    let signer = || listed(&g.in_force()?, &c.sender_ua);
    signer().map_err(Refused::Wallet)?;
    opened_by(kk, c, purpose, (max, depth))
}

/// The payload of `c`, sealed to `kk`, whoever signed it: one this wallet verified and kept.
pub(super) fn opened_by(
    kk: &KemKeyPair,
    c: &SealedContainer,
    purpose: &str,
    (max, depth): (usize, usize),
) -> Result<Wiped, Refused> {
    let open = || bounded::json(&open_from(kk, c, purpose, &c.sender_ua)?, max, depth);
    open().map(Wiped).map_err(Refused::Wallet)
}

/// `slot`'s signature of `td` for the group of `group`, whose structure is that read's; `first` its first structure, `inner` the
/// first structure and `inner_reads` the read of a member that is itself an `msig`; `domain` the registry's, for a native
/// member (as [`msig_slot_sig_current`]).
pub(super) fn cosign(
    group: &GroupRead,
    td: &TypedData,
    first: &[u8],
    inner: &Inner,
    inner_reads: &[GroupRead],
    domain: Option<&Domain>,
    slot: &Slot,
) -> Result<MemberSig, Refused> {
    let what = || Ok((scaas_purpose(td)?, td.digest()?));
    let what = what().map_err(Refused::Wallet)?;
    cosign_digest(group, what, first, inner, inner_reads, domain, slot)
}

/// [`cosign`] of the struct this crate built whose `(purpose, digest)` these are.
pub(super) fn cosign_digest(
    group: &GroupRead,
    (purpose, digest): ([u8; 32], [u8; 32]),
    first: &[u8],
    inner: &Inner,
    inner_reads: &[GroupRead],
    domain: Option<&Domain>,
    slot: &Slot,
) -> Result<MemberSig, Refused> {
    let sign = || -> crate::wallet::Result<MemberSig> {
        if crate::derive_ua(0x0120, first, false)? != group.ua {
            return Err(Error::Argument);
        }
        let registry = group.registry;
        let of = |g: &&GroupRead| g.registry == registry && g.reads.strict_majority;
        let current = |id: [u8; 32], _: Option<u64>| {
            let mut all = core::iter::once(group).chain(inner_reads).filter(of);
            let g = all.find(|g| g.ua == id && g.version > 0)?;
            Some((g.structure.to_vec(), g.enabled, g.version))
        };
        // an `msig` in a slot is judged on an agreed read, never on its first structure for want of one
        if let Slot::Msig { index, .. } = slot {
            let s = crate::ua_portable::MsigStructure::from_key_data(group.structure)?;
            let id = s
                .members
                .get(usize::from(*index))
                .ok_or(Error::Argument)?
                .id;
            let read = inner_reads.iter().filter(of).find(|g| g.ua == id);
            read.ok_or(Error::ReadNotAgreed)?;
        }
        msig_slot_sig_current(
            first, &current, inner, &purpose, &digest, domain, None, slot,
        )
    };
    sign().map_err(Refused::Wallet)
}

impl<'a> RollProposal<'a> {
    /// What the proposal in `c`, sealed to `kk`, asks this wallet to read. Its signer is a listed member of `g`; nothing else is checked.
    pub fn asked(
        kk: &KemKeyPair,
        c: &SealedContainer,
        g: &GroupRead,
    ) -> Result<RollAsked, Refused> {
        let v = opened(kk, c, g, PURPOSE_ROLL_OVER, (PAYLOAD_JSON, PAYLOAD_DEPTH))?;
        let of = || {
            let (n, marks, _) = chosen(&v)?;
            Some(RollAsked {
                token: from_hex(v.get("token")?.as_str()?)?.try_into().ok()?,
                key_version: v.get("message")?.get("keyVersion")?.as_u64()?,
                n,
                marks,
            })
        };
        of().ok_or(FIELDS)
    }

    /// The proposal in `c`, sealed to `kk`, checked against this wallet's own reads: `g` of the group, `read` of its account. Nothing
    /// of the container is trusted: its signer is a listed member (`NotListedMember`), both reads are a strict majority's
    /// (`ReadNotAgreed`, `Unconfirmed`), the token has the opening (`NoOpening`), and every field, `entriesHash` recomputed from the
    /// entries of `read`, is this wallet's own but for `n`, the marks and `validUntilBlock` (`NotShown`). No signing key and
    /// no secret of the group is used.
    pub fn open(
        kk: &KemKeyPair,
        c: &SealedContainer,
        g: &GroupRead<'a>,
        read: &RollRead,
    ) -> Result<Self, Refused> {
        let v = opened(kk, c, g, PURPOSE_ROLL_OVER, (PAYLOAD_JSON, PAYLOAD_DEPTH))?;
        if !read.reads.strict_majority {
            return Err(Refused::Unconfirmed);
        }
        opening_token(&read.token_slot0)?;
        let (n, marks, valid_until_block) = chosen(&v).ok_or(FIELDS)?;
        let r = RollOver {
            token: read.token,
            token_slot0: read.token_slot0,
            chain_id: read.chain_id,
            roll_seq: read.roll_seq,
            rolled: read.rolled,
            n,
            marks: &marks,
            entries: read.entries,
            valid_until_block,
            reads: read.reads,
        };
        let end = marks_ok(&r)?;
        let hash = entries_of(&r, end, |_, _| Ok(()))?;
        let own = r.message(&g.ua, read.key_version, &g.registry.chain_uid, &hash);
        let want =
            json!({"v": 1, "token": to_hex(&r.token), "chainId": r.chain_id, "message": own});
        if *v != want {
            return Err(Refused::NotShown);
        }
        let td = scaas_typed_data(
            "PqzRollOver",
            None,
            &r.token,
            r.chain_id,
            &g.registry.chain_uid,
            &own,
        );
        Ok(Self {
            group: *g,
            td: td.map_err(Refused::Wallet)?,
            shown: RollProposalShown {
                proposer: c.sender_ua,
                n,
                mark_count: marks.len() as u64,
                marks,
                valid_until_block,
                notices: [MARKS_ARE_PERMANENT, OUTCOMES_NOT_CHECKED_HERE],
            },
        })
    }

    /// What the person is shown.
    pub fn shown(&self) -> &RollProposalShown {
        &self.shown
    }

    /// `slot`'s signature of the proposed `PqzRollOver`, once `shown` is what the wallet showed (`NotShown`); the rest as [`cosign`].
    pub fn sign(
        &self,
        shown: &RollProposalShown,
        first: &[u8],
        inner: &Inner,
        inner_reads: &[GroupRead],
        domain: Option<&Domain>,
        slot: &Slot,
    ) -> Result<MemberSig, Refused> {
        if *shown != self.shown {
            return Err(Refused::NotShown);
        }
        cosign(
            &self.group,
            &self.td,
            first,
            inner,
            inner_reads,
            domain,
            slot,
        )
    }
}

const FIELDS: Refused = Refused::Input("the proposal's fields");

/// The three fields of a proposal that are the proposer's to choose: `n`, the marks, `validUntilBlock`.
fn chosen(v: &Value) -> Option<(u64, Vec<u64>, u64)> {
    let m = v.get("message")?;
    let marks = m.get("skip")?.as_array()?.iter().map(Value::as_u64);
    Some((
        m.get("n")?.as_u64()?,
        marks.collect::<Option<_>>()?,
        m.get("validUntilBlock")?.as_u64()?,
    ))
}
