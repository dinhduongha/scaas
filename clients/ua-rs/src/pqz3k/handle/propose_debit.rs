// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A group's debit (MOK-0009, MOK-0010; spec docs/superpowers/specs/2026-12-23-pqz-msig-opening-keys.md): the operator's admitted handle
//! proposes what it proved in a container its UA key signs, with the leg seed of a hidden leg sealed to each cosigner. On these
//! tokens the contract verifies no proof, so a cosigner does: it rebuilds the statement from its own reads, verifies the proof,
//! checks the leg and its openings from the leg seed, sees every term, and only then signs its slot. It uses no secret of the
//! group. That the credits folded in are good stays the proposer's word. UNAUDITED.
use super::debit::{named, Action, DebitShown, DebitTerms, ProvenDebit, Unwrap};
use super::propose::{cosign, opened, Wiped};
use super::roll::opening_token;
use super::OUTCOMES_NOT_CHECKED_HERE;
use super::{
    Debit as Parts, KeptProposal, Own, PqzKeyHandle, Reads, Refused, WindowEntry, NOT_CHECKED, SEED,
};
use crate::facade::pqz::opening::{self, leg_amount, leg_seed, rebuilt, Rebuild};
use crate::facade::pqz::{envelope_binding, pqz_auth_message, Mode, PqzEnvelope};
use crate::pqz3k::ReaderKeys;
use crate::ua_portable::{Inner, MemberSig};
use crate::wallet::{
    from_hex, pool_struct, scaas_typed_data, to_hex, Error, GroupRead, KemKeyPair, SealedContainer,
    Slot, TypedData, UaKey, MAX_PT,
};
use crate::Domain;
use pqz_ffi::pqzl;
use pqz_ffi::stmt::{
    parse, word_u64, Debit, Stmt, H_AMOUNT, H_BENEFICIARY, H_P, H_RECIPIENT, H_SHIELD_IN, H_TO,
    H_TOKEN, H_VALID_UNTIL,
};
use serde_json::{json, Value};
use zeroize::Zeroizing;

/// The purpose of a debit's proposal container.
pub const PURPOSE_DEBIT: &str = "scaas/pqz-debit/v1";
/// The notices of a proposed migration, beside [`OUTCOMES_NOT_CHECKED_HERE`]: that the debit empties the old key version, and that
/// the proposer holds the new version's key, are its word. Without that key the amount cannot move again.
pub const MIGRATION_EMPTIES_ON_WORD: &str = "PqzMigrationEmptiesOnProposersWord";
pub const NEW_KEY_ON_WORD: &str = "PqzNewKeyOnProposersWord";
/// The payload's bytes and depth.
pub(super) const BOUNDS: (usize, usize) = (MAX_PT, 3);

/// The token's entry of a debit: with the envelope's twin of the same name when it is relayed.
fn entry(a: &Action) -> &'static str {
    match a {
        Action::Transfer { mode, .. } => match mode {
            Mode::Bundle => "mtxConfidentialTransferSingle",
            Mode::Hash => "mtxConfidentialTransferSingleCompact",
        },
        Action::Burn {
            unwrap: Some(_), ..
        } => "mtxUnshieldUnwrap",
        Action::Burn { .. } | Action::Refresh => "mtxUnshield",
    }
}

/// `e` with the relayer and the fee's payee that its `mode` does not bind at 0, as the token hashes them: no signature names them,
/// so nobody is shown one.
fn canonical(e: &PqzEnvelope) -> PqzEnvelope {
    let keep = |bit: u8, w: [u8; 32]| if e.mode[31] & bit != 0 { w } else { [0; 32] };
    PqzEnvelope {
        relayer: keep(1, e.relayer),
        fee_recipient: keep(2, e.fee_recipient),
        ..*e
    }
}

/// What a container carries beside the version and the typed message: what goes on chain, and the leg seed.
pub(super) struct Payload {
    entry: String,
    unwrap: Option<Unwrap>,
    envelope: Option<PqzEnvelope>,
    pub(super) stmt: Vec<u8>,
    pub(super) proof: Vec<u8>,
    own_tag: [u8; 32],
    memo: Vec<u8>,
    openings: Vec<Vec<u8>>,
    /// Of an op 1, only.
    leg_seed: Option<Zeroizing<[u8; 32]>>,
}

const ENVELOPE: [&str; 8] = [
    "from",
    "batch",
    "nonce",
    "validUntil",
    "mode",
    "relayer",
    "fee",
    "feeRecipient",
];

impl Payload {
    fn json(&self, key_version: u64, message: &Value) -> Value {
        let envelope = self.envelope.map(|e| {
            let words = [
                e.from,
                e.batch,
                e.nonce,
                e.valid_until,
                e.mode,
                e.relayer,
                e.fee,
                e.fee_recipient,
            ];
            let fields = ENVELOPE.iter().zip(words);
            Value::Object(
                fields
                    .map(|(k, w)| ((*k).to_owned(), to_hex(&w).into()))
                    .collect(),
            )
        });
        let unwrap = self
            .unwrap
            .map(|u| json!({"underlying": to_hex(&u.underlying), "minOut": u.min_out}));
        let openings: Vec<_> = self.openings.iter().map(|o| to_hex(o)).collect();
        json!({"v": 1, "keyVersion": key_version, "entry": self.entry, "unwrap": unwrap, "envelope": envelope,
            "message": message, "stmt": to_hex(&self.stmt), "proof": to_hex(&self.proof),
            "ownTag": to_hex(&self.own_tag), "memo": to_hex(&self.memo), "openings": openings,
            "legSeed": self.leg_seed.as_ref().map(|s| to_hex(&s[..]))})
    }

    /// The fields of `v`; the caller compares [`Self::json`] of what it rebuilt with `v`, so nothing else is in it.
    pub(super) fn of(v: &Value) -> Option<Self> {
        let bytes = |v: &Value| from_hex(v.as_str()?);
        let word = |v: &Value| -> Option<[u8; 32]> { bytes(v)?.try_into().ok() };
        let some = |k: &str| v.get(k).filter(|x| !x.is_null());
        let unwrap = match some("unwrap") {
            Some(u) => Some(Unwrap {
                underlying: bytes(u.get("underlying")?)?.try_into().ok()?,
                min_out: u.get("minOut")?.as_u64()?,
            }),
            None => None,
        };
        let envelope = match some("envelope") {
            Some(e) => {
                let w = ENVELOPE.map(|k| e.get(k).and_then(word));
                let [Some(from), Some(batch), Some(nonce), Some(valid_until), Some(mode), Some(relayer), Some(fee), Some(fee_recipient)] =
                    w
                else {
                    return None;
                };
                Some(PqzEnvelope {
                    from,
                    batch,
                    nonce,
                    valid_until,
                    mode,
                    relayer,
                    fee,
                    fee_recipient,
                })
            }
            None => None,
        };
        let leg_seed = match some("legSeed") {
            Some(s) => {
                let s = Zeroizing::new(bytes(s)?);
                Some(Zeroizing::new(s[..].try_into().ok()?))
            }
            None => None,
        };
        Some(Self {
            entry: v.get("entry")?.as_str()?.to_owned(),
            unwrap,
            envelope,
            stmt: bytes(v.get("stmt")?)?,
            proof: bytes(v.get("proof")?)?,
            own_tag: word(v.get("ownTag")?)?,
            memo: bytes(v.get("memo")?)?,
            openings: v
                .get("openings")?
                .as_array()?
                .iter()
                .map(bytes)
                .collect::<Option<_>>()?,
            leg_seed,
        })
    }

    /// The disclosure mode the entry names, of an op 1; `None`: an op 2.
    fn mode(&self) -> Option<Option<Mode>> {
        Some(match &self.entry[..] {
            "mtxConfidentialTransferSingle" => Some(Mode::Bundle),
            "mtxConfidentialTransferSingleCompact" => Some(Mode::Hash),
            "mtxUnshield" | "mtxUnshieldUnwrap" => None,
            _ => return None,
        })
    }

    pub(super) fn op(&self) -> Option<u8> {
        Some(if self.mode()?.is_some() { 1 } else { 2 })
    }

    fn debit(&self) -> Option<Debit<'_>> {
        match parse(self.op()?, &self.stmt).ok()? {
            Stmt::Debit(d) => Some(d),
            _ => None,
        }
    }
}

/// What a proposal says of itself, before anything of it is checked: what a cosigner's wallet reads for [`DebitProposal::open`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DebitAsked {
    /// The token and the key version debited.
    pub token: [u8; 20],
    pub key_version: u64,
    /// The recipient of an op 1, whose record is read.
    pub to_ua: Option<[u8; 32]>,
    /// The cut: the window is read from the account's last cut up to it.
    pub p: u64,
}

/// The token and the group's account as a cosigner's wallet read them at one block, and the records of the leg's readers.
#[derive(Clone, Copy, Debug)]
pub struct DebitRead<'a> {
    pub token: [u8; 20],
    pub token_slot0: [u8; 32],
    pub chain_id: u64,
    /// The key version debited, and the group's registered PQZ key of it.
    pub key_version: u64,
    pub pk: &'a [u8],
    /// The token's `sendCounter` of the group; the account's `lastDebit`, its own part and the cut of its last debit.
    pub send_counter: u64,
    pub last_debit: u64,
    pub own: Option<Own<'a>>,
    pub p_last: u64,
    /// The account's entries from `p_last` on, at least up to the proposal's cut (`accepted` is not read: a cosigner has none).
    pub window: &'a [WindowEntry<'a>],
    pub confidential_fee: u64,
    pub verifier_fee: u64,
    /// The token's current verifier, whom the verifier's fee pays.
    pub verifier_ua: [u8; 32],
    /// The current record of an op 1's recipient, and of the token's auditor when the token's auditor is on.
    pub to: Option<&'a ReaderKeys>,
    pub auditor: Option<&'a ReaderKeys>,
    pub reads: Reads,
}

/// What a cosigner's wallet shows its person before it signs: every term, the amount as checked.
#[derive(Clone, PartialEq, Eq)]
pub struct DebitProposalShown {
    /// The member who proposes: the container's signer.
    pub proposer: [u8; 32],
    pub key_version: u64,
    /// The token, the action with its checked amount and the auditor that reads it, the confidential fee to its beneficiary, the
    /// verifier's fee, `shieldIn` and the validity.
    pub debit: DebitShown,
    /// Whom the verifier's fee pays, by this wallet's read: the token pays its verifier at the landing, and no word signed names it.
    pub verifier_ua: [u8; 32],
    /// Of a relayed debit: the relayer, its fee and that fee's payee, each 0 when the signature does not bind it.
    pub relay: Option<PqzEnvelope>,
    /// Of a migration: the key version the leg goes under.
    pub migrates_to: Option<u64>,
    /// [`OUTCOMES_NOT_CHECKED_HERE`] on every debit; a migration's two beside it.
    pub notices: Vec<&'static str>,
}
/// Its name alone: a log line must not hold the hidden amount.
impl core::fmt::Debug for DebitProposalShown {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DebitProposalShown")
    }
}

/// A proposed debit this wallet checked ([`DebitProposal::open`]).
#[derive(Debug)]
pub struct DebitProposal<'a> {
    group: GroupRead<'a>,
    td: TypedData,
    shown: DebitProposalShown,
    container: SealedContainer,
}

impl PqzKeyHandle {
    /// The proposal of the proven debit `b` to `to`, one container each, signed by `sender`: a group's handle proposes, the group's
    /// threshold signs. `relay`: the envelope `b` was built for, `None` for a direct debit. The leg seed of an op 1 goes to each
    /// cosigner, and nothing else secret; it tells that leg's amount to whoever keeps it. `sender`, `g`, `inner` and `to` as
    /// [`Self::propose_roll_over`], whose refusals it has, each before anything is sealed to anyone. Also `NotThisHandle` for another
    /// handle's debit, `NotShown` for `shown` other than `b`'s.
    #[allow(clippy::too_many_arguments)]
    pub fn propose_debit(
        &self,
        b: &ProvenDebit,
        shown: &DebitShown,
        relay: Option<&PqzEnvelope>,
        g: &GroupRead,
        inner: &[GroupRead],
        to: &[[u8; 32]],
        sender: &UaKey,
    ) -> Result<Vec<SealedContainer>, Refused> {
        self.propose(PURPOSE_DEBIT, g, inner, to, sender, || {
            if b.handle != self.id {
                return Err(Refused::NotThisHandle);
            }
            if *shown != b.shown {
                return Err(Refused::NotShown);
            }
            let terms = &b.shown.terms;
            if relay.is_some_and(|e| e.from != self.ua)
                || binding(relay, terms.chain_id, &self.chain_uid, &b.shown.token)
                    != terms.envelope_binding
            {
                return Err(Refused::Input("the relayed envelope"));
            }
            let mut x = Payload {
                entry: entry(&b.shown.action).to_owned(),
                unwrap: match b.shown.action {
                    Action::Burn { unwrap, .. } => unwrap,
                    _ => None,
                },
                envelope: relay.map(canonical),
                stmt: b.stmt().to_vec(),
                proof: b.proof().to_vec(),
                own_tag: b.own_tag(),
                memo: b.memo().to_vec(),
                openings: b.openings().to_vec(),
                leg_seed: None,
            };
            if b.op() == 1 {
                let d = x.debit().ok_or(Refused::Wallet(Error::InternalFault))?;
                let seed = self.leased(SEED, |s| leg_seed(s, &d).map_err(Refused::Wallet))?;
                x.leg_seed = Some(seed);
            }
            let m = pqz_auth_message(b.op(), b.stmt(), b.proof(), b.auditor())
                .map_err(Refused::Wallet)?;
            Ok(x.json(self.version, &m))
        })
    }
}

fn binding(
    relay: Option<&PqzEnvelope>,
    chain_id: u64,
    chain_uid: &[u8; 32],
    token: &[u8; 20],
) -> [u8; 32] {
    relay.map_or([0; 32], |e| envelope_binding(chain_id, chain_uid, token, e))
}

impl<'a> DebitProposal<'a> {
    /// What the proposal in `c`, sealed to `kk`, asks this wallet to read. Its signer is a listed member of `g`; nothing else is checked.
    pub fn asked(
        kk: &KemKeyPair,
        c: &SealedContainer,
        g: &GroupRead,
    ) -> Result<DebitAsked, Refused> {
        let v = opened(kk, c, g, PURPOSE_DEBIT, BOUNDS)?;
        let x = Payload::of(&v).ok_or(Refused::Proposal)?;
        let d = x.debit().ok_or(Refused::Proposal)?;
        let w = |i: usize| d.header.get(i).ok_or(Refused::Proposal);
        let version = v.get("keyVersion").and_then(Value::as_u64);
        Ok(DebitAsked {
            token: w(H_TOKEN)?.last_chunk().copied().ok_or(Refused::Proposal)?,
            key_version: version.ok_or(Refused::Proposal)?,
            to_ua: d.pk_t.map(|_| w(H_TO).copied()).transpose()?,
            p: word_u64(w(H_P)?).ok_or(Refused::Proposal)?,
        })
    }

    /// The proposal in `c`, sealed to `kk`, checked against this wallet's own reads (MOK-0010), in this order: its signer is a listed
    /// member of `g` (`Wallet(NotListedMember)`), every read is a strict majority's (`Wallet(ReadNotAgreed)`, `Unconfirmed`), the token
    /// has the opening (`NoOpening`); the statement, rebuilt as the token will from `read`, and every word of the typed data are
    /// the proposal's; the proof verifies over that statement; the leg and its openings are its leg seed's, for the readers of
    /// `read`. [`Refused::Proposal`] for any difference, a proof that does not verify and a missing leg seed alike;
    /// [`NOT_CHECKED`] when the verification could not run. No signing key and no secret of the group is used.
    pub fn open(
        kk: &KemKeyPair,
        c: &SealedContainer,
        g: &GroupRead<'a>,
        read: &DebitRead,
    ) -> Result<Self, Refused> {
        let v = opened(kk, c, g, PURPOSE_DEBIT, BOUNDS)?;
        if !read.reads.strict_majority {
            return Err(Refused::Unconfirmed);
        }
        let modes = opening_token(&read.token_slot0)?;
        let scope = if modes.own_key { read.token } else { [0; 20] };
        let uid = g.registry.chain_uid;

        let no = || Refused::Proposal;
        let x = Payload::of(&v).ok_or_else(no)?;
        let (op, mode) = (x.op().ok_or_else(no)?, x.mode().flatten());
        let d = x.debit().ok_or_else(no)?;
        let word = |i: usize| d.header.get(i).copied().ok_or(Refused::Proposal);
        let num = |i: usize| word_u64(&word(i)?).ok_or(Refused::Proposal);

        let relay = x.envelope;
        if relay.is_some_and(|e| e.from != g.ua || canonical(&e) != e) {
            return Err(no());
        }
        let (p, shield_in) = (num(H_P)?, num(H_SHIELD_IN)?);
        let terms = DebitTerms {
            chain_id: read.chain_id,
            registry: g.registry.registry,
            send_counter: read.send_counter,
            p_last: read.p_last,
            beneficiary_ua: word(H_BENEFICIARY)?,
            confidential_fee: read.confidential_fee,
            verifier_fee: read.verifier_fee,
            valid_until_block: num(H_VALID_UNTIL)?,
            envelope_binding: binding(relay.as_ref(), read.chain_id, &uid, &read.token),
        };
        let mut h = opening::header(&terms, &g.ua, &uid, &read.token, p, shield_in)
            .ok_or(Refused::Input("the fee word"))?;

        // the readers of the leg, by their own agreed records
        let readers = if mode.is_some() {
            let to = read.to.ok_or(Refused::Input("the recipient's record"))?;
            let auditor = read.auditor;
            for r in core::iter::once(to).chain(auditor) {
                if !r.agreed() {
                    return Err(Refused::Unconfirmed);
                }
                if !r.is_in(&uid, &scope) {
                    return Err(Refused::Input("a reader's record of another scope"));
                }
            }
            if to.ua() == g.ua && to.version() <= read.key_version {
                return Err(no());
            }
            Some((to, auditor))
        } else {
            None
        };

        let burn = match (num(H_AMOUNT)?, word(H_RECIPIENT)?) {
            (0, _) => None,
            b => Some(b),
        };
        let kind = match (&readers, mode) {
            (Some((to, auditor)), Some(mode)) if x.unwrap.is_none() => Rebuild::Transfer {
                to,
                auditor: *auditor,
                mode,
                verifier_fee: read.verifier_fee,
            },
            (None, None)
                if x.unwrap.is_some() == (x.entry == "mtxUnshieldUnwrap")
                    && (x.unwrap.is_none() || burn.is_some()) =>
            {
                if let Some(u) = x.unwrap {
                    h = h.unwrapping(&u.underlying, u.min_out);
                }
                Rebuild::Own(burn)
            }
            _ => return Err(no()),
        };

        let auditor = named(readers.as_ref().and_then(|(_, a)| *a));
        let t = total(read, p, shield_in)?;
        let given = (&x.own_tag, &x.memo[..], &x.openings[..]);
        let stmt = rebuilt(&h, &kind, read.pk, &t, &d, given).ok_or_else(no)?;
        let m = pqz_auth_message(op, &stmt, &x.proof, &auditor).map_err(Refused::Wallet)?;
        if stmt != x.stmt || *v != *Wiped(x.json(read.key_version, &m)) {
            return Err(no());
        }
        let proven = pqzl::verify_fast(op, &stmt, &x.proof);
        if !proven.map_err(|_| Refused::Input(NOT_CHECKED))? {
            return Err(no());
        }

        let action = match (readers, mode, &x.leg_seed) {
            (Some((to, auditor)), Some(mode), Some(seed)) => {
                let amount = leg_amount(seed, &uid, &read.token, &d, to, auditor, &x.openings);
                let amount = amount.map_err(|_| Refused::Input(NOT_CHECKED))?;
                Action::Transfer {
                    to_ua: to.ua(),
                    amount: amount.ok_or_else(no)?,
                    mode,
                    auditor_ua: auditor.map(ReaderKeys::ua),
                }
            }
            (None, _, None) => match burn {
                Some((amount, recipient)) => Action::Burn {
                    amount,
                    recipient,
                    unwrap: x.unwrap,
                },
                None => Action::Refresh,
            },
            _ => return Err(no()),
        };

        let td = scaas_typed_data("PqzAuth", None, &read.token, read.chain_id, &uid, &m);
        let td = td.map_err(Refused::Wallet)?;
        // PQP-0005: only a hidden deposit's own call signs a struct that names the pool's sink
        if pool_struct(&td) {
            return Err(Refused::Wallet(Error::Argument));
        }
        let migrates_to = readers
            .filter(|(to, _)| to.ua() == g.ua)
            .map(|(to, _)| to.version());
        let mut notices = vec![OUTCOMES_NOT_CHECKED_HERE];
        if migrates_to.is_some() {
            notices.extend([MIGRATION_EMPTIES_ON_WORD, NEW_KEY_ON_WORD]);
        }
        Ok(Self {
            group: *g,
            td,
            container: c.clone(),
            shown: DebitProposalShown {
                proposer: c.sender_ua,
                key_version: read.key_version,
                debit: DebitShown {
                    token: read.token,
                    terms,
                    p,
                    shield_in,
                    action,
                },
                verifier_ua: read.verifier_ua,
                relay,
                migrates_to,
                notices,
            },
        })
    }

    /// What the person is shown.
    pub fn shown(&self) -> &DebitProposalShown {
        &self.shown
    }

    /// `slot`'s signature of the debit's `PqzAuth`, once `shown` is what the wallet showed (`NotShown`). Its container goes into
    /// `kept` first, for the application to store before the signature leaves the wallet: if the debit's `ownTag` is wrong, its proof
    /// is what opens the group's own part again (MOK-0017). `first`, `inner`, `inner_reads`, `domain`, `slot` as
    /// [`super::RollProposal::sign`] takes them.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        &self,
        kept: &mut Vec<KeptProposal>,
        shown: &DebitProposalShown,
        first: &[u8],
        inner: &Inner,
        inner_reads: &[GroupRead],
        domain: Option<&Domain>,
        slot: &Slot,
    ) -> Result<MemberSig, Refused> {
        if *shown != self.shown {
            return Err(Refused::NotShown);
        }
        KeptProposal {
            registry: self.group.registry,
            ua: self.group.ua,
            token: shown.debit.token,
            key_version: shown.key_version,
            send_counter: Some(shown.debit.terms.send_counter),
            container: self.container.clone(),
        }
        .keep(kept);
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

/// `T` of the read's account cut at `p`: its own part, its entries of `[p_last, p)` without a gap and `shieldIn`.
fn total(read: &DebitRead, p: u64, shield_in: u64) -> Result<Vec<u8>, Refused> {
    if read.own.is_some() != (read.last_debit > 0) {
        return Err(Refused::Input("the account's own part"));
    }
    let n = p.checked_sub(read.p_last).ok_or(Refused::Proposal)?;
    let n = usize::try_from(n).map_err(|_| Refused::Window)?;
    let parts = Parts {
        token: read.token,
        last_debit: read.last_debit,
        own: read.own,
        window: read.window.get(..n).ok_or(Refused::Window)?,
        shield_in,
    };
    if parts.window.iter().any(|e| e.token != read.token) {
        return Err(Refused::Window);
    }
    PqzKeyHandle::cut(&parts, read.p_last)?;
    PqzKeyHandle::total(&parts)
}
