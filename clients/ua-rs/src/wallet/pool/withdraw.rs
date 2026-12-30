// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The withdraws' proving (zether-pool L3 Task 17; ZAP-0074 "Proving", ZAP-0020, ZAP-0062, ZAP-0033, ZAP-0075's in-pool
//! payee): every one of the 16 variants (circuits 0–15) through one path, the pool crate's byte entry
//! (`zether_pool::sigma::prove_withdraw_bytes`: the proof, the public words, the credit with its Σ and `wMemo` on a
//! hidden-amount withdraw, the auditor link when linked; every nonce drawn inside the pool crate, ZAP-0068). Only bytes
//! cross: no arkworks type reaches this facade (ZAP-0074).
//!
//! [`ZetherPoolSpend::withdraw`] proves on the spend handle only (approved, not signed: ruling 5). The caller names the
//! note by its public position, the pages that hold its leaf, the payout, the relayer and fee and the token's settings;
//! the handle derives `ask`, `nk`, `d`, `ρ′` itself and opens the note from the seed and the deposit's public fields,
//! from its delivery record, or from a kept entry, each rebuilt against the pages' leaf before use (never an opening
//! of the caller). Under `CREATOR` an in-pool transfer's change is sealed to the payee's checked request (Task 10), after
//! the shown payee and the amount it receives were compared with that request and the change. Under feature `vectors`:
//! a row of the L2 withdraw fixtures proved from its raw witness at the generator's seed. UNAUDITED.
use super::delivery::{opening_inputs, Delivery, Note, SealedDelivery};
use super::deposit::{delivery_value, payee_shown};
use super::hidden::{g1_value, pok_value};
use super::kept::{POOL_MARK_HEAD_UNKNOWN, POOL_MARK_OUTGOING};
use super::{h2, Word, ZetherPoolSpend};
use crate::facade::zether_pool::keys::PoolKeys;
use crate::facade::zether_pool::tree::{note_tree, AspPath, PathFollow, TreeState};
use crate::facade::zether_pool::typed::{delivery_hash, PayeeTerms, PoolDomain};
use crate::facade::zether_pool::wire::PaymentRequest;
use crate::facade::zether_second::second_key;
use crate::facade::zether_tax::AuditorKey;
use crate::wallet::{from_hex, to_hex, Error, Result};
use ::zether_pool::plonk::ProvingKey;
use ::zether_pool::poseidon::tag;
use ::zether_pool::sigma::{
    prove_withdraw_bytes, prove_withdraw_second_bytes, withdraw_variant, Domain,
    SecondAuditorBytes, SigmaError, WithdrawWitBytes,
};
pub use ::zether_pool::sigma::{CreditBytes, LinkBytes, WithdrawBytes, WithdrawStmtBytes};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use zeroize::Zeroizing;

/// The withdraw prover the build runs: the product's (its seed from the OS, inside the pool crate) or, under
/// `vectors`, a seeded or traced one.
type WithdrawProver<'a> = &'a dyn Fn(
    &ProvingKey,
    u8,
    &WithdrawStmtBytes,
    &WithdrawWitBytes,
) -> std::result::Result<WithdrawBytes, SigmaError>;

/// What the build does to an in-pool transfer's sealed change before its hash enters the statement (the payee's
/// `a_k` given): nothing in the product ([`no_memo_change`]); under `vectors`, `state.json`'s creator memo sealed under
/// another key (zether-pool L3 controller call 20s).
pub(super) type MemoHook<'a> = &'a dyn Fn(&mut SealedDelivery, &Word) -> Result<()>;

pub(super) fn no_memo_change(_: &mut SealedDelivery, _: &Word) -> Result<()> {
    Ok(())
}

fn product_prover(
    pk: &ProvingKey,
    id: u8,
    st: &WithdrawStmtBytes,
    wit: &WithdrawWitBytes,
) -> std::result::Result<WithdrawBytes, SigmaError> {
    prove_withdraw_bytes(pk, id, st, wit)
}

/// The one proving path of circuits 0–15: `Argument` for another `circuitId` (before any key is built) or a refusal of
/// the pool crate; `circuitId` 19 is `PoolCircuit` through the key, as every pool key.
fn prove(
    keys: &PoolKeys,
    id: u8,
    st: &WithdrawStmtBytes,
    wit: &WithdrawWitBytes,
    prover: WithdrawProver<'_>,
) -> Result<WithdrawBytes> {
    withdraw_variant(id).map_err(|_| Error::Argument)?;
    prover(keys.key(id)?, id, st, wit).map_err(pool_error)
}

/// What the pool crate's `e` is to a caller: a failed generator is never `Argument`.
pub(super) fn pool_error(e: SigmaError) -> Error {
    match e {
        SigmaError::Rng => Error::Rng,
        _ => Error::Argument,
    }
}

/// The token's auditor as read: its key `Y_a` (128 bytes) of epoch `epoch`, the copy mode `FULL` (`full`) or `OPTIONAL`.
#[derive(Clone, Copy)]
pub struct WithdrawAuditor<'a> {
    pub key: &'a [u8; 128],
    pub epoch: u64,
    pub full: bool,
}

/// Where the note's opening comes from (never the opening itself): an own deposit rebuilt from the seed and the
/// deposit's public fields (its value, label, `source`, `nonce` and `salt`); a received note's delivery record, opened
/// with the handle's own payment KEM key of `version`; or a kept entry of this handle's, its address under `version`.
/// `Created` is the label's depositor's opening of a deposit it made for another owner under `CREATOR` (the deposit's
/// public fields and its delivery record's creator memo, which names the owner and the flag): a ragequit's only
/// (ZAP-0033), never a withdraw's.
#[derive(Clone, Copy)]
pub enum NoteOpening<'a> {
    Deposit {
        v: u64,
        label: Word,
        source: u8,
        nonce: u64,
        salt: [u8; 16],
    },
    Delivery {
        version: u64,
        kem_ct: &'a [u8],
        sealed_note: &'a [u8],
    },
    Kept {
        version: u64,
        entry: &'a str,
    },
    Created {
        v: u64,
        label: Word,
        source: u8,
        nonce: u64,
        salt: [u8; 16],
        creator_memo: &'a [u8],
    },
}

/// The payout: a public-amount withdraw on `leg`, or a hidden-amount one to the recipient's key `Y_rcpt` with the
/// caller's `auditorCopy` (read under `OPTIONAL` only).
#[derive(Clone, Copy)]
pub enum WithdrawPayout<'a> {
    Public {
        leg: u8,
    },
    Hidden {
        y_rcpt: &'a [u8; 128],
        auditor_copy: bool,
    },
}

/// A withdraw's named fields.
#[derive(Clone, Copy)]
pub struct WithdrawArgs<'a> {
    pub domain: &'a PoolDomain,
    /// The token's ragequit mode is `CREATOR`.
    pub creator: bool,
    /// The token's `auditorLink`.
    pub auditor_link: bool,
    /// The token's auditor, `None` under `NONE`.
    pub auditor: Option<WithdrawAuditor<'a>>,
    /// The note's position, the tree state before the pages and the `poolLeaves` pages from there that hold the note.
    pub index: u32,
    pub from: &'a TreeState,
    pub pages: &'a [&'a [u8]],
    /// The note's siblings in the tree, public data the caller rebuilt from every leaf: `pages` then only hold the note, in
    /// a tree with more leaves after it than one run takes. `None`: the path of the pages, which end the tree.
    pub path: Option<&'a [Word; 32]>,
    pub opening: NoteOpening<'a>,
    /// With association: the label's place in the association tree (`association_tree`'s path or `asp_tree`'s).
    pub association: Option<&'a AspPath>,
    pub payout: WithdrawPayout<'a>,
    pub recipient: Word,
    pub amount: u64,
    pub relayer: Word,
    pub fee: u64,
    pub valid_until_block: u64,
    /// Under `CREATOR`, an in-pool transfer of the change to this checked request.
    pub payee: Option<&'a PaymentRequest>,
}

/// What the user was shown of an in-pool transfer (ZAP-0075): the payee's five terms and the amount it receives.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TransferShown {
    pub payee: PayeeTerms,
    pub amount: u64,
}

/// Prints its name alone: a log line that holds a wallet's answer must not tell an amount it holds (row 16's class).
impl core::fmt::Debug for TransferShown {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TransferShown").finish_non_exhaustive()
    }
}

/// A proved withdraw: its `circuitId`, the statement it was proved under, the pool crate's output and, for an in-pool
/// transfer, the change's delivery record.
#[derive(Clone)]
pub struct Withdrawal {
    pub circuit_id: u8,
    pub statement: WithdrawStmtBytes,
    pub out: WithdrawBytes,
    pub delivery: Option<Delivery>,
}

name_alone!(Withdrawal);

impl Withdrawal {
    /// The entry's arguments by name, `mtxPoolWithdraw`'s or, with a credit, `mtxPoolWithdrawHidden`'s
    /// (`wallet::entries::unsigned_entry`); a hidden payout is in none of them.
    pub fn entry_args(&self) -> Value {
        let (s, o) = (&self.statement, &self.out);
        let mut w = json!({"chainUid": to_hex(&s.domain.chain_uid), "root": to_hex(&o.root),
            "aspRoot": to_hex(&o.asp_root), "nullifier": to_hex(&o.nf), "changeLeaf": to_hex(&o.change_leaf),
            "recipient": to_hex(&s.recipient), "relayer": to_hex(&s.relayer), "fee": s.fee.to_string(),
            "validUntilBlock": s.valid_until.to_string()});
        let mut put = |k: &str, v: Value| {
            w.as_object_mut().map(|m| m.insert(k.into(), v));
        };
        let link = link_value(o.link.as_ref());
        let delivery = delivery_value(self.delivery.as_ref());
        let proof = to_hex(&o.proof);
        let Some(c) = &o.credit else {
            put("leg", json!(s.leg));
            // `w` is a u64 as a word (ZAP-0020)
            let amount =
                o.w.iter()
                    .skip(24)
                    .fold(0u64, |a, b| (a << 8) | u64::from(*b));
            put("amount", json!(amount.to_string()));
            return json!({"w": w, "delivery": delivery, "link": link, "proof": proof});
        };
        put("wMemo", json!(to_hex(&o.wmemo)));
        let [a1, a2, a3, a4, a5] = c.a.map(|a| g1_value(&a));
        json!({"w": w,
            "credit": {"cW": g1_value(&c.c_w), "dW": g1_value(&c.d_w), "cWa": g1_value(&c.c_wa),
                "dWa": g1_value(&c.d_wa), "cCpW": g1_value(&c.ccp_w)},
            "sigma": {"a1": a1, "a2": a2, "a3": a3, "a4": a4, "a5": a5, "zW": to_hex(&c.z_w), "zS": to_hex(&c.z_s),
                "zT": to_hex(&c.z_t), "zR0": to_hex(&c.z_r0), "zR1": to_hex(&c.z_r1), "pok": pok_value(&c.pok)},
            "delivery": delivery, "link": link, "proof": proof})
    }
}

/// `ZetherPoolAuditorLink`'s named fields, all zero without a link.
pub(super) fn link_value(link: Option<&LinkBytes>) -> Value {
    let link = link.copied().unwrap_or(LinkBytes {
        c_a: [0; 128],
        d_a: [0; 128],
        ccp: [0; 128],
        a1: [0; 128],
        a2: [0; 128],
        a3: [0; 128],
        z_l: [0; 32],
        z_t: [0; 32],
        z_r0: [0; 32],
        z_r1: [0; 32],
        pok: [0; 224],
    });
    json!({"cA": g1_value(&link.c_a), "dA": g1_value(&link.d_a), "cCp": g1_value(&link.ccp),
            "a1": g1_value(&link.a1), "a2": g1_value(&link.a2), "a3": g1_value(&link.a3), "zL": to_hex(&link.z_l),
            "zT": to_hex(&link.z_t), "zR0": to_hex(&link.z_r0), "zR1": to_hex(&link.z_r1), "pok": pok_value(&link.pok)})
}

/// `index + 2^32·poolId` as a word (`poolId` has 222 bits, ZAP-0006).
pub(super) fn position(pool_id: &Word, index: u32) -> Result<Word> {
    if pool_id[..4] != [0; 4] {
        return Err(Error::Argument);
    }
    let mut w = [0u8; 32];
    w[..28].copy_from_slice(&pool_id[4..]);
    w[28..].copy_from_slice(&index.to_be_bytes());
    Ok(w)
}

/// The leaf at `index` of the `poolLeaves` pages read from the tree state `from`, and its path; `Argument` when the pages
/// do not hold it.
pub(super) fn page_leaf(
    from: &TreeState,
    pages: &[&[u8]],
    index: u32,
) -> Result<([Word; 32], Word)> {
    let run = note_tree(from, pages, Some(&PathFollow::new(index)))?;
    let path = run.path().ok_or(Error::Argument)?;
    Ok((path, leaf_at(from, pages, index)?))
}

/// The leaf at `index` of the pages read from `from`.
fn leaf_at(from: &TreeState, pages: &[&[u8]], index: u32) -> Result<Word> {
    let at = u64::from(index)
        .checked_sub(from.next)
        .and_then(|i| usize::try_from(i).ok())
        .ok_or(Error::Argument)?;
    let words: Vec<&[u8; 32]> = pages.iter().flat_map(|p| p.as_chunks::<32>().0).collect();
    Ok(**words.get(at).ok_or(Error::Argument)?)
}

/// A note to spend: its path, itself, its owner and diversifier.
pub(super) struct SpentNote {
    path: [Word; 32],
    pub(super) note: Note,
    owner: Word,
    d: Zeroizing<Word>,
}

impl ZetherPoolSpend {
    /// The note at `index`, its owner and diversifier, rebuilt against the pages' `leaf`; `Argument` when it is not that
    /// leaf, for an entry of another position, an outgoing entry or a head of unknown value.
    pub(super) fn opening(
        &self,
        o: &NoteOpening<'_>,
        index: u32,
        leaf: &Word,
    ) -> Result<(Note, Word, Zeroizing<Word>)> {
        let (note, owner, version) = match *o {
            NoteOpening::Deposit {
                v,
                label,
                source,
                nonce,
                salt,
            } => {
                let owner = self.address(0, 0)?;
                let rho = self.with_seed(|ps| self.rho(ps, source, nonce, &salt, &owner))?;
                let note = Note {
                    v,
                    label,
                    rho,
                    passed: false,
                    k: 0,
                };
                (note, owner, 0)
            }
            NoteOpening::Delivery {
                version,
                kem_ct,
                sealed_note,
            } => {
                opening_inputs(kem_ct, sealed_note, leaf)?;
                let (note, owner) = self.open_kem(version, leaf, kem_ct, sealed_note)?;
                (note, owner, version)
            }
            NoteOpening::Kept { version, entry } => {
                let e = self.open_entry(entry)?;
                if e.mark == POOL_MARK_HEAD_UNKNOWN
                    || e.mark == POOL_MARK_OUTGOING
                    || e.position != u64::from(index)
                    || self.address(version, e.note.k)? != e.owner
                {
                    return Err(Error::Argument);
                }
                (e.note, e.owner, version)
            }
            NoteOpening::Created { .. } => return Err(Error::Argument),
        };
        if note.leaf(&owner)? != *leaf {
            return Err(Error::Argument);
        }
        let d = self.with_seed(|ps| self.diversifier(ps, version, note.k))?;
        Ok((note, owner, d))
    }

    /// The withdraw of `args` proved on this handle (module doc), the in-pool transfer's terms `shown` (`None` without
    /// one). `Argument`, nothing proved or sealed: a domain not this pool's, a note the opening does not rebuild at its
    /// position (a change note without its head entry among them), a transfer outside `CREATOR`, of a passed note, or
    /// whose shown payee or amount differs from the request and the change, an auditor link without an auditor, an
    /// amount and fee above the note's value, a refusal of the pool crate; `AnonRequestForeign` for a request checked for
    /// another pool. The call takes no randomness: every draw is inside.
    ///
    /// A view handle proves no withdraw (ZAP-0087: it holds no `ask`):
    /// ```compile_fail,E0599
    /// use scaas_ua::wallet::{ViewFull, WithdrawArgs, ZetherPoolView};
    /// fn f(v: &ZetherPoolView<ViewFull>, k: &scaas_ua::facade::zether_pool::keys::PoolKeys, a: &WithdrawArgs<'_>) {
    ///     let _ = v.withdraw(k, a, None);
    /// }
    /// ```
    /// ```compile_fail,E0599
    /// use scaas_ua::wallet::{ViewIncoming, WithdrawArgs, ZetherPoolView};
    /// fn f(v: &ZetherPoolView<ViewIncoming>, k: &scaas_ua::facade::zether_pool::keys::PoolKeys, a: &WithdrawArgs<'_>) {
    ///     let _ = v.withdraw(k, a, None);
    /// }
    /// ```
    /// The spend handle has it (the positive control):
    /// ```no_run
    /// use scaas_ua::wallet::{WithdrawArgs, ZetherPoolSpend};
    /// fn f(h: &ZetherPoolSpend, k: &scaas_ua::facade::zether_pool::keys::PoolKeys, a: &WithdrawArgs<'_>) {
    ///     let _ = h.withdraw(k, a, None);
    /// }
    /// ```
    pub fn withdraw(
        &self,
        keys: &PoolKeys,
        args: &WithdrawArgs<'_>,
        shown: Option<&TransferShown>,
    ) -> Result<Withdrawal> {
        self.withdraw_with(
            keys,
            args,
            shown,
            &mut OsRng,
            &product_prover,
            &no_memo_change,
        )
    }

    /// The note a withdraw of `args` spends (its payout not read), after every check of it, the pool and the payee. The caller
    /// holds the secret's lease.
    pub(super) fn opened(
        &self,
        args: &WithdrawArgs<'_>,
        shown: Option<&TransferShown>,
    ) -> Result<SpentNote> {
        let dm = args.domain;
        if dm.chain_uid != self.chain_uid || dm.contract != self.token {
            return Err(Error::Argument);
        }
        payee_shown(shown.map(|s| &s.payee), args.payee)?;
        if let Some(req) = args.payee {
            if !args.creator {
                return Err(Error::Argument);
            }
            self.paid_by(req)?;
        }
        let (path, leaf) = match args.path {
            Some(p) => (*p, leaf_at(args.from, args.pages, args.index)?),
            None => page_leaf(args.from, args.pages, args.index)?,
        };
        let (note, owner, d) = self.opening(&args.opening, args.index, &leaf)?;
        if note.passed && (!args.creator || args.payee.is_some()) {
            return Err(Error::Argument);
        }
        Ok(SpentNote {
            path,
            note,
            owner,
            d,
        })
    }

    /// The witness of the spent note `o` and, for an in-pool transfer, its sealed change, whose amount is the shown one.
    pub(super) fn spent(
        &self,
        args: &WithdrawArgs<'_>,
        shown: Option<&TransferShown>,
        o: SpentNote,
        rng: &mut impl RngCore,
        memo: MemoHook<'_>,
    ) -> Result<(WithdrawWitBytes, Option<SealedDelivery>)> {
        let SpentNote {
            path,
            note,
            owner,
            d,
        } = o;
        let change = note
            .v
            .checked_sub(args.amount)
            .and_then(|c| c.checked_sub(args.fee))
            .ok_or(Error::Argument)?;
        if shown.is_some_and(|s| s.amount != change) {
            return Err(Error::Argument);
        }
        let pool_id = zether_prover::pool::pool_id(&self.chain_uid, &self.token);
        let pos = position(&pool_id, args.index)?;
        let owner2 = args.payee.map_or(owner, |r| r.a_k);
        let (ask, nk, rho2, rho2_free) = self.with_seed(|ps| {
            let nk = self.nk(ps)?;
            let nf = h2(tag::NF, if args.creator { &note.rho } else { &nk }, &pos)?;
            let (rho2, free) = match (args.creator, note.passed) {
                (false, _) => (self.rho_change(ps, &nf, None)?, Zeroizing::new([0; 32])),
                (true, false) => (
                    Zeroizing::new([0; 32]),
                    self.rho_change(ps, &nf, Some(&owner2))?,
                ),
                (true, true) => (Zeroizing::new([0; 32]), Zeroizing::new([0; 32])),
            };
            Ok((self.ask(ps)?, nk, rho2, free))
        })?;
        crate::wallet::store::copied();
        let sealed = match args.payee {
            Some(req) => {
                let (mut m, mut e) = (Zeroizing::new([0u8; 32]), Zeroizing::new([0u8; 32]));
                rng.try_fill_bytes(&mut m[..]).map_err(|_| Error::Rng)?;
                rng.try_fill_bytes(&mut e[..]).map_err(|_| Error::Rng)?;
                let change_note = Note {
                    v: change,
                    label: note.label,
                    rho: Zeroizing::new(*rho2_free),
                    passed: true,
                    k: req.k,
                };
                let mut s = self.seal_with(req, change_note, &m, &e, true, [0; 16])?;
                memo(&mut s, &req.a_k)?;
                Some(s)
            }
            None => None,
        };
        let (asp_path, asp_index) = match args.association {
            Some(p) => (p.siblings, p.position),
            None => ([[0; 32]; 32], 0),
        };
        let wit = WithdrawWitBytes {
            v: note.v,
            w: args.amount,
            label: note.label,
            ask: *ask,
            d: *d,
            nk: *nk,
            rho: *note.rho,
            rho2: *rho2,
            path,
            index: args.index,
            asp_path,
            asp_index,
            passed: note.passed,
            x: args.payee.is_some(),
            a2: args.payee.map_or([0; 32], |r| r.a_k),
            rho2_free: *rho2_free,
        };
        Ok((wit, sealed))
    }

    /// [`ZetherPoolSpend::withdraw`]'s one path: the seal's draws from `rng` (the product's the OS), the proof by `prover`.
    fn withdraw_with(
        &self,
        keys: &PoolKeys,
        args: &WithdrawArgs<'_>,
        shown: Option<&TransferShown>,
        rng: &mut impl RngCore,
        prover: WithdrawProver<'_>,
        memo: MemoHook<'_>,
    ) -> Result<Withdrawal> {
        // review cx-F-6 (T21 L82, CLI-UAL-0009): `ask`, `nk` and `ρ` are copied out of the seed's guard and proved after
        // it; the lease, taken before the first guard, keeps `lock()` waiting until the proof and the copies' wipe
        let _lease = self.secret.lease();
        let opened = self.opened(args, shown)?;
        let (wit, sealed) = self.spent(args, shown, opened, rng, memo)?;
        let dm = args.domain;
        let pool_id = zether_prover::pool::pool_id(&self.chain_uid, &self.token);
        let hidden = matches!(args.payout, WithdrawPayout::Hidden { .. });
        let copy = match (args.payout, args.auditor) {
            (WithdrawPayout::Hidden { auditor_copy, .. }, Some(au)) => au.full || auditor_copy,
            _ => false,
        };
        if args.auditor_link && args.auditor.is_none() {
            return Err(Error::Argument);
        }
        let y_a = args
            .auditor
            .filter(|_| args.auditor_link || copy)
            .map(|au| *au.key);
        let (leg, y_rcpt) = match args.payout {
            WithdrawPayout::Public { leg } => (leg, None),
            WithdrawPayout::Hidden { y_rcpt, .. } => (0, Some(*y_rcpt)),
        };
        let st = WithdrawStmtBytes {
            domain: Domain {
                chain_uid: dm.chain_uid,
                chain_id: dm.chain_id,
                token: dm.contract,
            },
            pool_id,
            leg,
            recipient: args.recipient,
            relayer: args.relayer,
            fee: args.fee,
            valid_until: args.valid_until_block,
            delivery_hash: match &sealed {
                Some(s) => delivery_hash(&delivery_value(Some(&s.delivery)))?
                    .as_str()
                    .and_then(from_hex)
                    .and_then(|b| b.try_into().ok())
                    .ok_or(Error::Argument)?,
                None => [0; 32],
            },
            y_rcpt,
            y_a,
            // the token's auditor epoch, with the copy or without it: the contract absorbs it either way
            key_epoch: args.auditor.map_or(0, |au| au.epoch),
            credit_copy: copy,
        };
        let id = 8 * u8::from(hidden)
            + 4 * u8::from(args.creator)
            + 2 * u8::from(args.association.is_some())
            + u8::from(args.auditor_link);
        let out = prove(keys, id, &st, &wit, prover)?;
        if sealed.as_ref().is_some_and(|s| s.leaf != out.change_leaf) {
            return Err(Error::Argument);
        }
        Ok(Withdrawal {
            circuit_id: id,
            statement: st,
            out,
            delivery: sealed.map(|s| s.delivery),
        })
    }
}

/// The second auditor C of a hidden-amount withdraw (SAU-0013): C, its Zether key as read, and `metaPayId` of the payment's
/// reference, 0 for none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WithdrawSecondAuditor<'a> {
    pub auditor: AuditorKey<'a>,
    pub pay_id: Word,
}

/// A proved hidden-amount withdraw with C's copy of the credit.
#[derive(Clone)]
pub struct SecondWithdrawal {
    pub withdrawal: Withdrawal,
    pub second_auditor: Word,
    pub pay_id: Word,
    /// C's copy and its commitment in the credit's link.
    pub c_wa2: [u8; 128],
    pub a6: [u8; 128],
}

name_alone!(SecondWithdrawal);

impl SecondWithdrawal {
    /// `mtxPoolWithdrawHiddenSecondAuditor`'s arguments by name (`wallet::entries::unsigned_entry`).
    pub fn entry_args(&self) -> Value {
        let mut v = self.withdrawal.entry_args();
        let a = json!({"secondAuditorUA": to_hex(&self.second_auditor), "payId": to_hex(&self.pay_id),
            "cWa2": g1_value(&self.c_wa2), "a6": g1_value(&self.a6)});
        if let Some(v) = v.as_object_mut() {
            v.insert("a".into(), a);
        }
        v
    }
}

impl ZetherPoolSpend {
    /// [`ZetherPoolSpend::withdraw`] of a hidden amount with a copy of the credit for `second`. The same refusals, and `Argument`, before
    /// the note is opened, for a public payout, a key that is not C's UA's, and C the recipient or, where the credit has its copy, the
    /// token's auditor (SAU-0004). The payer is not compared: a payout names none.
    pub fn withdraw_second_auditor(
        &self,
        keys: &PoolKeys,
        args: &WithdrawArgs<'_>,
        second: &WithdrawSecondAuditor<'_>,
        shown: Option<&TransferShown>,
    ) -> Result<SecondWithdrawal> {
        let WithdrawPayout::Hidden { auditor_copy, .. } = args.payout else {
            return Err(Error::Argument);
        };
        let mut parties = vec![args.recipient];
        if let Some(a) = args.auditor.filter(|a| a.full || auditor_copy) {
            parties.push(crate::derive_ua(0x0141, a.key, false)?);
        }
        let _ = second_key(&second.auditor, &parties).map_err(|_| Error::Argument)?;
        let c = SecondAuditorBytes {
            y_c: second.auditor.y.try_into().map_err(|_| Error::Argument)?,
            ua: second.auditor.ua,
            pay_id: second.pay_id,
        };
        let copy = std::cell::Cell::new(None);
        let prover = |pk: &ProvingKey, id: u8, st: &WithdrawStmtBytes, wit: &WithdrawWitBytes| {
            let out = prove_withdraw_second_bytes(pk, id, st, &c, wit)?;
            copy.set(Some((out.c_wa2, out.a6)));
            Ok(out.withdraw)
        };
        let withdrawal =
            self.withdraw_with(keys, args, shown, &mut OsRng, &prover, &no_memo_change)?;
        let (c_wa2, a6) = copy.get().ok_or(Error::InternalFault)?;
        Ok(SecondWithdrawal {
            withdrawal,
            second_auditor: c.ua,
            pay_id: c.pay_id,
            c_wa2,
            a6,
        })
    }
}

/// Test-only entry points (feature `vectors`, never in a release build).
#[cfg(feature = "vectors")]
mod vectors {
    use super::super::Word;
    use super::*;
    use crate::facade::zether_pool::tree::{
        association_tree, note_tree, DepositPosition, PathFollow, TreeState,
    };
    use crate::wallet::from_hex;
    use ::zether_pool::sigma::{prove_withdraw_bytes_traced, Domain};
    use serde_json::Value;

    pub use ::zether_pool::sigma::DrawBytes;

    /// How a row is proved: at a seed (the generator's rows), fresh with the pool crate's draw log, or by the product
    /// prover.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum RowProver {
        Seeded([u8; 32]),
        Traced,
        Product,
    }

    /// A row's statement, the call's output and its draw log (empty for the product prover).
    #[derive(Clone, Debug)]
    pub struct WithdrawRow {
        pub circuit_id: u8,
        pub statement: WithdrawStmtBytes,
        pub out: WithdrawBytes,
        pub draws: Vec<DrawBytes>,
    }

    fn field<'a>(r: &'a Value, k: &str) -> Result<&'a Value> {
        r.get(k).ok_or(Error::Argument)
    }
    fn hexf(r: &Value, k: &str) -> Result<Vec<u8>> {
        from_hex(field(r, k)?.as_str().ok_or(Error::Argument)?).ok_or(Error::Argument)
    }
    fn word(r: &Value, k: &str) -> Result<Word> {
        hexf(r, k)?.try_into().map_err(|_| Error::Argument)
    }
    fn num(r: &Value, k: &str) -> Result<u64> {
        field(r, k)?.as_u64().ok_or(Error::Argument)
    }
    fn point(r: &Value, k: &str) -> Result<Option<[u8; 128]>> {
        match r.get(k) {
            None => Ok(None),
            Some(_) => Ok(Some(hexf(r, k)?.try_into().map_err(|_| Error::Argument)?)),
        }
    }
    fn small(x: u64) -> Word {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&x.to_be_bytes());
        w
    }

    /// The withdraw of a fixture row of the L2 withdraw files (`withdraw-`, `link-`, `hidden-`, `asp-`, `exclude-`,
    /// `integrated-fixture.json`) as the generator proves it: the owner of the fixed test keys (`ask` 0xa5c, `nk` 0x5eed,
    /// `d` 0xd1), the row's `ρ`, `ρ′ = ρ + 0x100`, `ρ′_free = ρ + 0x200`, `a2` 0xa2, the note not passed on; the path
    /// from the row's leaves by the public tree call, the association path over its `aspLabels` (`null` an excluded
    /// position); the row's forgery (`sigmaValue`, `cpOnNf`) on a seeded or traced call.
    pub fn vectors_withdraw_row(
        keys: &PoolKeys,
        row: &Value,
        by: RowProver,
    ) -> Result<WithdrawRow> {
        let id = u8::try_from(num(row, "circuitId")?).map_err(|_| Error::Argument)?;
        let leaves: Vec<u8> = field(row, "leaves")?
            .as_array()
            .ok_or(Error::Argument)?
            .iter()
            .map(|l| from_hex(l.as_str().unwrap_or("")).ok_or(Error::Argument))
            .collect::<Result<Vec<_>>>()?
            .concat();
        let index = u32::try_from(num(row, "index")?).map_err(|_| Error::Argument)?;
        let path = note_tree(
            &TreeState::empty(),
            &[&leaves],
            Some(&PathFollow::new(index)),
        )?
        .path()
        .ok_or(Error::Argument)?;
        let (mut asp_path, mut asp_index) = ([[0u8; 32]; 32], 0u32);
        if let Some(labels) = row.get("aspLabels").and_then(Value::as_array) {
            let positions = labels
                .iter()
                .map(|l| match l {
                    Value::Null => Ok(DepositPosition {
                        label: [0; 32],
                        excluded: true,
                    }),
                    Value::String(s) => Ok(DepositPosition {
                        label: from_hex(s)
                            .and_then(|b| b.try_into().ok())
                            .ok_or(Error::Argument)?,
                        excluded: false,
                    }),
                    _ => Err(Error::Argument),
                })
                .collect::<Result<Vec<_>>>()?;
            asp_index = u32::try_from(num(row, "aspIndex")?).map_err(|_| Error::Argument)?;
            asp_path = association_tree(
                &TreeState::empty(),
                &[&positions],
                Some(&PathFollow::new(asp_index)),
            )?
            .path()
            .ok_or(Error::Argument)?;
        }
        let rho = num(row, "rho")?;
        let wit = WithdrawWitBytes {
            v: num(row, "v")?,
            w: num(row, "amount")?,
            label: word(row, "label")?,
            ask: small(0xa5c),
            d: small(0xd1),
            nk: small(0x5eed),
            rho: small(rho),
            rho2: small(rho + 0x100),
            path,
            index,
            asp_path,
            asp_index,
            passed: false,
            x: false,
            a2: small(0xa2),
            rho2_free: small(rho + 0x200),
        };
        let st = WithdrawStmtBytes {
            domain: Domain {
                chain_uid: word(row, "chainUid")?,
                chain_id: num(row, "chainId")?,
                token: hexf(row, "token")?
                    .try_into()
                    .map_err(|_| Error::Argument)?,
            },
            pool_id: word(row, "poolId")?,
            leg: u8::try_from(num(row, "leg")?).map_err(|_| Error::Argument)?,
            recipient: word(row, "recipient")?,
            relayer: word(row, "relayer")?,
            fee: num(row, "fee")?,
            valid_until: num(row, "validUntilBlock")?,
            delivery_hash: word(row, "deliveryHash")?,
            y_rcpt: point(row, "yRcpt")?,
            y_a: point(row, "yA")?,
            key_epoch: row.get("keyEpoch").and_then(Value::as_u64).unwrap_or(0),
            credit_copy: row
                .get("creditCopy")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        };
        let forge = |k: &str| {
            row.get("forge")
                .and_then(|f| f.get(k))
                .and_then(Value::as_u64)
        };
        let (sigma_value, cp_on_nf) = (forge("sigmaValue"), forge("cpOnNf"));
        let draws = std::cell::RefCell::new(Vec::new());
        let traced = |pk: &ProvingKey,
                      id: u8,
                      st: &WithdrawStmtBytes,
                      wit: &WithdrawWitBytes|
         -> std::result::Result<WithdrawBytes, SigmaError> {
            let seed = match by {
                RowProver::Seeded(s) => Some(s),
                RowProver::Traced => None,
                RowProver::Product => return product_prover(pk, id, st, wit),
            };
            let (out, log) =
                prove_withdraw_bytes_traced(pk, id, st, wit, seed, sigma_value, cp_on_nf)?;
            *draws.borrow_mut() = log;
            Ok(out)
        };
        let out = prove(keys, id, &st, &wit, &traced)?;
        Ok(WithdrawRow {
            circuit_id: id,
            statement: st,
            out,
            draws: draws.into_inner(),
        })
    }

    impl ZetherPoolSpend {
        /// [`ZetherPoolSpend::withdraw`] with the seal's draws from `rng` and the proof at a seed drawn from it
        /// (`state.json`'s histories, zether-pool L3 Task 20). With `foreign_memo`, an in-pool transfer's creator memo
        /// is sealed under the creator memo key of that `fvk` in place of this handle's (valid lengths; it does not open
        /// under the spender's key: fix round 7, R7-3), before its hash enters the statement.
        pub fn vectors_withdraw(
            &self,
            keys: &PoolKeys,
            args: &WithdrawArgs<'_>,
            shown: Option<&TransferShown>,
            rng: &mut impl rand_core::RngCore,
            foreign_memo: Option<&Word>,
        ) -> Result<Withdrawal> {
            let mut seed = [0u8; 32];
            rng.try_fill_bytes(&mut seed).map_err(|_| Error::Rng)?;
            let seeded =
                move |pk: &ProvingKey, id: u8, st: &WithdrawStmtBytes, wit: &WithdrawWitBytes| {
                    prove_withdraw_bytes_traced(pk, id, st, wit, Some(seed), None, None)
                        .map(|o| o.0)
                };
            let memo = |s: &mut SealedDelivery, a_k: &Word| -> Result<()> {
                if let Some(fvk) = foreign_memo {
                    s.delivery.creator_memo = super::super::delivery::vectors_creator_memo_seal(
                        fvk,
                        &self.chain_uid,
                        &self.token,
                        &s.leaf,
                        a_k,
                        true,
                    )?;
                }
                Ok(())
            };
            self.withdraw_with(keys, args, shown, rng, &seeded, &memo)
        }
    }
}
#[cfg(feature = "vectors")]
pub use vectors::{vectors_withdraw_row, DrawBytes, RowProver, WithdrawRow};
