// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The withdraws, proved (pqz-pool L3 Task 14; PQP-0026, PQP-0027, PQP-0028; the change: PQP-0032, PQP-0033; the terms
//! confirmed: PQP-0114): the public withdraw ([`PqzPoolSpend::prove_withdraw`]), step A
//! ([`PqzPoolSpend::prove_withdraw_step_a`]), the merged hidden withdraw ([`PqzPoolSpend::prove_withdraw_hidden`]) and step B
//! ([`PqzPoolSpend::prove_withdraw_step_b`]). None is signed: the proof is the whole authority, so each call refuses before it.
//!
//! ```text
//! note      opened from the seed and its deposit's words, from its delivery record, or from a kept entry; never a caller's:
//!           used only once the leaf rebuilt from it is leaves[leafIndex], below the tree's leaf count, and on a token with
//!           openings a received one only once its line's step-1 credit passes the payee's check again ([`super::sink`])
//! nf        LINEAGE C_10(ρ, nk; π + idx), CREATOR H_2(ρ; π + idx)
//! salt      fresh for every build (`prove::fresh_salt`); a step B's is its record's
//! change    v′ = v − w − fee − feeB − feeL. Kept: owner a, ρ′ the own-change line's, β′ 0; of a β = 1 note ρ′ = H_8(ρ), β′ 1.
//!           Passed (CREATOR, a β = 0 note only): owner the request's a_k, ρ′ = H_8(ρ; π + salt), β′ 1, sealed to the request
//! vMemo     CREATOR: v′'s halves with C_9(ρ′, nf; π + salt)'s first two words added
//! cw, wMemo step A: H_4(w, ρ_w), and w XOR the pad line's 8 bytes
//! ```
//!
//! **One record fixes one amount** (PQP-0064, ruling of 2026-12-22). A step B's keys and salt give one `(r, e1, e2)`, and two
//! amounts under it publish their difference. So [`CheckedStepA`], which holds the salt and the amount together, is made by one
//! check, the amount against the record's `cw` under this seed's `ρ_w`, and the payout takes nothing else: on a mismatch
//! nothing is derived for the payout, encrypted, sealed or proved. It needs no memory of an earlier call.
//!
//! **What was confirmed.** A pass takes the payee's five terms, the change value and the lines the user was shown; the payee and
//! the lines are compared with the request and the token's words before any key use, the change value as soon as the note's
//! value is known (a public deposit's before any key use; else the note must be opened first), before anything is derived for
//! the spend. A difference is `Argument`, no proof. The prover reads neither β under `LINEAGE` nor a kept change's `ρ′` of a
//! β = 1 note: both are held here.
//!
//! **Destinations are the token's to refuse.** A recipient or a fee recipient it never pays (zero, a reserved UA, the token itself)
//! gives a proof the token reverts: the note stays unspent, the proof is lost.
//!
//! **With the payer's second auditor C** (SAU-0026, SAU-0033): the same three builds with C's copy of the payout. Step A names C and the
//! payment's reference in its `ctx` alone, under the pool's own id; the merged withdraw and step B have relations of their own. The
//! statement is over the entry's own struct; the answer's `op` is the twin's, C's words beside it in `second`, as the entry takes them.
//!
//! No answer holds a secret; a failed proof answers nothing. PQZ ≠ Zether. UNAUDITED.
use super::delivery::{Note as Sealed, PqzPoolDeliveryAt, POOL_NO_DEPOSIT};
use super::derive::{
    amount_commitment, link_commitment, note_leaf, nullifier, precommitment, q_of, rho_next,
    salt_words, value_memo, Derived, Elem, Line, MemoId, Spent as SpentId,
};
use super::kept::{entry_form, POOL_ENTRY_HEAD_UNKNOWN};
use super::keys::elem;
use super::prove::{fresh_salt, not_a_party, Payout, PayoutOp, PqzPoolPayoutKeys};
use super::request::{
    agreed, instance, key_on_record, PqzPoolKeyRecord, PqzPoolPayout, PqzPoolToken,
};
use super::sink::{line_words, PqzPoolLineWords};
use super::slot::Leased;
use super::tree::{pool_dom, root_known, sink_key, TreePath, Trees};
use super::typed::{digest_elem, payee_terms, PqzPoolDomain};
use super::wire::PqzPoolRequest;
use super::PqzPoolSpend;
use crate::facade::pqz::{PqzHolderKey, SinkCredit};
use crate::facade::pqz_pack::pack;
use crate::wallet::entries::abi_encode;
use crate::wallet::{
    encode_atom, pool_digest, pqz_pool_typed_data, to_hex, Error, PqzPoolPayee, Result,
};
use pqz_ffi::pool::hash::{PoolMatrix, PoolSet};
use pqz_ffi::stmt::pool::{
    op_tag, Amount, Body, Flags, Header, NoteOut, PoolName, PoolStmt, SecondCopy, Withdraw,
    WithdrawHidden, OP_POOL_NOTE_OUT_AUD2, OP_POOL_NOTE_OUT_TAX, OP_POOL_NOTE_OUT_TAX_AUD2,
    OP_POOL_WITHDRAW_HIDDEN_AUD2, PQZH_POOL_AUD2_ID_MDS, PQZH_POOL_AUD2_ID_P2,
    PQZH_POOL_TAX_AUD2_ID_MDS, PQZH_POOL_TAX_AUD2_ID_P2, PQZH_POOL_TAX_ID_MDS, PQZH_POOL_TAX_ID_P2,
};
use pqz_ffi::stmt::u64_word;
use serde_json::{json, Value};
use zeroize::Zeroizing;

type Word = [u8; 32];
const ZERO: Elem = [0; 8];

/// The words of the token that choose a withdraw's relation and shape its statement, as the caller read them.
///
/// Each is money or a refusal: a wrong `creator` or a wrong `poolPsid` / `hashMatrix` pair ([`PqzPoolToken`]) rebuilds another
/// leaf, so the call refuses; a wrong `association`, `auditor_link`, `auditor` or `withdraw_form` gives a proof the token
/// refuses, the note unspent and the gas lost; a wrong `opening` a payout without the openings the token asks. After a step A
/// has landed the same words shape its step B, which can be built again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqzPoolRules {
    /// `ragequitMode` is `CREATOR`, else `LINEAGE`
    pub creator: bool,
    /// `associationMode` is not `ALL`
    pub association: bool,
    pub auditor_link: bool,
    /// `poolWithdrawForm()`: 1 merged, 2 two steps
    pub withdraw_form: u8,
    /// `auditorMode` is not `NONE`: a hidden payout carries the auditor's copy
    pub auditor: bool,
    /// The token carries openings (`pqzOpening`).
    pub opening: bool,
    /// The scope of the PQZ keys the token reads: 1 `registry`, 2 `offchain-shared`, 3 `offchain-token`
    pub key_scope: u8,
    /// The caller's statement that these reads, the token's hash instance, the roots, the leaf count and the records given met
    /// the decryption-read rule (ARCH-POS-0015). Without it: `Argument`, before any key.
    pub reads_agreed: bool,
}

/// Where the opening of the note spent comes from: never the opening itself.
pub enum PqzPoolOpening<'a> {
    /// This UA's public deposit for itself: the deposit record's words.
    PublicDeposit {
        deposit_no: u32,
        salt: [u8; 16],
        denomination: u64,
    },
    /// This UA's completed hidden deposit for itself: its amount from the step-1 credit, by re-encryption with the depositor's
    /// PQZ key (`credit` as [`super::PqzPoolCompleteArgs`]'s).
    HiddenDeposit {
        deposit_no: u32,
        key: PqzHolderKey<'a>,
        credit: &'a Value,
    },
    /// A received note: its delivery record.
    Delivered(&'a PqzPoolDeliveryAt),
    /// A kept entry: a change's from its line's head, a received note's kept or imported opening.
    Kept(&'a str),
}

impl PqzPoolOpening<'_> {
    /// The source's public checks for the leaf `leaf` of the pool `d`, no key used: an own hidden deposit's parsed step-1
    /// credit.
    pub(super) fn check(&self, d: &PqzPoolDomain, leaf: &Elem) -> Result<Option<SinkCredit>> {
        match self {
            PqzPoolOpening::PublicDeposit { .. } => Ok(None),
            PqzPoolOpening::HiddenDeposit { key, credit, .. } => {
                let s = key.sink_credit(credit)?;
                if (s.chain_id, s.chain_uid, s.token) != (d.chain_id, d.chain_uid, d.contract) {
                    return Err(Error::Argument);
                }
                Ok(Some(s))
            }
            PqzPoolOpening::Delivered(a) => {
                let of_leaf = a.deposit_no != POOL_NO_DEPOSIT || a.leaf == Some(*leaf);
                if (a.chain_uid, a.token) != (d.chain_uid, d.contract) || !of_leaf {
                    return Err(Error::Argument);
                }
                Ok(None)
            }
            PqzPoolOpening::Kept(s) => entry_form(s).map(|_| None),
        }
    }

    /// One wallet store: an own hidden deposit's PQZ key is the handle's, before any key use.
    pub(super) fn one_wallet(&self, h: &PqzPoolSpend) -> Result<()> {
        match self {
            PqzPoolOpening::HiddenDeposit { key, .. } => h.0.one_wallet(Some(key.store_id())),
            _ => Ok(()),
        }
    }
}

/// The note spent, by its public position.
pub struct PqzPoolNoteSpent<'a> {
    /// `leaves[leafIndex]` and its path at the head.
    pub path: &'a TreePath,
    /// `poolRoots()`
    pub roots: &'a [Elem],
    /// `poolNextIndex` of the same read.
    pub leaf_count: u64,
    pub opening: PqzPoolOpening<'a>,
    /// A received note's on a token with openings.
    pub line: Option<PqzPoolLineWords<'a>>,
    /// With an association mode: the path of the note's label and the association roots.
    pub association: Option<(&'a TreePath, &'a [Elem])>,
}

/// Who sends the transaction and what it is paid, every withdraw's own fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqzPoolSender {
    /// zero: anyone
    pub relayer: [u8; 20],
    pub fee_recipient: [u8; 32],
    pub valid_until_block: u64,
}

/// One statement a wallet shows before a pass (PQP-0114).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqzPoolPassLine {
    /// The pass publishes a delivery.
    PublishesDelivery,
    /// The payee learns the line's deposit number and its step-1 amount through the sealed `seedLeg`.
    LearnsDeposit,
}

/// The lines of a pass: `opening` the token's, `hidden_line` whether the line's deposit was hidden (its record's `source` 1).
pub fn pass_lines(opening: bool, hidden_line: bool) -> Vec<PqzPoolPassLine> {
    let mut l = vec![PqzPoolPassLine::PublishesDelivery];
    if opening && hidden_line {
        l.push(PqzPoolPassLine::LearnsDeposit);
    }
    l
}

/// What the user was shown of a pass. `Debug` names the type alone: `change` is a hidden amount.
#[derive(Clone, PartialEq, Eq)]
pub struct PqzPoolPassShown {
    pub payee: PqzPoolPayee,
    /// The change value the payee receives.
    pub change: u64,
    /// [`pass_lines`] of it.
    pub lines: Vec<PqzPoolPassLine>,
}

impl core::fmt::Debug for PqzPoolPassShown {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PqzPoolPassShown")
    }
}

/// The change passed to another owner (`CREATOR`, a note not passed before).
pub struct PqzPoolPass<'a> {
    pub request: &'a PqzPoolRequest,
    /// The `source` of the line's deposit record is 1.
    pub hidden_line: bool,
    pub shown: &'a PqzPoolPassShown,
}

/// What every spend of a note takes.
pub struct PqzPoolSpendArgs<'a> {
    pub token: &'a PqzPoolToken,
    pub domain: &'a PqzPoolDomain,
    pub rules: PqzPoolRules,
    pub note: PqzPoolNoteSpent<'a>,
    pub sender: PqzPoolSender,
    /// Paid by this transaction; with the link, by the link's.
    pub fee: u64,
    /// The link transaction's fee, 0 without the link.
    pub fee_l: u64,
    /// `None`: the change stays this UA's.
    pub pass: Option<PqzPoolPass<'a>>,
}

/// Whom a hidden payout pays, by its payment request: the bundle's key and opening key, checked as the payer's
/// ([`PqzPoolRequest::payer_check`]).
pub struct PqzPoolPayTo<'a> {
    pub request: &'a PqzPoolRequest,
    /// The key the caller already holds from the pages for the bundle's `(ua, version)`.
    pub held: Option<&'a [u8]>,
}

/// A reader's PQZ key and, on an opening token, its opening key, with its current registry record at the token's scope, which
/// both are held to.
#[derive(Clone, Copy, Debug)]
pub struct PqzPoolReaderKey<'a> {
    pub ua: [u8; 32],
    pub key: &'a [u8],
    pub open_kem: Option<&'a [u8]>,
    pub record: &'a PqzPoolKeyRecord,
}

/// The payer's second auditor C of a payout (SAU-0002): its key with its record, as the auditor's, and `metaPayId` of the payment's
/// reference, 0 for none.
#[derive(Clone, Copy, Debug)]
pub struct PqzPoolSecondAuditor<'a> {
    pub key: PqzPoolReaderKey<'a>,
    pub pay_id: [u8; 32],
}

/// Whom a landed step A names and its reference, beside its record in the page `poolSecondAuditorSpends` (SAU-0038).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqzPoolStepASecond {
    pub ua: [u8; 32],
    /// 0: none was given.
    pub pay_id: [u8; 32],
}

/// A step B's recipient: its request, or, where that is stale (the recipient rotated) or gone (a restored wallet), its current
/// key record from the pages.
pub enum PqzPoolStepBTo<'a> {
    Request(PqzPoolPayTo<'a>),
    Registered(PqzPoolReaderKey<'a>),
}

/// A step-A record as read, with its nullifier record's salt.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PqzPoolStepARecord {
    pub nullifier: Elem,
    pub salt: [u8; 16],
    pub cw: Elem,
    pub w_memo: [u8; 8],
    pub recipient: [u8; 32],
}

name_alone!(PqzPoolStepARecord);

/// A step B to build.
pub struct PqzPoolStepBArgs<'a> {
    pub token: &'a PqzPoolToken,
    pub domain: &'a PqzPoolDomain,
    pub rules: PqzPoolRules,
    pub record: &'a PqzPoolStepARecord,
    /// The amount the wallet holds; `None`: read from the record's `wMemo`. Either is held to the record's `cw`.
    pub amount: Option<u64>,
    pub to: PqzPoolStepBTo<'a>,
    /// The auditor of the record's epoch, exactly when `rules.auditor`.
    pub auditor: Option<PqzPoolReaderKey<'a>>,
    pub sender: PqzPoolSender,
}

/// A hidden payout as the entry takes it (`PqzPoolOutput`): each ciphertext part in the token's stored form, `v_auditor` empty
/// without the copy, the openings empty on a token without them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqzPoolOutput {
    pub u: Vec<u8>,
    pub v_recipient: Vec<u8>,
    pub v_auditor: Vec<u8>,
    /// `{mlkemCt, x25519Eph, sealedSeed}`
    pub opening_to: Value,
    pub opening_auditor: Value,
}

/// A withdraw, proved. Public outputs only.
///
/// **Rebuilt from the seed and chain state once it landed:** the change's opening and, after a step A, all its step B needs.
/// **Only the caller can keep:** the payee's and the recipient's requests. Until it lands every build is another, with another
/// salt; at most one of them lands.
#[derive(Clone, PartialEq, Eq)]
pub struct PqzPoolWithdrawBuilt {
    /// The entry's struct by its named fields: `PqzPoolWithdraw`, `PqzPoolWithdrawStepA`, `PqzPoolWithdrawHidden` or
    /// `PqzPoolWithdrawStepB`.
    pub op: Value,
    pub stmt: Vec<u8>,
    pub proof: Vec<u8>,
    /// A hidden payout's ciphertext and openings; `None` for the public withdraw and step A.
    pub out: Option<PqzPoolOutput>,
    /// Of a payout with the second auditor, the entry's `a` by its named fields.
    pub second: Option<Value>,
}

name_alone!(PqzPoolWithdrawBuilt);

/// A note opened (secret).
pub(super) struct Note {
    pub(super) v: u64,
    pub(super) beta: bool,
    pub(super) rho: Zeroizing<Elem>,
    pub(super) deposit_no: u32,
    /// a deposit's own note, not a change on its line
    pub(super) by_deposit: bool,
    pub(super) seed_leg: Zeroizing<Word>,
    /// its address: `a_0`, or `a_k` of payment KEM `version`
    pub(super) version: u64,
    pub(super) k: u32,
    /// another owner's address: a creator's head of a passed note, which only its depositor's ragequit takes
    pub(super) other: Option<Elem>,
}

/// The keys the relation proves (secret).
pub(super) struct Keys {
    pub(super) ask: Zeroizing<Elem>,
    pub(super) nk: Zeroizing<Elem>,
    pub(super) d_k: Zeroizing<Elem>,
    pub(super) a: Elem,
}

/// One spend's change and what is derived for it (`ρ`, `ρ′` secret).
struct Spend {
    note: Note,
    keys: Keys,
    nf: Elem,
    salt: [u8; 16],
    change_v: u64,
    beta2: bool,
    /// a passed change's owner
    a2: Option<Elem>,
    rho2: Zeroizing<Elem>,
    change_leaf: Elem,
}

/// A hash instance and its pool.
#[derive(Clone, Copy)]
pub(super) struct Hash {
    pub(super) set: PoolSet,
    pub(super) m: PoolMatrix,
    pub(super) pi: [u64; 6],
}

impl Hash {
    pub(super) fn of(t: &PqzPoolToken) -> Result<Hash> {
        let (set, m) = instance(t)?;
        let pi = pool_dom(q_of(set), &t.chain_uid, &t.token);
        Ok(Hash { set, m, pi })
    }

    pub(super) fn leaf(
        &self,
        v: u64,
        beta: bool,
        label: &Elem,
        a: &Elem,
        rho: &Elem,
    ) -> Result<Elem> {
        let p = Zeroizing::new(precommitment(self.set, self.m, &self.pi, a, rho)?);
        note_leaf(self.set, self.m, &self.pi, v, beta, label, &p)
    }

    /// The change of `note` at leaf `idx` after `spent` left it, passed to `a2` or kept (module doc); `free` gives an own
    /// change's `ρ′` under the nullifier.
    #[allow(clippy::too_many_arguments)]
    fn spend(
        &self,
        creator: bool,
        idx: u32,
        label: &Elem,
        note: Note,
        keys: Keys,
        salt: [u8; 16],
        spent: u64,
        a2: Option<Elem>,
        free: impl FnOnce(&Elem) -> Result<Zeroizing<Elem>>,
    ) -> Result<Spend> {
        // `LINEAGE`'s relation has β the constant 0 and reads neither; a note is passed once (PQP-0033)
        if (note.beta && !creator) || (a2.is_some() && (!creator || note.beta)) {
            return Err(Error::Argument);
        }
        let change_v = note.v.checked_sub(spent).ok_or(Error::Argument)?;
        let nk = (!creator).then_some(&*keys.nk);
        let nf = nullifier(self.set, self.m, &self.pi, idx, &note.rho, nk)?;
        let beta2 = note.beta || a2.is_some();
        let rho2 = if beta2 {
            let s = a2.map(|_| salt_words(self.set, &salt));
            rho_next(self.set, self.m, &self.pi, &note.rho, s)?
        } else {
            free(&nf)?
        };
        let owner = a2.unwrap_or(keys.a);
        let change_leaf = self.leaf(change_v, beta2, label, &owner, &rho2)?;
        Ok(Spend {
            note,
            keys,
            nf,
            salt,
            change_v,
            beta2,
            a2,
            rho2,
            change_leaf,
        })
    }

    /// `CREATOR`'s memo and salt words, `None` under `LINEAGE`.
    fn memo(&self, creator: bool, s: &Spend) -> Result<Option<([u64; 2], [u64; 2])>> {
        if !creator {
            return Ok(None);
        }
        let salt = salt_words(self.set, &s.salt);
        let v = value_memo(self.set, self.m, &self.pi, salt, &s.rho2, &s.nf, s.change_v)?;
        Ok(Some((v, salt)))
    }
}

/// A step-A record whose amount was checked: the salt and the amount one `cw` fixes. Made by [`Leased::checked_step_a`] alone.
pub(crate) struct CheckedStepA {
    salt: [u8; 16],
    amount: u64,
}

impl CheckedStepA {
    /// `Argument` for the zero salt: a record that is not there, no build writes it.
    pub(super) fn of(salt: [u8; 16], amount: u64) -> Result<CheckedStepA> {
        if salt == [0; 16] {
            return Err(Error::Argument);
        }
        Ok(CheckedStepA { salt, amount })
    }
    pub(super) fn salt(&self) -> [u8; 16] {
        self.salt
    }
    pub(super) fn amount(&self) -> u64 {
        self.amount
    }
}

pub(super) fn spent_id(t: &PqzPoolToken, nf: &Elem, salt: [u8; 16]) -> SpentId {
    SpentId {
        chain_uid: t.chain_uid,
        token: t.token,
        nf: *nf,
        salt,
    }
}

impl Leased<'_> {
    pub(super) fn el(&self, set: PoolSet, line: &Line) -> Result<Zeroizing<Elem>> {
        elem(self.derive(set, line)?)
    }

    /// `wMemo` of `w`, and `w` of a `wMemo`: XOR with the pad line's 8 bytes (PQP-0028), its own inverse.
    pub(super) fn w_memo(&self, set: PoolSet, id: &SpentId, w: [u8; 8]) -> Result<[u8; 8]> {
        let Derived::Bytes(pad) = self.derive(set, &Line::WMemoPad(id.clone()))? else {
            return Err(Error::Argument);
        };
        let pad: &[u8; 8] = pad[..].try_into().map_err(|_| Error::Argument)?;
        Ok(core::array::from_fn(|i| w[i] ^ pad[i]))
    }

    /// The record `r` once its amount (`amount`, else its `wMemo`'s) is the one its `cw` commits to under this seed's `ρ_w`, and
    /// that `ρ_w`: the one maker of a [`CheckedStepA`] (module doc). `Argument` otherwise, nothing else derived.
    pub(super) fn checked_step_a(
        &self,
        h: &Hash,
        t: &PqzPoolToken,
        r: &PqzPoolStepARecord,
        amount: Option<u64>,
    ) -> Result<(CheckedStepA, Zeroizing<Elem>)> {
        let id = spent_id(t, &r.nullifier, r.salt);
        let amount = match amount {
            Some(w) => w,
            None => u64::from_be_bytes(self.w_memo(h.set, &id, r.w_memo)?),
        };
        let rho_w = self.el(h.set, &Line::RhoW(id))?;
        if amount_commitment(h.set, h.m, &h.pi, amount, &rho_w)? != r.cw {
            return Err(Error::Argument);
        }
        Ok((CheckedStepA::of(r.salt, amount)?, rho_w))
    }

    /// The note at leaf `index` from its source `opening`, not yet held to the leaf.
    pub(super) fn note(
        &self,
        h: &Hash,
        t: &PqzPoolToken,
        opening: &PqzPoolOpening<'_>,
        index: u32,
        credit: Option<&SinkCredit>,
    ) -> Result<Note> {
        let own = |v, rho, deposit_no| Note {
            v,
            beta: false,
            rho,
            deposit_no,
            by_deposit: true,
            seed_leg: Zeroizing::new([0; 32]),
            version: 0,
            k: 0,
            other: None,
        };
        Ok(match opening {
            PqzPoolOpening::PublicDeposit {
                deposit_no,
                salt,
                denomination,
            } => own(
                *denomination,
                self.deposit_rho(h.set, t, *salt)?,
                *deposit_no,
            ),
            PqzPoolOpening::HiddenDeposit {
                deposit_no, key, ..
            } => {
                let s = credit.ok_or(Error::Argument)?;
                let leg = key.sink_leg(s, &sink_key(h.set, &t.chain_uid)?, self)?;
                own(leg.amount, self.deposit_rho(h.set, t, s.salt)?, *deposit_no)
            }
            PqzPoolOpening::Delivered(d) => {
                let o = self.open_note(d)?;
                // a pass's record carries the sentinel: the label's number is the sealed one
                let no = if d.deposit_no == POOL_NO_DEPOSIT {
                    o.deposit_no
                } else {
                    d.deposit_no
                };
                Note {
                    v: o.v,
                    beta: o.beta,
                    rho: o.rho,
                    deposit_no: u32::try_from(no).map_err(|_| Error::Argument)?,
                    by_deposit: d.deposit_no != POOL_NO_DEPOSIT,
                    seed_leg: o.seed_leg,
                    version: d.kem_version,
                    k: o.k,
                    other: None,
                }
            }
            PqzPoolOpening::Kept(s) => {
                let e = self.entry_open(t, s)?;
                if e.mark == POOL_ENTRY_HEAD_UNKNOWN || e.leaf_index != index {
                    return Err(Error::Argument);
                }
                Note {
                    other: e.owner().copied(),
                    v: e.v,
                    beta: e.beta,
                    rho: e.rho,
                    deposit_no: u32::try_from(e.deposit_no).map_err(|_| Error::Argument)?,
                    by_deposit: e.by_deposit,
                    seed_leg: e.seed_leg,
                    version: e.version,
                    k: e.k,
                }
            }
        })
    }

    pub(super) fn spend_keys(&self, h: &Hash, version: u64, k: u32) -> Result<Keys> {
        let d = if k == 0 {
            Line::D0
        } else {
            Line::Dk { version, k }
        };
        Ok(Keys {
            ask: self.el(h.set, &Line::Ask)?,
            nk: self.el(h.set, &Line::Nk)?,
            d_k: self.el(h.set, &d)?,
            a: self.address(h.set, h.m, version, k)?,
        })
    }
}

/// What a spend does with its proof. A command of one call proves what it builds. A payment that is confirmed before any proof
/// (the taxed payout's) prepares the spend, then proves it once the same inputs rebuild the struct prepared, its salt and
/// delivery taken from there: `PolicyRefused` for any difference.
#[derive(Clone, Copy)]
pub(super) enum Stage<'a> {
    Once,
    Prepare,
    Prove(&'a Value),
}

/// A spend with what its owner is shown of the note.
pub(super) struct Spending {
    /// No proof when it was only prepared.
    pub(super) built: PqzPoolWithdrawBuilt,
    pub(super) value: u64,
    pub(super) change: u64,
    pub(super) deposit_no: u32,
    /// `CREATOR`: another party made this note or one before it on its line, so it may know `ρ` and recognize the spend
    /// (PPX-0050); an origin the note does not tell counts as another's.
    pub(super) creator_knows: bool,
}

/// How a spend pays.
pub(super) enum Pay<'a> {
    Public(u64),
    StepA {
        amount: u64,
        fee_b: u64,
        second: Option<PqzPoolStepASecond>,
    },
    /// `pay_id` is a second auditor's payment's alone.
    Hidden {
        amount: u64,
        keys: &'a PqzPoolPayoutKeys,
        pay_id: Word,
    },
}

impl Pay<'_> {
    fn name(&self) -> PoolName {
        match self {
            Pay::Public(_) => PoolName::Withdraw,
            Pay::StepA { .. } => PoolName::WithdrawCommit,
            Pay::Hidden { keys, .. } if keys.second().is_some() => PoolName::WithdrawHiddenAud2,
            Pay::Hidden { .. } => PoolName::WithdrawHidden,
        }
    }
    /// What leaves the note beside `fee` and `feeL`.
    fn amounts(&self) -> [u64; 2] {
        match self {
            Pay::Public(w) | Pay::Hidden { amount: w, .. } => [*w, 0],
            Pay::StepA { amount, fee_b, .. } => [*amount, *fee_b],
        }
    }
}

pub(super) fn lanes<const N: usize>(b: &[u8]) -> Result<[u64; N]> {
    coeffs(b).try_into().map_err(|_| Error::Argument)
}
pub(super) fn coeffs(b: &[u8]) -> Vec<u64> {
    b.as_chunks::<8>()
        .0
        .iter()
        .map(|w| u64::from_be_bytes(*w))
        .collect()
}

/// `openingsHash` of an opening token's payout: its openings' hash, the recipient's, the auditor's and, of a payout with one, the second
/// auditor's (SAU-0033).
pub(super) fn openings_hash(openings: &[&Value]) -> Result<Word> {
    let b = abi_encode(&vec!["PqzOpening"; openings.len()], openings)?;
    Ok(crate::keccak256(&b))
}

/// `{mlkemCt, x25519Eph, sealedSeed}` of an opening's bytes; the empty form without one.
pub(crate) fn opening_fields(o: Option<&[u8]>) -> Result<Value> {
    let (ct, eph, sealed) = match o {
        None => (&[][..], &[0; 32][..], &[][..]),
        Some(o) => {
            let (ct, rest) = o.split_at_checked(1_568).ok_or(Error::InternalFault)?;
            let (eph, sealed) = rest.split_at_checked(32).ok_or(Error::InternalFault)?;
            (ct, eph, sealed)
        }
    };
    Ok(json!({"mlkemCt": to_hex(ct), "x25519Eph": to_hex(eph), "sealedSeed": to_hex(sealed)}))
}

impl PqzPoolOutput {
    /// The payout `p` as the entry's fields, and `openingsHash`: its openings' hash on an opening token, else zero.
    pub(super) fn of(p: &Payout) -> Result<(PqzPoolOutput, Word)> {
        let part = |b: &[u8]| pack(b).ok_or(Error::InternalFault);
        let (to, aud) = (p.opening_to.as_deref(), p.opening_auditor.as_deref());
        let out = PqzPoolOutput {
            u: part(&p.enc.u[..])?,
            v_recipient: part(p.enc.vs.first().ok_or(Error::InternalFault)?)?,
            v_auditor: match p.auditor_at {
                None => vec![],
                Some(i) => part(p.enc.vs.get(i).ok_or(Error::InternalFault)?)?,
            },
            opening_to: opening_fields(to)?,
            opening_auditor: opening_fields(aud)?,
        };
        let hash = match to {
            None => [0; 32],
            Some(_) => {
                let second = p.opening_second.as_deref();
                let second = second.map(|o| opening_fields(Some(o))).transpose()?;
                let two = [&out.opening_to, &out.opening_auditor];
                let all: Vec<&Value> = two.into_iter().chain(&second).collect();
                openings_hash(&all)?
            }
        };
        Ok((out, hash))
    }
}

/// The statement's header for `op` under the struct `name`: `ctx` its `hashStruct`.
pub(super) fn header(
    t: &PqzPoolToken,
    chain_id: Word,
    tag: (PoolName, Flags),
    name: &str,
    op: &Value,
) -> Result<Header> {
    // the struct's hash takes no domain, so the chain id named here does not enter it
    let td = pqz_pool_typed_data(name, &t.token, 0, &t.chain_uid, op)?;
    Ok(Header {
        op_tag: op_tag(tag.0, tag.1),
        psid: payout_psid(t, tag.0.op()),
        chain_id,
        token: t.token,
        chain_uid: t.chain_uid,
        ctx: td.struct_hash()?,
    })
}

/// The proof system of the pool's op `op` on this token: the pool's, but for the taxed payout and those with a second auditor, which have their own
/// (PPX-0011, SAU-0025), of the token's matrix.
pub(super) fn payout_psid(t: &PqzPoolToken, op: u8) -> Word {
    let [mds, p2] = match op {
        OP_POOL_NOTE_OUT_TAX => [PQZH_POOL_TAX_ID_MDS, PQZH_POOL_TAX_ID_P2],
        OP_POOL_NOTE_OUT_AUD2 | OP_POOL_WITHDRAW_HIDDEN_AUD2 => {
            [PQZH_POOL_AUD2_ID_MDS, PQZH_POOL_AUD2_ID_P2]
        }
        OP_POOL_NOTE_OUT_TAX_AUD2 => [PQZH_POOL_TAX_AUD2_ID_MDS, PQZH_POOL_TAX_AUD2_ID_P2],
        _ => [t.pool_psid; 2],
    };
    match t.matrix {
        PoolMatrix::Mds => mds,
        PoolMatrix::P2 => p2,
    }
}

/// What a spend's struct holds beside the note's own values; the hidden payout's keys and ciphertext too.
struct Terms<'a> {
    t: &'a PqzPoolToken,
    chain_id: Word,
    rules: PqzPoolRules,
    sender: PqzPoolSender,
    fee: u64,
    recipient: Word,
    root: Elem,
    asp_root: Option<Elem>,
    /// `(linkCommit, feeL)`
    link: Option<(Elem, u64)>,
    delivery: Value,
}

/// The amount as the statement and the struct hold it.
enum Paid<'a> {
    Public(u64),
    StepA {
        cw: Elem,
        w_memo: [u8; 8],
        fee_b: u64,
        second: Option<PqzPoolStepASecond>,
    },
    Hidden {
        key_version: u64,
        ct: PaidCt<'a>,
        openings_hash: Word,
        second: Option<PaidSecond>,
    },
}

/// The second auditor's words of a hidden payout, which its struct names.
#[derive(Clone, Copy)]
struct PaidSecond {
    ua: Word,
    version: u64,
    pay_id: Word,
}

/// A hidden payout's keys and ciphertext as a statement holds them, 64-bit lanes; the auditor's two both or neither, the second
/// auditor's too.
pub(super) struct PaidCt<'a> {
    pub(super) pk_r: &'a [u8],
    pub(super) pk_a: Option<&'a [u8]>,
    pub(super) u: &'a [u8],
    pub(super) v_r: &'a [u8],
    pub(super) v_a: Option<&'a [u8]>,
    /// `(pk_c, v_c)`
    pub(super) second: Option<(&'a [u8], &'a [u8])>,
}

/// The struct a payout with the second auditor is proved over: its twin's `op` with C's words.
pub(super) fn with_words<const N: usize>(op: &Value, words: [(&str, Value); N]) -> Value {
    let mut op = op.clone();
    for (k, v) in words {
        op[k] = v;
    }
    op
}

impl Terms<'_> {
    /// `(the struct, the statement)` of the spend `s` paying `paid`; the struct is the twin's where a second auditor is named.
    fn build(&self, h: &Hash, s: &Spend, paid: &Paid<'_>) -> Result<(Value, Vec<u8>)> {
        let t = self.t;
        let memo = h.memo(self.rules.creator, s)?;
        let v_memo = memo.map_or(ZERO, |(v, _)| [v[0], v[1], 0, 0, 0, 0, 0, 0]);
        let mut op = json!({"chainUid": to_hex(&t.chain_uid), "token": to_hex(&t.token), "root": pool_digest(&self.root),
            "nullifier": pool_digest(&s.nf), "changeLeaf": pool_digest(&s.change_leaf), "vMemo": pool_digest(&v_memo),
            "salt": to_hex(&s.salt), "recipient": to_hex(&self.recipient), "relayer": to_hex(&self.sender.relayer),
            "fee": self.fee, "feeRecipient": to_hex(&self.sender.fee_recipient), "delivery": self.delivery,
            "validUntilBlock": self.sender.valid_until_block});
        if !matches!(paid, Paid::Hidden { .. }) {
            let (lc, fee_l) = self.link.unwrap_or((ZERO, 0));
            op["aspRoot"] = pool_digest(&self.asp_root.unwrap_or(ZERO));
            op["linkCommit"] = pool_digest(&lc);
            op["feeL"] = fee_l.into();
        }
        let (name, out, bound) = match paid {
            Paid::Public(w) => {
                op["amount"] = (*w).into();
                ("PqzPoolWithdraw", None, None)
            }
            Paid::StepA {
                cw,
                w_memo,
                fee_b,
                second,
            } => {
                op["cw"] = pool_digest(cw);
                op["wMemo"] = to_hex(w_memo).into();
                op["feeB"] = (*fee_b).into();
                match second {
                    None => ("PqzPoolWithdrawStepA", None, None),
                    Some(c) => {
                        let words = [
                            ("secondAuditorUA", to_hex(&c.ua).into()),
                            ("payId", to_hex(&c.pay_id).into()),
                        ];
                        let bound = with_words(&op, words);
                        ("PqzPoolWithdrawStepASecondAuditor", None, Some(bound))
                    }
                }
            }
            Paid::Hidden {
                key_version,
                ct,
                openings_hash,
                second,
            } => {
                op["recipientKeyVersion"] = (*key_version).into();
                op["openingsHash"] = to_hex(openings_hash).into();
                match second {
                    None => ("PqzPoolWithdrawHidden", Some(ct), None),
                    Some(c) => {
                        let words = [
                            ("secondAuditorUA", to_hex(&c.ua).into()),
                            ("secondAuditorKeyVersion", c.version.into()),
                            ("payId", to_hex(&c.pay_id).into()),
                        ];
                        let bound = with_words(&op, words);
                        ("PqzPoolWithdrawHiddenSecondAuditor", Some(ct), Some(bound))
                    }
                }
            }
        };
        let bound = bound.as_ref().unwrap_or(&op);
        let stmt = withdraw_statement(t, self.chain_id, h, &self.rules, name, bound, out)?;
        Ok((op, stmt))
    }
}

/// A `uint64` field of a struct's message.
pub(super) fn number(m: &Value, name: &str) -> Result<u64> {
    let w = encode_atom("uint64", m.get(name))?;
    let [.., n] = w.as_chunks::<8>().0 else {
        return Err(Error::Argument);
    };
    Ok(u64::from_be_bytes(*n))
}

/// The statement of the withdraw `op`, the struct `name`, under the token's `rules`: every word from the struct and `out`, a hidden
/// payout's keys and ciphertext. The prover's builder and a verifier request's (`verdict`).
pub(super) fn withdraw_statement(
    t: &PqzPoolToken,
    chain_id: Word,
    h: &Hash,
    rules: &PqzPoolRules,
    name: &str,
    op: &Value,
    out: Option<&PaidCt<'_>>,
) -> Result<Vec<u8>> {
    let el = |k: &str| digest_elem(op.get(k).ok_or(Error::Argument)?);
    let memo = if rules.creator {
        let [v0, v1, ..] = el("vMemo")?;
        let salt = *encode_atom("bytes16", op.get("salt"))?
            .first_chunk()
            .ok_or(Error::Argument)?;
        Some(([v0, v1], salt_words(h.set, &salt)))
    } else {
        None
    };
    let mut f = Flags {
        a: rules.association,
        c: rules.creator,
        l: rules.auditor_link,
        u: false,
    };
    let (root, nf, change_leaf) = (el("root")?, el("nullifier")?, el("changeLeaf")?);
    let fee = number(op, "fee")?;
    let (tag, body) = match (name, out) {
        (
            "PqzPoolWithdraw" | "PqzPoolWithdrawStepA" | "PqzPoolWithdrawStepASecondAuditor",
            None,
        ) => {
            let (tag, amount) = if name == "PqzPoolWithdraw" {
                (PoolName::Withdraw, Amount::Public(number(op, "amount")?))
            } else {
                let (cw, fee_b) = (el("cw")?, number(op, "feeB")?);
                (PoolName::WithdrawCommit, Amount::Commit { cw, fee_b })
            };
            let body = Withdraw {
                pi: h.pi,
                root,
                asp_root: f.a.then(|| el("aspRoot")).transpose()?,
                nf,
                change_leaf,
                v_memo_salt: memo,
                amount,
                fee,
                link: f
                    .l
                    .then(|| Ok::<_, Error>((el("linkCommit")?, number(op, "feeL")?)))
                    .transpose()?,
            };
            (tag, Body::Withdraw(body))
        }
        ("PqzPoolWithdrawHidden" | "PqzPoolWithdrawHiddenSecondAuditor", Some(c)) => {
            (f.a, f.l, f.u) = (false, false, c.pk_a.is_some());
            let body = c.hidden(h, root, nf, change_leaf, memo, fee)?;
            match c.copy()? {
                None => (PoolName::WithdrawHidden, Body::WithdrawHidden(body)),
                Some(s) => (
                    PoolName::WithdrawHiddenAud2,
                    Body::WithdrawHiddenAud2(body, s),
                ),
            }
        }
        _ => return Err(Error::Argument),
    };
    let stmt = PoolStmt {
        header: header(t, chain_id, (tag, f), name, op)?,
        body,
    };
    stmt.encode().map_err(|_| Error::Argument)
}

impl PaidCt<'_> {
    /// The second auditor's part of the statement.
    fn copy(&self) -> Result<Option<SecondCopy>> {
        let of = |(pk, v)| {
            Ok(SecondCopy {
                pk_c: coeffs(pk),
                v_c: lanes(v)?,
            })
        };
        self.second.map(of).transpose()
    }

    /// Op 11's and op 20's body of this payout of a step A.
    pub(super) fn note_out(&self, h: &Hash, cw: &Elem) -> Result<NoteOut> {
        Ok(NoteOut {
            pi: h.pi,
            cw: *cw,
            pk_r: coeffs(self.pk_r),
            pk_a: self.pk_a.map(coeffs),
            u: coeffs(self.u),
            v_r: lanes(self.v_r)?,
            v_a: self.v_a.map(lanes).transpose()?,
        })
    }

    /// Op 10's and op 21's body of this merged payout.
    pub(super) fn hidden(
        &self,
        h: &Hash,
        root: Elem,
        nf: Elem,
        change_leaf: Elem,
        v_memo_salt: Option<([u64; 2], [u64; 2])>,
        fee: u64,
    ) -> Result<WithdrawHidden> {
        Ok(WithdrawHidden {
            pi: h.pi,
            root,
            nf,
            change_leaf,
            v_memo_salt,
            fee,
            pk_r: coeffs(self.pk_r),
            pk_a: self.pk_a.map(coeffs),
            u: coeffs(self.u),
            v_r: lanes(self.v_r)?,
            v_a: self.v_a.map(lanes).transpose()?,
        })
    }
}

/// Op 11's statement of the struct `op`, op 20's with a second auditor, `cw` its record's.
pub(super) fn step_b_statement(
    t: &PqzPoolToken,
    chain_id: Word,
    h: &Hash,
    op: &Value,
    cw: &Elem,
    c: &PaidCt<'_>,
) -> Result<Vec<u8>> {
    let f = Flags {
        a: false,
        c: false,
        l: false,
        u: c.pk_a.is_some(),
    };
    let body = c.note_out(h, cw)?;
    let (tag, name, body) = match c.copy()? {
        None => (
            PoolName::NoteOut,
            "PqzPoolWithdrawStepB",
            Body::NoteOut(body),
        ),
        Some(s) => (
            PoolName::NoteOutAud2,
            "PqzPoolWithdrawStepBSecondAuditor",
            Body::NoteOutAud2(body, s),
        ),
    };
    let stmt = PoolStmt {
        header: header(t, chain_id, (tag, f), name, op)?,
        body,
    };
    stmt.encode().map_err(|_| Error::Argument)
}

/// Step B's `(struct, statement)` for the record's `nf` and `cw`.
#[allow(clippy::too_many_arguments)]
fn step_b_build(
    t: &PqzPoolToken,
    chain_id: Word,
    h: &Hash,
    nf: &Elem,
    cw: &Elem,
    sender: &PqzPoolSender,
    paid: &Paid<'_>,
) -> Result<(Value, Vec<u8>)> {
    let Paid::Hidden {
        key_version,
        ct,
        openings_hash,
        second,
    } = paid
    else {
        return Err(Error::InternalFault);
    };
    let op = json!({"chainUid": to_hex(&t.chain_uid), "token": to_hex(&t.token), "nullifier": pool_digest(nf),
        "recipientKeyVersion": key_version, "openingsHash": to_hex(openings_hash), "relayer": to_hex(&sender.relayer),
        "feeRecipient": to_hex(&sender.fee_recipient), "validUntilBlock": sender.valid_until_block});
    let bound = second.map(|c| with_words(&op, [("secondAuditorKeyVersion", c.version.into())]));
    let stmt = step_b_statement(t, chain_id, h, bound.as_ref().unwrap_or(&op), cw, ct)?;
    Ok((op, stmt))
}

/// The witnesses, each built at the prover's call and wiped by its own drop.
#[cfg(not(feature = "pqz-set-n2816-kmax65536"))]
pub(super) mod wit {
    use super::*;
    use pqz_ffi::pool::{d8, ChangeWit, Keys as KeysWit, NoteOutWit, OutWit, Wit, WithdrawWit};
    use pqz_ffi::selftest::digits;

    pub(in super::super) fn out(p: &Payout, amount: u64) -> Result<OutWit> {
        let e2 = |i: usize| -> Option<Vec<i64>> {
            Some(p.enc.e2.get(i)?.iter().map(|x| i64::from(*x)).collect())
        };
        let at = |i: Option<usize>| -> Result<Option<Vec<i64>>> {
            i.map(|i| e2(i).ok_or(Error::InternalFault)).transpose()
        };
        Ok(OutWit {
            digits: digits(amount).map(u64::from),
            r: p.enc.r.iter().map(|x| i64::from(*x)).collect(),
            e1: p.enc.e1.iter().map(|x| i64::from(*x)).collect(),
            e2_r: e2(0).ok_or(Error::InternalFault)?,
            e2_a: at(p.auditor_at)?,
            e2_c: at(p.second_at)?,
        })
    }

    /// Op 9's, op 10's and op 21's.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn spend(
        l: &Leased<'_>,
        name: PoolName,
        stmt: &[u8],
        s: &Spend,
        label: &Elem,
        path: &TreePath,
        asp: Option<&TreePath>,
        rho_l: Option<&Elem>,
        cw: Option<(u64, &Elem)>,
        payout: Option<(&Payout, u64)>,
    ) -> Result<Vec<u8>> {
        let siblings = |p: &TreePath| p.siblings.map(|x| d8(&x));
        let wit = Wit::Withdraw(WithdrawWit {
            keys: KeysWit {
                ask: d8(&s.keys.ask),
                nk: d8(&s.keys.nk),
                d_k: d8(&s.keys.d_k),
            },
            rho: d8(&s.note.rho),
            v: s.note.v,
            beta: s.note.beta.into(),
            label: d8(label),
            idx: path.index,
            path: siblings(path),
            asp: asp.map(|p| (p.index, siblings(p))),
            change_v: s.change_v,
            change: match &s.a2 {
                Some(a2) => ChangeWit::Passed { a2: d8(a2) },
                None => ChangeWit::Kept { rho2: d8(&s.rho2) },
            },
            link: rho_l.map(|r| (s.note.deposit_no, d8(r))),
            cw: cw.map(|(w, r)| (w, d8(r))),
            out: payout.map(|(p, w)| out(p, w)).transpose()?,
        });
        l.prove(name.op(), stmt, &wit)
    }

    /// Op 11's and op 20's.
    pub(super) fn note_out(
        l: &Leased<'_>,
        stmt: &[u8],
        rho_w: &Elem,
        p: &Payout,
        amount: u64,
    ) -> Result<Vec<u8>> {
        let wit = Wit::NoteOut(NoteOutWit {
            rho_w: d8(rho_w),
            out: out(p, amount)?,
        });
        let name = match p.second_at {
            None => PoolName::NoteOut,
            Some(_) => PoolName::NoteOutAud2,
        };
        l.prove(name.op(), stmt, &wit)
    }
}
/// A build without a pool proves nothing (its `instance` refused before).
#[cfg(feature = "pqz-set-n2816-kmax65536")]
mod wit {
    use super::*;
    #[allow(clippy::too_many_arguments)]
    pub(super) fn spend(
        _: &Leased<'_>,
        _: PoolName,
        _: &[u8],
        s: &Spend,
        _: &Elem,
        _: &TreePath,
        _: Option<&TreePath>,
        _: Option<&Elem>,
        _: Option<(u64, &Elem)>,
        _: Option<(&Payout, u64)>,
    ) -> Result<Vec<u8>> {
        let _ = (&s.keys.ask, &s.keys.d_k, &s.a2);
        Err(Error::PqzSetMismatch)
    }
    pub(super) fn note_out(
        _: &Leased<'_>,
        _: &[u8],
        _: &Elem,
        _: &Payout,
        _: u64,
    ) -> Result<Vec<u8>> {
        Err(Error::PqzSetMismatch)
    }
}

/// The readers of a hidden payout, authenticated: the recipient by its request's bundle, the auditor by its registry record.
pub(super) fn readers(
    rules: &PqzPoolRules,
    to: PqzPoolPayoutKeys,
    auditor: Option<&PqzPoolReaderKey<'_>>,
) -> Result<PqzPoolPayoutKeys> {
    if auditor.is_some() != rules.auditor {
        return Err(Error::Argument);
    }
    let a = auditor.map(|a| registered(rules, a)).transpose()?;
    to.with_auditor(a)
}
/// A reader's keys once they are its record's at the token's scope; the opening key only on an opening token, and then needed.
pub(super) fn registered(
    rules: &PqzPoolRules,
    r: &PqzPoolReaderKey<'_>,
) -> Result<PqzPoolPayoutKeys> {
    key_on_record(rules.key_scope, r.key, r.open_kem, r.record)?;
    PqzPoolPayoutKeys::one(
        r.ua,
        r.record.version,
        r.key,
        opening_key(rules, r.open_kem)?,
    )
}
fn opening_key<'a>(rules: &PqzPoolRules, k: Option<&'a [u8]>) -> Result<Option<&'a [u8]>> {
    match (rules.opening, k) {
        (true, None) => Err(Error::Argument),
        (true, k) => Ok(k),
        (false, _) => Ok(None),
    }
}

impl PqzPoolPayTo<'_> {
    /// The payer's checks of a hidden payout, then the bundle's keys.
    fn keys(&self, t: &PqzPoolToken, rules: &PqzPoolRules) -> Result<PqzPoolPayoutKeys> {
        self.request.payer_check(
            t,
            &PqzPoolPayout::HiddenAccount {
                scope: rules.key_scope,
                held: self.held,
                opening: rules.opening,
            },
        )?;
        let b = self.request.bundle.as_ref().ok_or(Error::Argument)?;
        PqzPoolPayoutKeys::one(
            self.request.recipient,
            b.version,
            &b.pqz_key,
            opening_key(rules, b.open_kem.as_deref())?,
        )
    }
}

impl PqzPoolRules {
    /// A payment's second auditor reads on this token only with the payment's proof in hand: a token with its own keys and no openings,
    /// whose verifier and not the chain checked it. No log holds a pool payout's, so the spender hands it over (SAU-0040), and its
    /// wallet says so before it proves.
    pub fn second_auditor_needs_proof(&self) -> bool {
        self.key_scope == 3 && !self.opening
    }

    /// The rules agreed on, consistent with PQP-0003, and of the form `form` where the command has one.
    pub(super) fn check(&self, form: Option<u8>) -> Result<()> {
        agreed(self.reads_agreed)?;
        let merged = match self.withdraw_form {
            1 => true,
            2 => false,
            _ => return Err(Error::Argument),
        };
        if form.is_some_and(|f| f != self.withdraw_form)
            || (merged && (self.association || self.auditor_link))
            || (self.auditor_link && !self.auditor)
        {
            return Err(Error::Argument);
        }
        Ok(())
    }
}

impl PqzPoolSpendArgs<'_> {
    /// Every public check of a spend paying `pay` (module doc), no key used: the parsed step-1 credit of an own hidden deposit.
    fn check(&self, h: &Hash, pay: &Pay<'_>) -> Result<Option<SinkCredit>> {
        let (t, d, n, rules) = (self.token, self.domain, &self.note, &self.rules);
        if (t.chain_uid, t.token) != (d.chain_uid, d.contract) {
            return Err(Error::Argument);
        }
        if let Some(p) = &self.pass {
            p.request.payer_check(t, &PqzPoolPayout::Note)?;
            if !rules.creator
                || p.shown.payee != payee_terms(p.request)
                || p.shown.lines != pass_lines(rules.opening, p.hidden_line)
            {
                return Err(Error::Argument);
            }
        }
        if self.fee_l != 0 && !rules.auditor_link {
            return Err(Error::Argument);
        }
        // the position: at or above the leaf count there is no leaf, whatever word was handed for it
        if u64::from(n.path.index) >= n.leaf_count {
            return Err(Error::Argument);
        }
        let trees = Trees::new(h.set, h.m, &t.chain_uid, &t.token);
        root_known(&trees.path_root(n.path)?, n.roots)?;
        if n.association.is_some() != rules.association {
            return Err(Error::Argument);
        }
        if let Some((p, roots)) = n.association {
            root_known(&trees.path_root(p)?, roots)?;
        }
        if let PqzPoolOpening::PublicDeposit { denomination, .. } = &n.opening {
            self.shown_change(*denomination, pay)?;
        }
        n.opening.check(d, &n.path.leaf)
    }

    /// What leaves the note.
    fn spent(&self, pay: &Pay<'_>) -> Result<u64> {
        let [w, fee_b] = pay.amounts();
        [fee_b, self.fee, self.fee_l]
            .iter()
            .try_fold(w, |s, x| s.checked_add(*x))
            .ok_or(Error::Argument)
    }

    /// `Argument` for a value `v` that does not cover the spend, and for a pass whose shown change is not `v` less the spend.
    fn shown_change(&self, v: u64, pay: &Pay<'_>) -> Result<()> {
        let change = v.checked_sub(self.spent(pay)?).ok_or(Error::Argument)?;
        match &self.pass {
            Some(p) if p.shown.change != change => Err(Error::Argument),
            _ => Ok(()),
        }
    }
}

impl PqzPoolSpend {
    /// The public withdraw (op 9, PQP-0026) of `amount` to `recipient`, proved; nothing signs it. The answer's `op` is the
    /// entry's `PqzPoolWithdraw`. With the auditor link the payout waits for the link transaction.
    ///
    /// Nothing derived, sealed or proved on: `Argument` for reads the caller does not state agreed, a pass outside `CREATOR`, of
    /// a passed note, or whose shown payee, change value or line differs, a position at or above the leaf count, a root that is
    /// not the token's, a note its source does not open at that leaf, a received note whose line fails the payee's check
    /// ([`PqzPoolLineWords`]), a value below the spend; `PqzSinkCreditNeeded` where that line was not given; `PqzSetMismatch`,
    /// `AnonRequestForeign`, `KemHashMismatch`, `KemCheck`, the request's; then `Rng`, `KeyRevoked`, `InternalFault`.
    ///
    /// Only the spend handle has it, as every call of this module:
    /// ```compile_fail,E0599
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolFull::prove_withdraw;
    /// ```
    /// ```no_run
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolSpend::prove_withdraw;
    /// ```
    pub fn prove_withdraw(
        &self,
        a: &PqzPoolSpendArgs<'_>,
        recipient: [u8; 32],
        amount: u64,
    ) -> Result<PqzPoolWithdrawBuilt> {
        a.rules.check(None)?;
        let s = self.spend(a, recipient, &Pay::Public(amount), Stage::Once)?;
        Ok(s.built)
    }

    /// Step A (op 9, PQP-0028) of a hidden withdraw of `amount` to the UA of the request `to`, `fee_b` kept for step B, on a
    /// token of the two-step form. The request's payout checks come first: a note-only request, or one whose bundle does not
    /// check, is refused before the note is spent. The refusals are [`PqzPoolSpend::prove_withdraw`]'s.
    /// ```compile_fail,E0599
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolFull::prove_withdraw_step_a;
    /// ```
    /// ```no_run
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolSpend::prove_withdraw_step_a;
    /// ```
    pub fn prove_withdraw_step_a(
        &self,
        a: &PqzPoolSpendArgs<'_>,
        to: &PqzPoolPayTo<'_>,
        amount: u64,
        fee_b: u64,
    ) -> Result<PqzPoolWithdrawBuilt> {
        to.keys(a.token, &a.rules)?;
        a.rules.check(Some(2))?;
        let pay = Pay::StepA {
            amount,
            fee_b,
            second: None,
        };
        Ok(self
            .spend(a, to.request.recipient, &pay, Stage::Once)?
            .built)
    }

    /// [`PqzPoolSpend::prove_withdraw_step_a`] of a payout whose second auditor is `second`, fixed here for its step B with the payment's
    /// reference (SAU-0033): public from this step on, though no payment to C before step B lands. `auditor` is the token's at the
    /// read, exactly when `rules.auditor`. Its refusals, and `Argument` for a second auditor who is the recipient or the auditor.
    pub fn prove_withdraw_step_a_second_auditor(
        &self,
        a: &PqzPoolSpendArgs<'_>,
        to: &PqzPoolPayTo<'_>,
        auditor: Option<[u8; 32]>,
        second: &PqzPoolStepASecond,
        amount: u64,
        fee_b: u64,
    ) -> Result<PqzPoolWithdrawBuilt> {
        to.keys(a.token, &a.rules)?;
        a.rules.check(Some(2))?;
        if auditor.is_some() != a.rules.auditor {
            return Err(Error::Argument);
        }
        not_a_party(&second.ua, [Some(to.request.recipient), auditor])?;
        let pay = Pay::StepA {
            amount,
            fee_b,
            second: Some(*second),
        };
        Ok(self
            .spend(a, to.request.recipient, &pay, Stage::Once)?
            .built)
    }

    /// The merged hidden withdraw (op 10, PQP-0027) of `amount` to the UA of the request `to`, encrypted to the bundle's key and,
    /// where the token has one, the `auditor`'s, on a token whose `poolWithdrawForm()` word is 1. The refusals are
    /// [`PqzPoolSpend::prove_withdraw`]'s, and `Argument` for an auditor's key that is not its record's, `KemCheck` for an
    /// opening key no encapsulation takes.
    /// ```compile_fail,E0599
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolFull::prove_withdraw_hidden;
    /// ```
    /// ```no_run
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolSpend::prove_withdraw_hidden;
    /// ```
    pub fn prove_withdraw_hidden(
        &self,
        a: &PqzPoolSpendArgs<'_>,
        to: &PqzPoolPayTo<'_>,
        auditor: Option<&PqzPoolReaderKey<'_>>,
        amount: u64,
    ) -> Result<PqzPoolWithdrawBuilt> {
        let keys = to.keys(a.token, &a.rules)?;
        a.rules.check(Some(1))?;
        let keys = readers(&a.rules, keys, auditor)?;
        let pay = Pay::Hidden {
            amount,
            keys: &keys,
            pay_id: [0; 32],
        };
        Ok(self
            .spend(a, to.request.recipient, &pay, Stage::Once)?
            .built)
    }

    /// [`PqzPoolSpend::prove_withdraw_hidden`] with a copy of the payout for `second` (op 21, SAU-0026). Its refusals, and `Argument` for a
    /// second auditor who is the recipient or the auditor, or whose key is not its record's.
    pub fn prove_withdraw_hidden_second_auditor(
        &self,
        a: &PqzPoolSpendArgs<'_>,
        to: &PqzPoolPayTo<'_>,
        auditor: Option<&PqzPoolReaderKey<'_>>,
        second: &PqzPoolSecondAuditor<'_>,
        amount: u64,
    ) -> Result<PqzPoolWithdrawBuilt> {
        let keys = to.keys(a.token, &a.rules)?;
        a.rules.check(Some(1))?;
        let keys = readers(&a.rules, keys, auditor)?;
        let keys = keys.with_second(registered(&a.rules, &second.key)?)?;
        let pay = Pay::Hidden {
            amount,
            keys: &keys,
            pay_id: second.pay_id,
        };
        Ok(self
            .spend(a, to.request.recipient, &pay, Stage::Once)?
            .built)
    }

    pub(super) fn spend(
        &self,
        a: &PqzPoolSpendArgs<'_>,
        recipient: Word,
        pay: &Pay<'_>,
        stage: Stage<'_>,
    ) -> Result<Spending> {
        let (t, rules, path) = (a.token, &a.rules, a.note.path);
        let h = Hash::of(t)?;
        a.note.opening.one_wallet(self)?;
        let credit = a.check(&h, pay)?;
        if credit.as_ref().is_some_and(|s| s.from_ua != self.0.ua) {
            return Err(Error::Argument);
        }
        let at = (path.index, path.leaf, a.note.leaf_count);
        let line = line_words(t, rules, at, a.note.line.as_ref())?;
        self.0.leased(|l| {
            // the note, held to its leaf, then to its line
            let mut note = l.note(&h, t, &a.note.opening, path.index, credit.as_ref())?;
            let keys = l.spend_keys(&h, note.version, note.k)?;
            let trees = Trees::new(h.set, h.m, &t.chain_uid, &t.token);
            let label = trees.label(note.deposit_no);
            if h.leaf(note.v, note.beta, &label, &keys.a, &note.rho)? != path.leaf {
                return Err(Error::Argument);
            }
            l.held_to_line(t, &h, rules.opening, &mut note, path.index, line.as_ref())?;
            if let Some((p, _)) = a.note.association {
                if p.leaf != trees.association_leaf(&label)? {
                    return Err(Error::Argument);
                }
            }
            a.shown_change(note.v, pay)?;
            if let Some(p) = &a.pass {
                // an opening token's payee checks the line's step-1 credit with this seed, and must be able to
                let has = *note.seed_leg != [0; 32];
                if rules.opening && has != p.hidden_line {
                    return Err(Error::Argument);
                }
            }

            // the change
            let salt = match stage {
                Stage::Prove(op) => *encode_atom("bytes16", op.get("salt"))?
                    .first_chunk()
                    .ok_or(Error::Argument)?,
                _ => fresh_salt(None)?,
            };
            let a2 = a.pass.as_ref().map(|p| p.request.a_k);
            let free = |nf: &Elem| l.el(h.set, &Line::RhoChange(spent_id(t, nf, salt)));
            let spent = a.spent(pay)?;
            let s = h.spend(
                rules.creator,
                path.index,
                &label,
                note,
                keys,
                salt,
                spent,
                a2,
                free,
            )?;
            let id = spent_id(t, &s.nf, salt);
            let delivery = match (&a.pass, stage) {
                (_, Stage::Prove(op)) => op.get("delivery").cloned().ok_or(Error::Argument)?,
                (None, _) => {
                    json!({"kemScheme": 0, "kemCt": "0x", "sealedNote": "0x", "creatorMemo": "0x"})
                }
                (Some(p), _) => {
                    let sealed = Sealed {
                        v: s.change_v,
                        beta: s.beta2,
                        rho: Zeroizing::new(*s.rho2),
                        deposit_no: s.note.deposit_no.into(),
                        k: p.request.k,
                        seed_leg: Zeroizing::new(if rules.opening {
                            *s.note.seed_leg
                        } else {
                            [0; 32]
                        }),
                    };
                    let memo = MemoId::Passed { nf: s.nf, salt };
                    let d = l.seal(p.request, t, sealed, &s.change_leaf, &memo)?;
                    json!({"kemScheme": 1, "kemCt": to_hex(&d.kem_ct), "sealedNote": to_hex(&d.sealed_note),
                        "creatorMemo": to_hex(&d.creator_memo)})
                }
            };
            let rho_l = rules
                .auditor_link
                .then(|| l.el(h.set, &Line::RhoL(id.clone())))
                .transpose()?;
            let link = rho_l
                .as_ref()
                .map(|r| link_commitment(h.set, h.m, &h.pi, r, s.note.deposit_no))
                .transpose()?
                .map(|c| (c, a.fee_l));
            let terms = Terms {
                t,
                chain_id: u64_word(a.domain.chain_id),
                rules: *rules,
                sender: a.sender,
                fee: a.fee,
                recipient,
                root: trees.path_root(path)?,
                asp_root: a
                    .note
                    .association
                    .map(|(p, _)| trees.path_root(p))
                    .transpose()?,
                link,
                delivery,
            };

            // the payout, then the one proof
            let asp = a.note.association.map(|(p, _)| p);
            let prove = |op: &Value, stmt: &[u8], cw, payout| {
                match stage {
                    Stage::Prepare => return Ok(Vec::new()),
                    Stage::Prove(prepared) if prepared != op => return Err(Error::PolicyRefused),
                    _ => {}
                }
                wit::spend(
                    l,
                    pay.name(),
                    stmt,
                    &s,
                    &label,
                    path,
                    asp,
                    rho_l.as_deref(),
                    cw,
                    payout,
                )
            };
            let (op, stmt, proof, out, second) = match pay {
                Pay::Public(w) => {
                    let (op, stmt) = terms.build(&h, &s, &Paid::Public(*w))?;
                    let proof = prove(&op, &stmt, None, None)?;
                    (op, stmt, proof, None, None)
                }
                Pay::StepA {
                    amount,
                    fee_b,
                    second,
                } => {
                    let rho_w = l.el(h.set, &Line::RhoW(id.clone()))?;
                    let paid = Paid::StepA {
                        cw: amount_commitment(h.set, h.m, &h.pi, *amount, &rho_w)?,
                        w_memo: l.w_memo(h.set, &id, amount.to_be_bytes())?,
                        fee_b: *fee_b,
                        second: *second,
                    };
                    let (op, stmt) = terms.build(&h, &s, &paid)?;
                    let proof = prove(&op, &stmt, Some((*amount, &*rho_w)), None)?;
                    let second = second.map(|c| {
                        json!({"secondAuditorUA": to_hex(&c.ua), "payId": to_hex(&c.pay_id)})
                    });
                    (op, stmt, proof, None, second)
                }
                Pay::Hidden {
                    amount,
                    keys,
                    pay_id,
                } => {
                    let op = PayoutOp::Withdraw {
                        salt,
                        amount: *amount,
                    };
                    let p = l.payout(t, &op, &s.nf, keys)?;
                    let (out, hash) = PqzPoolOutput::of(&p)?;
                    let paid = paid_to(keys, &p, hash, *pay_id)?;
                    let (op, stmt) = terms.build(&h, &s, &paid)?;
                    let proof = prove(&op, &stmt, None, Some((&p, *amount)))?;
                    let mut second = second_part(keys, &p)?;
                    if let (Some(a), Some((ua, ..))) = (&mut second, keys.second()) {
                        a["secondAuditorUA"] = to_hex(ua).into();
                        a["payId"] = to_hex(pay_id).into();
                    }
                    (op, stmt, proof, Some(out), second)
                }
            };
            let own = matches!(
                a.note.opening,
                PqzPoolOpening::PublicDeposit { .. } | PqzPoolOpening::HiddenDeposit { .. }
            );
            Ok(Spending {
                built: PqzPoolWithdrawBuilt {
                    op,
                    stmt,
                    proof,
                    out,
                    second,
                },
                value: s.note.v,
                change: s.change_v,
                deposit_no: s.note.deposit_no,
                creator_knows: rules.creator && !own && (s.note.by_deposit || s.note.beta),
            })
        })
    }

    /// Step B (op 11, PQP-0028) of the landed step A `a.record`, to its recipient at the key version given: the salt and the
    /// amount are the record's, the amount held to `cw` first (module doc), so it is built again after a rotation or a restart
    /// with nothing kept.
    ///
    /// Nothing encrypted, sealed, proved or answered on: `Argument` for reads not agreed, a token of the merged form, a
    /// recipient that is not the record's, a reader's key that is not its record's, a record that is not this seed's under its
    /// nullifier and salt, an amount or a `wMemo` its `cw` does not commit to; the request's codes; `KemCheck`;
    /// `PqzSeedReused`, `PqzSealerUnusable` of an opening token; `Rng`, `KeyRevoked`, `InternalFault`.
    /// ```compile_fail,E0599
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolFull::prove_withdraw_step_b;
    /// ```
    /// ```no_run
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolSpend::prove_withdraw_step_b;
    /// ```
    pub fn prove_withdraw_step_b(&self, a: &PqzPoolStepBArgs<'_>) -> Result<PqzPoolWithdrawBuilt> {
        self.step_b(a, None)
    }

    /// [`PqzPoolSpend::prove_withdraw_step_b`] of a step A that named a second auditor (op 20, SAU-0033): `named` is that record's, `key` its
    /// key now. Its refusals, and `Argument` for the key of another than the record's and for one that is not its record's.
    pub fn prove_withdraw_step_b_second_auditor(
        &self,
        a: &PqzPoolStepBArgs<'_>,
        named: &PqzPoolStepASecond,
        key: &PqzPoolReaderKey<'_>,
    ) -> Result<PqzPoolWithdrawBuilt> {
        if key.ua != named.ua {
            return Err(Error::Argument);
        }
        self.step_b(a, Some(key))
    }

    fn step_b(
        &self,
        a: &PqzPoolStepBArgs<'_>,
        second: Option<&PqzPoolReaderKey<'_>>,
    ) -> Result<PqzPoolWithdrawBuilt> {
        let (t, d, r) = (a.token, a.domain, a.record);
        let to = match &a.to {
            PqzPoolStepBTo::Request(p) => p.keys(t, &a.rules)?,
            PqzPoolStepBTo::Registered(k) => registered(&a.rules, k)?,
        };
        a.rules.check(Some(2))?;
        let h = Hash::of(t)?;
        if (t.chain_uid, t.token) != (d.chain_uid, d.contract) || to.recipient() != r.recipient {
            return Err(Error::Argument);
        }
        let mut keys = readers(&a.rules, to, a.auditor.as_ref())?;
        if let Some(c) = second {
            keys = keys.with_second(registered(&a.rules, c)?)?;
        }
        self.0.leased(|l| {
            let (checked, rho_w) = l.checked_step_a(&h, t, r, a.amount)?;
            let amount = checked.amount();
            let p = l.payout(t, &PayoutOp::StepB(checked), &r.nullifier, &keys)?;
            let (out, hash) = PqzPoolOutput::of(&p)?;
            let (op, stmt) = step_b_build(
                t,
                u64_word(d.chain_id),
                &h,
                &r.nullifier,
                &r.cw,
                &a.sender,
                &paid_to(&keys, &p, hash, [0; 32])?,
            )?;
            let proof = wit::note_out(l, &stmt, &rho_w, &p, amount)?;
            let second = second_part(&keys, &p)?;
            Ok(PqzPoolWithdrawBuilt {
                op,
                stmt,
                proof,
                out: Some(out),
                second,
            })
        })
    }
}

/// What the entry of a payout with a second auditor takes of it beside the twin's `PqzPoolOutput`: step B's `a`, whose auditor and reference
/// are step A's.
fn second_part(keys: &PqzPoolPayoutKeys, p: &Payout) -> Result<Option<Value>> {
    let Some((_, version, _)) = keys.second() else {
        return Ok(None);
    };
    let v = p.second_at.and_then(|i| p.enc.vs.get(i));
    let v = v.and_then(|v| pack(v)).ok_or(Error::InternalFault)?;
    Ok(Some(
        json!({"secondAuditorKeyVersion": version, "vSecondAuditor": to_hex(&v),
        "openingSecondAuditor": opening_fields(p.opening_second.as_deref())?}),
    ))
}

/// The payout `p` to `keys` as a statement holds it.
fn paid_to<'a>(
    keys: &'a PqzPoolPayoutKeys,
    p: &'a Payout,
    openings_hash: Word,
    pay_id: Word,
) -> Result<Paid<'a>> {
    let (key_version, pk_r, pk_a) = keys.stated();
    let v = |i: Option<usize>| i.and_then(|i| p.enc.vs.get(i)).map(|v| &v[..]);
    let second = keys.second();
    Ok(Paid::Hidden {
        key_version,
        ct: PaidCt {
            pk_r,
            pk_a,
            u: &p.enc.u[..],
            v_r: p.enc.vs.first().ok_or(Error::InternalFault)?,
            v_a: v(p.auditor_at),
            second: second.map(|c| c.2).zip(v(p.second_at)),
        },
        openings_hash,
        second: second.map(|(ua, version, _)| PaidSecond {
            ua: *ua,
            version,
            pay_id,
        }),
    })
}

/// Test-only (feature `vectors`): the statement builders of the spend and of step B over words given in the place of the seed's
/// (L0's fixture words, which no mnemonic derives).
#[cfg(feature = "vectors")]
mod vectors {
    use super::*;

    /// A `β = 0` note, its keys, and what its spend draws; the change is kept.
    #[derive(Clone, Copy)]
    pub struct PqzPoolDrawn {
        pub v: u64,
        pub rho: Elem,
        pub ask: Elem,
        pub nk: Elem,
        pub d_k: Elem,
        /// the owner's address
        pub a: Elem,
        pub deposit_no: u32,
        pub idx: u32,
        /// the change's `ρ′`
        pub rho2: Elem,
        pub rho_l: Elem,
        pub rho_w: Elem,
    }

    /// A hidden payout's keys and ciphertext, 64-bit lanes.
    pub struct PqzPoolDrawnCt {
        pub pk_r: Vec<u8>,
        pub pk_a: Option<Vec<u8>>,
        pub u: Vec<u8>,
        pub v_r: Vec<u8>,
        pub v_a: Option<Vec<u8>>,
    }

    /// What the spend pays: the amount and, hidden, its ciphertext.
    pub enum PqzPoolDrawnPay<'a> {
        Public(u64),
        StepA(u64),
        Hidden(u64, &'a PqzPoolDrawnCt),
    }

    fn el(a: &Value, k: &str) -> Result<Elem> {
        digest_elem(a.get(k).ok_or(Error::Argument)?)
    }
    fn atom<const N: usize>(a: &Value, ty: &str, k: &str, from: usize) -> Result<[u8; N]> {
        let w = encode_atom(ty, a.get(k))?;
        w.get(from..from + N)
            .and_then(|b| b.try_into().ok())
            .ok_or(Error::Argument)
    }
    fn sender(a: &Value) -> Result<PqzPoolSender> {
        Ok(PqzPoolSender {
            relayer: atom(a, "address", "relayer", 12)?,
            fee_recipient: atom(a, "bytes32", "feeRecipient", 0)?,
            valid_until_block: number(a, "validUntilBlock")?,
        })
    }
    fn hidden<'a>(a: &Value, c: &'a PqzPoolDrawnCt) -> Result<Paid<'a>> {
        Ok(Paid::Hidden {
            key_version: number(a, "recipientKeyVersion")?,
            ct: PaidCt {
                pk_r: &c.pk_r,
                pk_a: c.pk_a.as_deref(),
                u: &c.u,
                v_r: &c.v_r,
                v_a: c.v_a.as_deref(),
                second: None,
            },
            openings_hash: atom(a, "bytes32", "openingsHash", 0)?,
            second: None,
        })
    }

    /// The statement of `n`'s spend, `PqzPoolSpend::spend`'s: the terms the caller chooses from the struct `a`, every other word
    /// (the nullifier, the change leaf, the memo, `cw`, `linkCommit`) made here. `Argument` for a token of another form.
    pub fn vectors_pqz_pool_spend_statement(
        t: &PqzPoolToken,
        chain_id: Word,
        rules: &PqzPoolRules,
        n: &PqzPoolDrawn,
        a: &Value,
        pay: &PqzPoolDrawnPay<'_>,
    ) -> Result<Vec<u8>> {
        rules.check(match pay {
            PqzPoolDrawnPay::Public(_) => None,
            PqzPoolDrawnPay::StepA(_) => Some(2),
            PqzPoolDrawnPay::Hidden(..) => Some(1),
        })?;
        let h = Hash::of(t)?;
        let trees = Trees::new(h.set, h.m, &t.chain_uid, &t.token);
        let label = trees.label(n.deposit_no);
        let fee = number(a, "fee")?;
        let (w, paid) = match pay {
            PqzPoolDrawnPay::Public(w) => (*w, Paid::Public(*w)),
            PqzPoolDrawnPay::StepA(w) => {
                let paid = Paid::StepA {
                    cw: amount_commitment(h.set, h.m, &h.pi, *w, &n.rho_w)?,
                    w_memo: atom(a, "bytes8", "wMemo", 0)?,
                    fee_b: number(a, "feeB")?,
                    second: None,
                };
                (*w, paid)
            }
            PqzPoolDrawnPay::Hidden(w, c) => (*w, hidden(a, c)?),
        };
        let link = rules
            .auditor_link
            .then(|| {
                let c = link_commitment(h.set, h.m, &h.pi, &n.rho_l, n.deposit_no)?;
                Ok::<_, Error>((c, number(a, "feeL")?))
            })
            .transpose()?;
        let fee_b = match &paid {
            Paid::StepA { fee_b, .. } => *fee_b,
            _ => 0,
        };
        let spent = w + fee + fee_b + link.map_or(0, |(_, f)| f);
        let note = Note {
            v: n.v,
            beta: false,
            rho: Zeroizing::new(n.rho),
            deposit_no: n.deposit_no,
            by_deposit: true,
            seed_leg: Zeroizing::new([0; 32]),
            version: 0,
            k: 0,
            other: None,
        };
        let keys = Keys {
            ask: Zeroizing::new(n.ask),
            nk: Zeroizing::new(n.nk),
            d_k: Zeroizing::new(n.d_k),
            a: n.a,
        };
        let salt = atom(a, "bytes16", "salt", 0)?;
        let free = |_: &Elem| Ok(Zeroizing::new(n.rho2));
        let s = h.spend(
            rules.creator,
            n.idx,
            &label,
            note,
            keys,
            salt,
            spent,
            None,
            free,
        )?;
        let terms = Terms {
            t,
            chain_id,
            rules: *rules,
            sender: sender(a)?,
            fee,
            recipient: atom(a, "bytes32", "recipient", 0)?,
            root: el(a, "root")?,
            asp_root: rules.association.then(|| el(a, "aspRoot")).transpose()?,
            link,
            delivery: a["delivery"].clone(),
        };
        Ok(terms.build(&h, &s, &paid)?.1)
    }

    /// Step B's statement of the struct `a`, for the record a step A of `n` paying `w` leaves.
    pub fn vectors_pqz_pool_step_b_statement(
        t: &PqzPoolToken,
        chain_id: Word,
        n: &PqzPoolDrawn,
        a: &Value,
        w: u64,
        ct: &PqzPoolDrawnCt,
    ) -> Result<Vec<u8>> {
        let h = Hash::of(t)?;
        let cw = amount_commitment(h.set, h.m, &h.pi, w, &n.rho_w)?;
        let nf = el(a, "nullifier")?;
        let b = step_b_build(t, chain_id, &h, &nf, &cw, &sender(a)?, &hidden(a, ct)?)?;
        Ok(b.1)
    }
}
#[cfg(feature = "vectors")]
pub use vectors::{
    vectors_pqz_pool_spend_statement, vectors_pqz_pool_step_b_statement, PqzPoolDrawn,
    PqzPoolDrawnCt, PqzPoolDrawnPay,
};
