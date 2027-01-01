// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The pool's deposits (pqz-pool L3 Task 13; PQP-0020, PQP-0021, PQP-0024, PQP-0091; the terms shown: PQP-0114): the hidden
//! deposit's step 1 ([`PqzPoolSpend::prove_and_sign_hidden_deposit`]) and step 2
//! ([`PqzPoolSpend::prove_deposit_complete`]), the public deposit ([`PqzPoolSpend::seal_and_sign_public_deposit`]), and an
//! `msig` cosigner's signature over either ([`cosign_hidden_deposit`], [`cosign_public_deposit`]).
//!
//! ```text
//! salt      fresh (`prove::fresh_salt`), one for op 1's encryption, ρ, the creator memo key and the record
//! ρ         this handle's own seed's under the salt, whoever owns the note; the owner a_0, or the paid request's a_k
//! β         1 exactly for another owner's note under CREATOR
//! p, c      C_7(owner, ρ; π), C_11(p, (β, 0^7); π)
//! delivery  empty for "self"; else sealed here to the checked request, anchor c (hidden) or p (public), depositNo 2^64 − 1,
//!           seedLeg the step-1 leg's seed on an opening token (hidden; PQP-0081), else 0^32
//! step 1    op 1 to POOL_SINK under pk_pool, memoHash = fold(m₁, c, delivery); PqzAuth after the proof, under op 1's purpose
//! step 2    R_NOTE_IN over the step-1 credit's own words, unsigned (PQP-0021: its authority is the proof)
//! ```
//!
//! **Order.** Every shown public term is compared, and every public input parsed and checked, before the first key use (a
//! cosigner's checked amount is compared with the key, before the signature); the proof
//! comes before the signature; and a signature is given only once the signed struct, rebuilt with the shown terms in place of
//! its own, has the same digest and this handle's seed gives its commitment (`custody`'s role-1 check). A shown term that
//! differs is `PolicyRefused`; nothing is then derived, sealed, proved or signed. A delivery is never an input: one sealed to
//! another key than the shown payee's cannot be handed in.
//!
//! **An `msig`.** Its building member builds unsigned (`by` `None`), attests (`custody_attest`, role 1), and every member,
//! itself among them, signs its slot by a cosigner's call over the verified attestation. Those calls show and rebuild the
//! deposit, its payee and the attesting member. They cannot see β, the commitment's opening or the delivery's key: that the
//! note is the shown payee's is the attesting member's statement (PQP-0112). Step 1's amount is in no public word: a
//! cosigner that holds the group's PQZ key gives it and the call recovers the amount from the statement and compares it before the
//! signature ([`hidden_deposit_amount`], CLI-SGN-0089); for one that does not, the amount is that member's word too, and the display says so
//! ([`PqzPoolAmount`]).
//!
//! **One wallet.** A deposit's pool handle, PQZ key and signer are of one wallet store, else `Argument` before any key use: two
//! wallets may be open, and a UA names no seed. **An external signer (`Signer::wallet_store` `None`) passes unchecked: its caller
//! must know that it is the user of this handle's seed**, or that signer pays, as its own deposit, into a note only this
//! handle's seed can spend, and cannot recover it. The cosigners' calls take no handle.
//!
//! **The key** is the one the token reads (`facade::pqz`'s [`PqzHolderKey`], PQP-0142): the registry's, the token's own or one with
//! the opening; any other is `PqzKeyMismatch` before a key use or a signature. A public deposit debits no PQZ account and takes none.
//! **An opening token's `msig` cosigner** checks the amount and not `O_a`: the statement has its hash alone, inside `memoHash`.
//!
//! **What to keep.** Each call says it. No answer holds a secret: neither `ρ`, `p` of a hidden deposit, an encryption's
//! randomness nor a seed. PQZ ≠ Zether. UNAUDITED.
use super::custody::{fold_memo_hash, PqzPoolDepositRecord};
use super::custody::{PqzPoolCustodyVerified, PqzPoolVerifiedRecord};
use super::delivery::{Note, POOL_CREATOR_MEMO, POOL_NO_DEPOSIT};
use super::derive::{note_leaf, q_of, step1_commitment, Elem, MemoId};
use super::prove::fresh_salt;
use super::request::key_on_record;
use super::request::{agreed, instance, pqz_key_hash, PqzPoolPayout, PqzPoolToken};
use super::slot::Leased;
use super::tree::{pool_dom, sink_key, Trees};
use super::typed::{
    digest_elem, payee_terms, word, PqzPoolDomain, PqzPoolSignature, PqzPoolSigner,
};
use super::wire::{pool_set, PqzPoolRequest};
use super::withdraw::{header, number, PqzPoolReaderKey};
use super::PqzPoolSpend;
use crate::facade::pqz::{
    bind_mode, pqz_auth_message, step1_system, AcceptTokenKeyExposure, Mode, NamedAuditor,
    OpeningTerms, PqzHolderKey, SinkLeg, Step1, TokenKeyClass, Verification,
};
use crate::pqz3k::DebitTerms;
use crate::wallet::{
    confirmed, from_hex, one_store, pool_digest, pqz_auth_typed_data, to_hex, Error, Expect,
    PqzPoolPayee, Result,
};
use pqz_ffi::pool::hash::{PoolMatrix, PoolSet};
use pqz_ffi::stmt::pool::{Body, Flags, NoteIn, PoolName, PoolStmt};
use pqz_ffi::stmt::{u64_word, HEADER_BYTES, H_CHAIN_UID, PK_BYTES};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

type Word = [u8; 32];
const OP_NOTE_IN: u8 = 8;

/// The token's modes as the caller read them from its pool configuration, and its statement about the reads.
///
/// **A wrong value loses the deposit.** `creator` sets β inside the commitment: a `LINEAGE` token read as `CREATOR` takes step
/// 1's money under `C_11(p, (1, 0^7))`, which the token cannot see, step 2 cannot be proved, and no ragequit exists before
/// step 2. The token's `poolPsid` word and `hashMatrix` ([`PqzPoolToken`]) choose the hash of every commitment and address: a
/// wrong pair that agrees with itself makes a note nobody can open into the tree. No call here can tell, so none that moves
/// value starts without `reads_agreed`. The auditor's PQZ key is such a read too (review OE-1): step 1 encrypts the amount to
/// the key given ([`PqzPoolStep1Args::auditor_key`]), and the token refuses another, but only after the statement was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqzPoolModes {
    /// `ragequitMode` is `CREATOR`, else `LINEAGE`
    pub creator: bool,
    /// `associationMode` is `NAMED_ASP` (display only: the lock warning)
    pub named_asp: bool,
    /// The caller's statement that the reads of `creator`, of the token's `poolPsid`, set and `hashMatrix`, and of the auditor's
    /// PQZ key met the decryption-read rule (ARCH-POS-0015). Without it: `Argument`, before any key.
    pub reads_agreed: bool,
}

/// The amount a cosigner of step 1 is shown, and whether it was checked: no word of the signed struct names it (CLI-SGN-0089). A
/// checked one comes from [`hidden_deposit_amount`] alone; nothing turns a stated one into it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PqzPoolAmount {
    amount: u64,
    checked: bool,
}

/// Prints whether it was checked, never the amount (row 16's class).
impl core::fmt::Debug for PqzPoolAmount {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PqzPoolAmount")
            .field("checked", &self.checked)
            .finish_non_exhaustive()
    }
}

impl PqzPoolAmount {
    /// The building member's word: this cosigner holds no key that could check it, and the attestation binds none.
    pub fn stated(amount: u64) -> Self {
        let checked = false;
        PqzPoolAmount { amount, checked }
    }
    pub fn amount(&self) -> u64 {
        self.amount
    }
    /// Whether it was recovered from the statement's ciphertext with the group's PQZ key; else it is the building member's word.
    pub fn checked(&self) -> bool {
        self.checked
    }
}

/// What a cosigner that holds the group's PQZ key `key` (of the version debited) shows of the step 1 `stmt`: the amount recovered
/// from its credit to the sink. The key's `seed_enc` of the statement's location and salt gives the leg's randomness, the digits are
/// read, and the leg encrypted again must be the statement's `u` and `v` byte for byte; nothing is decrypted. `Argument`, before
/// the key's use, for a statement that is not this key's step 1 (`PqzKeyMismatch`: of a token that reads another key). `PolicyRefused` alone says that the leg is not what the group's key
/// makes at the statement's own location and salt; any other error (`KeyRevoked`, a fault) says nothing of the amount.
/// **Not checked here:** the statement's freshness (the limit of the leg check's `Refused`, review F1): an earlier step 1 of the
/// group with its `v` moved by a multiple of `Δ` answers another amount, or `PolicyRefused`. The answer and its kind are for this
/// cosigner's review alone and never go back to the proposal's source; a caller that knows the account's `sendCounter` compares
/// it with the statement's first.
pub fn hidden_deposit_amount<'a>(
    stmt: &[u8],
    key: impl Into<PqzHolderKey<'a>>,
) -> Result<PqzPoolAmount> {
    let key = key.into();
    let at = 32 * H_CHAIN_UID;
    let uid = stmt.get(at..at + 32).and_then(|w| w.try_into().ok());
    let pk_pool = sink_key(pool_set()?, &uid.ok_or(Error::Argument)?)?;
    Ok(PqzPoolAmount {
        amount: key.step1_amount(stmt, &pk_pool)?.get(),
        checked: true,
    })
}

/// One statement a wallet shows before a deposit's signature beside its terms (PQP-0114's step-1 and public-deposit rows).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqzPoolLine {
    /// Step 1: step 2 follows, unsigned.
    Step2Unsigned,
    /// `LINEAGE`, for another owner: no ragequit by the depositor alone, only the cooperative exit with the payee's proof.
    NoLoneRagequit,
    /// `NAMED_ASP` with `LINEAGE`, for another owner: PQP-0030's lock warning.
    AssociationLock,
    /// `CREATOR`, for another owner: the payee's note stays revocable by the depositor.
    Revocable,
    /// Step 1 of an `msig`: a pending hidden deposit is recovered from the building member's mnemonic and the vault or backup
    /// entry `(ua, key_version, pqz_key_hash)`, not from the mnemonic alone.
    VaultEntry {
        key_version: u64,
        pqz_key_hash: [u8; 32],
    },
    /// A cosigner's of step 1: the amount, and whether it was checked.
    Amount(PqzPoolAmount),
    /// A cosigner's of a relayed step 1: the token's verification and its verifier fee are in no word of the signed struct (the
    /// envelope's binding takes their place in the header), so the ones shown are the building member's word alone.
    VerificationStated,
    /// A cosigner's: `member` attested the deposit, and the payee shown is its statement. That member's wallet alone holds
    /// the opening; the note is spent by the payee (`payee_spends`) or, for "self", by that member; the group ragequits by
    /// its threshold, within the line above that applies.
    Attested {
        member: [u8; 32],
        payee_spends: bool,
    },
}

/// The lines of one deposit, in the order shown: `other_owner` (a payment request is paid), `step1`, on an `msig` the vault
/// entry of the key version step 1 debits, and for a cosigner the attesting member; `relayed`: the step 1 is bound to an
/// envelope; `amount`: a cosigner's of step 1, checked exactly when it gives the group's PQZ key.
pub fn deposit_lines(
    modes: PqzPoolModes,
    other_owner: bool,
    step1: bool,
    relayed: bool,
    vault: Option<(u64, [u8; 32])>,
    attested: Option<[u8; 32]>,
    amount: Option<PqzPoolAmount>,
) -> Vec<PqzPoolLine> {
    let mut l = Vec::new();
    if step1 {
        l.push(PqzPoolLine::Step2Unsigned);
    }
    if other_owner && modes.creator {
        l.push(PqzPoolLine::Revocable);
    }
    if other_owner && !modes.creator {
        l.push(PqzPoolLine::NoLoneRagequit);
        if modes.named_asp {
            l.push(PqzPoolLine::AssociationLock);
        }
    }
    if let (true, Some((key_version, pqz_key_hash))) = (step1, vault) {
        l.push(PqzPoolLine::VaultEntry {
            key_version,
            pqz_key_hash,
        });
    }
    if let Some(member) = attested {
        l.extend(amount.map(PqzPoolLine::Amount));
        if step1 && relayed {
            l.push(PqzPoolLine::VerificationStated);
        }
        l.push(PqzPoolLine::Attested {
            member,
            payee_spends: other_owner,
        });
    }
    l
}

/// Step 1's terms: what the call builds, and, apart, what the signer was shown. `Debug` prints the name alone (the amount).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PqzPoolStep1Terms {
    /// The token and the chain whose pool the value enters.
    pub pool: PqzPoolDomain,
    pub registry: [u8; 20],
    pub depositor: [u8; 32],
    /// The note's value.
    pub amount: u64,
    /// The debit's public fee, on an `OFFCHAIN` token the verifier fee included.
    pub fee: u64,
    /// Who takes the fee's rest, zero for none.
    pub beneficiary: [u8; 32],
    /// Public units shielded into the account by the same debit.
    pub shield_in: u64,
    /// Whether the credit carries the auditor's copy.
    pub auditor: bool,
    /// The token's default form: `Hash` on `COMPACT`, else `Bundle`; step 1 has no other form (the token parses it in its
    /// default, review OB-3).
    pub mode: Mode,
    /// The token's verification and, on `OFFCHAIN`, the verifier fee in force.
    pub verification: Verification,
    /// The relayed envelope's binding (`facade::pqz::envelope_binding`); zero for a direct call.
    pub envelope: [u8; 32],
    pub valid_until_block: u64,
}

/// Prints its name alone: a log line that holds a wallet's answer must not tell an amount it holds (row 16's class).
impl core::fmt::Debug for PqzPoolStep1Terms {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PqzPoolStep1Terms").finish_non_exhaustive()
    }
}

impl PqzPoolStep1Terms {
    /// Whether step 1 is bound to an envelope.
    fn relayed(&self) -> bool {
        self.envelope != [0; 32]
    }

    /// The digest of the `PqzAuth` `auth` with every word these terms name in place of its own: op 1, the sink, no public
    /// recipient. What it keeps of `auth`: `opTag`, `psid`, `sendCounter`, `p`, `salt`, `memoHash`, `bodyHash`, `proofHash`.
    /// The struct does not say `amount` (it is in the ciphertext `bodyHash` covers): the building call holds it to what it
    /// encrypts, a cosigner's to the statement where it holds the key ([`PqzPoolAmount`]). Nor does a relayed one say `verification`: with
    /// `envelope` set the header's word is the envelope's and the mode's alone ([`bind_mode`]), so another verification or
    /// verifier fee gives this same digest. The building call holds its kind to the account's words (the verifier fee is in no
    /// account word: it is the caller's read), a cosigner's cannot ([`PqzPoolLine::VerificationStated`]).
    fn rebuilt(&self, auth: &Value) -> Result<Word> {
        let mut m = auth.clone();
        let d = &self.pool;
        for (k, v) in [
            ("op", json!(1)),
            ("chainId", json!(d.chain_id)),
            ("token", json!(to_hex(&d.contract))),
            ("chainUid", json!(to_hex(&d.chain_uid))),
            ("registry", json!(to_hex(&self.registry))),
            ("from", json!(to_hex(&self.depositor))),
            ("to", json!(to_hex(&crate::pqz_pool_sink()))),
            ("recipient", json!(to_hex(&[0; 32]))),
            ("beneficiary", json!(to_hex(&self.beneficiary))),
            ("fee", json!(self.fee)),
            // a transfer's amount is in no public word: the struct says 0
            ("amount", json!(0)),
            ("shieldIn", json!(self.shield_in)),
            ("auditorOn", json!(self.auditor)),
            ("validUntilBlock", json!(self.valid_until_block)),
            ("binding", json!(to_hex(&self.binding()))),
        ] {
            m[k] = v;
        }
        pqz_auth_typed_data(&d.contract, d.chain_id, &d.chain_uid, &m)?.digest()
    }

    /// `Argument` for terms the token refuses whatever was shown: the sink as the fee's beneficiary (`PoolSinkReserved`,
    /// PQP-0005's reserved ids; Codex part A B-3), a native-space beneficiary, whose `kindOf` is 0 (`AccountNotRegistered`,
    /// B-05), and a fee no token word can be: the token's is `confidentialFee` when a
    /// beneficiary is named, plus the verifier fee on `OFFCHAIN` (`PqzCore._common`), so below the verifier fee, or other than
    /// it with no beneficiary (review MB-2). A beneficiary at the verifier fee alone stands: `confidentialFee` may be 0. The
    /// builder asks it before the proof, a cosigner before its signature.
    fn checked(&self) -> Result<()> {
        let vf = match self.verification {
            Verification::Offchain { verifier_fee } => verifier_fee,
            Verification::Precompile => 0,
        };
        if self.beneficiary == crate::pqz_pool_sink()
            || (self.beneficiary != [0; 32] && crate::in_native_space(&self.beneficiary))
            || self.fee < vf
            || (self.beneficiary == [0; 32] && self.fee != vf)
        {
            return Err(Error::Argument);
        }
        Ok(())
    }

    /// The header's envelope word: the binding, the mode and, direct on `OFFCHAIN`, the verifier fee.
    fn binding(&self) -> Word {
        bind_mode(&self.envelope, self.mode, self.verification)
    }
}

/// What the signer of a step 1 was shown (PQP-0114).
#[derive(Clone, PartialEq, Eq)]
pub struct PqzPoolStep1Shown {
    pub terms: PqzPoolStep1Terms,
    /// The payee's five terms, `None`: "self".
    pub payee: Option<PqzPoolPayee>,
    /// [`deposit_lines`] of this deposit.
    pub lines: Vec<PqzPoolLine>,
}

/// Prints its name alone: a log line must not link a deposit to its payee (row 16's class, review OE-2).
impl core::fmt::Debug for PqzPoolStep1Shown {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PqzPoolStep1Shown").finish_non_exhaustive()
    }
}

/// A hidden deposit's step 1 to build.
pub struct PqzPoolStep1Args<'a> {
    pub token: &'a PqzPoolToken,
    pub modes: PqzPoolModes,
    /// The depositor's PQZ key, of the version debited: the one the token reads.
    pub key: PqzHolderKey<'a>,
    /// The holder's acceptance, for a token's own key without the opening alone: step 1 decrypts the balance.
    pub accept: Option<&'a AcceptTokenKeyExposure>,
    /// The depositor's account as op 1's `proveTransfer` takes it, location and raw words only (`chainUid`, `token`, `block`,
    /// `psid`, `blobs`, `keyRecord`, `pqzVerifyMode`, `ua`, `account`, `pending`, `accWords`, `sendCounterWord`,
    /// `keyVersion`, `keyVersions`) with the token's `pqzOwnKey` and `pqzOpening` (absent: 0); on an opening token by the words of
    /// `facade::pqz`'s `OpeningAccount`. Its reads feed a decryption (ARCH-POS-0015).
    pub account: &'a Value,
    pub terms: PqzPoolStep1Terms,
    /// The auditor's PQZ key, given exactly when `terms.auditor`. A read that feeds a decryption: a wrong one discloses the amount
    /// to whoever holds that key and sees the statement (the token then refuses it; nothing is lost but the amount's secrecy).
    pub auditor_key: Option<&'a [u8]>,
    /// On an opening token the auditor's keys on its registry record, given exactly when `terms.auditor`, in place of `auditor_key`.
    pub auditor: Option<PqzPoolReaderKey<'a>>,
    /// The request paid, `None`: a self-deposit.
    pub payee: Option<&'a PqzPoolRequest>,
}

/// A hidden deposit's step 1, proved. Public outputs only.
///
/// **Rebuilt from the seed and chain state once it landed:** everything step 2 needs (the randomness and amount from the
/// entry, `ρ` from the record's salt, another owner's address from the creator memo). On an `msig` that takes the vault or
/// backup entry `(ua, key_version, pqz_key_hash)` too. **Only the caller can keep:** the payee's UA and request (no record
/// names them), and until it lands this answer itself: a second build is another deposit, with another salt.
#[derive(Clone, PartialEq, Eq)]
pub struct PqzPoolHiddenDeposit {
    pub stmt: Vec<u8>,
    pub proof: Vec<u8>,
    /// The credits the debit took (the transaction's `p`).
    pub p: u64,
    pub own_tag: [u8; 32],
    /// The sender memo `salt ‖ sealedMemo` on `HASH`, empty on `BUNDLE`.
    pub memo: Vec<u8>,
    /// On an opening token with the auditor's copy, `openingAuditor`'s bytes, `mlkemCt ‖ x25519Eph ‖ sealedSeed`; `openingTo` is empty,
    /// for the sink reads none.
    pub opening_auditor: Option<Vec<u8>>,
    pub salt: [u8; 16],
    pub commitment: Elem,
    /// The entry's `PqzPoolDelivery`, the empty form for "self".
    pub delivery: Value,
    /// The word op 1 would have carried (`memoHash` folds it), for the custody attestation.
    pub op_memo_hash: [u8; 32],
    /// The `PqzAuth`'s message and digest.
    pub auth: Value,
    pub digest: [u8; 32],
    pub key_version: u64,
    pub pqz_key_hash: [u8; 32],
    /// `None` for an `msig`, whose members sign by [`cosign_hidden_deposit`].
    pub signature: Option<PqzPoolSignature>,
}

name_alone!(PqzPoolHiddenDeposit);

/// A hidden deposit's step 2 to build.
pub struct PqzPoolCompleteArgs<'a> {
    pub token: &'a PqzPoolToken,
    pub domain: &'a PqzPoolDomain,
    /// The token's `ragequitMode` is `CREATOR`.
    pub creator: bool,
    /// The depositor's PQZ key of the version step 1 debited. Nothing is decrypted: a token's own key needs no acceptance here.
    pub key: PqzHolderKey<'a>,
    pub deposit_no: u32,
    /// The deposit record's `commitment`.
    pub commitment: &'a Elem,
    /// The delivery record's `creatorMemo` of a deposit for another owner, `None` for a self-deposit.
    pub creator_memo: Option<&'a [u8]>,
    /// Step 1's entry as `proveDiscloseSender` takes it, location and raw words only (`chainId`, `chainUid`, `token`,
    /// `entryRef`, `fromUA`, `sendCounter`, `entryPtr`, `block`, `psid`, `blobs`, `keyRecord`, `pqzVerifyMode`), with the token's
    /// `pqzOwnKey` and `pqzOpening` (absent: 0).
    pub credit: &'a Value,
    pub valid_until_block: u64,
}

/// A hidden deposit's step 2, proved; nothing signs it. Public outputs only. Nothing need be kept: until it lands it is
/// built again from the seed and chain state (an `msig`: and the vault entry), another proof of the same leaf.
#[derive(Clone, PartialEq, Eq)]
pub struct PqzPoolDepositComplete {
    pub stmt: Vec<u8>,
    pub proof: Vec<u8>,
    /// The entry's `PqzPoolNoteIn`.
    pub note_in: Value,
    pub leaf: Elem,
}

name_alone!(PqzPoolDepositComplete);

/// A public deposit to build.
pub struct PqzPoolPublicArgs<'a> {
    pub token: &'a PqzPoolToken,
    pub domain: &'a PqzPoolDomain,
    pub modes: PqzPoolModes,
    pub denomination: u64,
    /// The request paid, `None`: a self-deposit.
    pub payee: Option<&'a PqzPoolRequest>,
    /// The UA ledger's nonce, decimal.
    pub batch: &'a str,
    pub nonce: &'a str,
    pub valid_until_block: u64,
}

/// A public deposit, built. Public outputs only.
///
/// **Rebuilt from the seed and chain state once it landed:** the opening (`ρ` from the record's salt, the value its
/// denomination, another owner's address from the creator memo). **Only the caller can keep:** the payee's UA and request.
#[derive(Clone, PartialEq, Eq)]
pub struct PqzPoolPublicDepositBuilt {
    /// The entry's `PqzPoolPublicDeposit`, its salt, precommitment and delivery among it.
    pub deposit: Value,
    pub digest: [u8; 32],
    /// `None` for an `msig`, whose members sign by [`cosign_public_deposit`].
    pub signature: Option<PqzPoolSignature>,
}

name_alone!(PqzPoolPublicDepositBuilt);

/// `Argument` for no proof: a signature over none signs what can never land.
pub(super) fn some_proof(proof: &[u8]) -> Result<()> {
    (!proof.is_empty()).then_some(()).ok_or(Error::Argument)
}

/// `PolicyRefused` unless what was shown is what is built.
pub(super) fn shown_is(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or(Error::PolicyRefused)
}

fn elem_of(b: &[u8]) -> Vec<u64> {
    b.as_chunks::<8>()
        .0
        .iter()
        .map(|w| u64::from_be_bytes(*w))
        .collect()
}

impl<'a> PqzPoolStep1Args<'a> {
    /// Step 1's debit to the sink under `pk_pool`, every public word checked (`facade::pqz`'s step 1).
    fn step1(&self, pk_pool: &[u8]) -> Result<Step1<'a>> {
        let class = self.key.of_account(self.account)?;
        let debit = self.debit(class.opening())?;
        if !class.opening() {
            return self.key.step1_plain(debit, pk_pool, self.accept);
        }
        let t = &self.terms;
        let verifier_fee = match t.verification {
            Verification::Offchain { verifier_fee } => verifier_fee,
            Verification::Precompile => return Err(Error::Argument),
        };
        let auditor = self.auditor.as_ref().map(|a| -> Result<_> {
            let kem = a.open_kem.ok_or(Error::Argument)?;
            let scope = if class == TokenKeyClass::OffchainShared {
                2
            } else {
                3
            };
            key_on_record(scope, a.key, a.open_kem, a.record)?;
            Ok((a.ua, a.record.version, a.key, kem))
        });
        let terms = OpeningTerms {
            debit: DebitTerms {
                chain_id: t.pool.chain_id,
                registry: t.registry,
                send_counter: 0,
                p_last: 0,
                beneficiary_ua: t.beneficiary,
                confidential_fee: t.fee.checked_sub(verifier_fee).ok_or(Error::Argument)?,
                verifier_fee,
                valid_until_block: t.valid_until_block,
                envelope_binding: t.envelope,
            },
            amount: t.amount,
            shield_in: t.shield_in,
            mode: t.mode,
            auditor: auditor.transpose()?,
        };
        self.key.step1_opening(self.account, terms, pk_pool)
    }

    /// Op 1's debit but the receiver's fields: the account's words, whose location must be the terms', and the terms.
    /// `Argument` for a term given among the words, and for the auditor's keys in another form than the token's class takes.
    fn debit(&self, opening: bool) -> Result<Map<String, Value>> {
        let t = &self.terms;
        let mut o = self.account.as_object().ok_or(Error::Argument)?.clone();
        let auditor = (self.auditor_key.is_some(), self.auditor.is_some());
        let is = |k: &str, want: &[u8]| {
            o.get(k)
                .and_then(Value::as_str)
                .and_then(from_hex)
                .as_deref()
                == Some(want)
        };
        let offchain = match o.get("pqzVerifyMode") {
            None => false,
            Some(v) => v.as_u64().ok_or(Error::Argument)? == 1,
        };
        if !is("chainUid", &t.pool.chain_uid)
            || !is("token", &t.pool.contract)
            || !is("ua", &t.depositor)
            || offchain != matches!(t.verification, Verification::Offchain { .. })
            || auditor != (t.auditor && !opening, t.auditor && opening)
        {
            return Err(Error::Argument);
        }
        let mode = match t.mode {
            Mode::Hash => "HASH",
            Mode::Bundle => "BUNDLE",
        };
        let mut set = vec![
            ("chainId", json!(t.pool.chain_id)),
            ("registry", json!(to_hex(&t.registry))),
            ("beneficiaryUA", json!(to_hex(&t.beneficiary))),
            ("fee", json!(t.fee)),
            ("validUntilBlock", json!(t.valid_until_block)),
            ("shieldIn", json!(t.shield_in)),
            ("envelopeBinding", json!(to_hex(&t.binding()))),
            ("amount", json!(t.amount)),
            ("mode", json!(mode)),
        ];
        if let Some(k) = self.auditor_key {
            set.push(("pkA", json!(to_hex(k))));
        }
        for (k, v) in set {
            if o.insert(k.into(), v).is_some() {
                return Err(Error::Argument);
            }
        }
        Ok(o)
    }
}

impl Leased<'_> {
    /// The delivery of a deposit of `v` under `salt`, for the record's `anchor`: sealed to the request paid with this seed's
    /// `ρ` and creator memo, the empty form for a self-deposit. `seed_leg`: a hidden deposit's on an opening token, else zero.
    #[allow(clippy::too_many_arguments)]
    fn deposit_delivery(
        &self,
        set: PoolSet,
        t: &PqzPoolToken,
        payee: Option<&PqzPoolRequest>,
        v: u64,
        beta: bool,
        salt: [u8; 16],
        anchor: &Elem,
        seed_leg: Zeroizing<Word>,
    ) -> Result<Value> {
        let Some(r) = payee else {
            return Ok(
                json!({"kemScheme": 0, "kemCt": "0x", "sealedNote": "0x", "creatorMemo": "0x"}),
            );
        };
        let note = Note {
            v,
            beta,
            rho: self.deposit_rho(set, t, salt)?,
            deposit_no: POOL_NO_DEPOSIT,
            k: r.k,
            seed_leg,
        };
        let d = self.seal(r, t, note, anchor, &MemoId::Deposit(salt))?;
        Ok(
            json!({"kemScheme": 1, "kemCt": to_hex(&d.kem_ct), "sealedNote": to_hex(&d.sealed_note),
            "creatorMemo": to_hex(&d.creator_memo)}),
        )
    }
}

impl PqzPoolSpend {
    /// `t` the pool of `domain` and, for a single key, `by` the depositor's own (this handle's UA), a PQZ key holder.
    fn depositor(
        &self,
        t: &PqzPoolToken,
        domain: &PqzPoolDomain,
        by: Option<&PqzPoolSigner<'_>>,
    ) -> Result<()> {
        if (t.chain_uid, t.token) != (domain.chain_uid, domain.contract) {
            return Err(Error::Argument);
        }
        match by {
            None => Ok(()),
            // a slot signs over the attestation of what was built (the cosigner's calls)
            Some(PqzPoolSigner::Msig { .. }) => Err(Error::Argument),
            Some(s) if s.holder(&domain.chain_uid)? == self.0.ua => Ok(()),
            Some(_) => Err(Error::Argument),
        }
    }

    /// Step 1 of a hidden deposit of this handle's UA: proved, then, by a single key `by`, its `PqzAuth` signed (module
    /// doc); `by` `None` builds unsigned, for an `msig`. What the caller keeps: [`PqzPoolHiddenDeposit`]. An external signer is not
    /// checked to be of this handle's seed: of another, it pays for a note it cannot spend or recover (module doc).
    ///
    /// Nothing derived, sealed, proved or signed on: `PolicyRefused`, a shown term, payee or line that is not the build's;
    /// `PqzSetMismatch`, a pool or a `psid` not of this build; `PqzKeyMismatch`, a key that is not the one the token reads or not the
    /// account's; `TokenKeyExposureNotAccepted`, a token's own key without `accept`;
    /// `AnonRequestForeign`, `KemHashMismatch`, `KemCheck`, the request's; `UAPqzHolder`, a signer of a kind that holds no PQZ key;
    /// `Argument`, any other input. Then `Argument` for a balance below the amount and the fee, `Rng`, `KeyRevoked`,
    /// `InternalFault`.
    ///
    /// `modes.reads_agreed` is the caller's statement: this call cannot detect a wrong read, and one loses the deposit ([`PqzPoolModes`]).
    ///
    /// Only the spend handle has it, as every call of this module:
    /// ```compile_fail,E0599
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolFull::prove_and_sign_hidden_deposit;
    /// ```
    /// ```no_run
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolSpend::prove_and_sign_hidden_deposit;
    /// ```
    pub fn prove_and_sign_hidden_deposit(
        &self,
        a: &PqzPoolStep1Args<'_>,
        shown: &PqzPoolStep1Shown,
        by: Option<&PqzPoolSigner<'_>>,
    ) -> Result<PqzPoolHiddenDeposit> {
        self.hidden_deposit(a, shown, by, None)
    }

    fn hidden_deposit(
        &self,
        a: &PqzPoolStep1Args<'_>,
        shown: &PqzPoolStep1Shown,
        by: Option<&PqzPoolSigner<'_>>,
        given: Option<[u8; 16]>,
    ) -> Result<PqzPoolHiddenDeposit> {
        // one wallet: the pool handle, the PQZ key debited and the signer
        self.0.one_wallet(Some(a.key.store_id()))?;
        by.map_or(Ok(()), |s| self.signs_here(s))?;
        // public checks: what was shown is what is built, and every input parses
        agreed(a.modes.reads_agreed)?;
        let (set, m) = instance(a.token)?;
        let (t, uid) = (&a.terms, &a.token.chain_uid);
        shown_is(shown.terms == *t)?;
        t.checked()?;
        self.depositor(a.token, &t.pool, by)?;
        if t.depositor != self.0.ua {
            return Err(Error::Argument);
        }
        if let Some(r) = a.payee {
            r.payer_check(a.token, &PqzPoolPayout::Note)?;
        }
        shown_is(shown.payee == a.payee.map(payee_terms))?;
        let key_version = a.account.get("keyVersion").and_then(Value::as_u64);
        let key_version = key_version.ok_or(Error::Argument)?;
        let pqz_key_hash = pqz_key_hash(&a.key.pk())?;
        let vault = by.is_none().then_some((key_version, pqz_key_hash));
        let lines = deposit_lines(
            a.modes,
            a.payee.is_some(),
            true,
            t.relayed(),
            vault,
            None,
            None,
        );
        shown_is(shown.lines == lines)?;
        let pk_pool = sink_key(set, uid)?;
        let step1 = a.step1(&pk_pool)?;

        // the keys: the note, its delivery, the proof
        let salt = fresh_salt(given)?;
        let beta = a.modes.creator && a.payee.is_some();
        let dom = pool_dom(q_of(set), uid, &a.token.token);
        let (commitment, delivery) = self.0.leased(|l| {
            let pre = Zeroizing::new(l.precommitment(set, m, a.token, salt, a.payee)?);
            let c = step1_commitment(set, m, &dom, &pre, beta)?;
            let seed = match a.payee {
                Some(_) => step1.seed_leg(&salt, &pk_pool, l)?,
                None => Zeroizing::new([0; 32]),
            };
            let d = l.deposit_delivery(set, a.token, a.payee, t.amount, beta, salt, &c, seed)?;
            Ok((c, d))
        })?;
        let folded = delivery.clone();
        let fold = Box::new(move |m1: &Word| fold_memo_hash(m1, &commitment, &folded));
        let r = step1.prove(salt, fold)?;

        // the signature: over the struct of that statement and that proof
        let auth = pqz_auth_message(1, &r.stmt, &r.proof, &NamedAuditor::default())?;
        let record = PqzPoolDepositRecord::Hidden {
            auth: &auth,
            op_memo_hash: &r.m1,
            commitment: &commitment,
            delivery: &delivery,
        };
        let digest = self.own_deposit(a.token, &t.pool, &record, a.payee, a.modes.creator)?;
        shown_is(shown.terms.rebuilt(&auth)? == digest)?;
        let signature = by.map(|s| s.sign_auth(&digest)).transpose()?;
        Ok(PqzPoolHiddenDeposit {
            stmt: r.stmt,
            proof: r.proof,
            p: r.p,
            own_tag: r.own_tag,
            memo: r.memo,
            opening_auditor: r.opening_auditor,
            salt,
            commitment,
            delivery,
            op_memo_hash: r.m1,
            auth,
            digest,
            key_version,
            pqz_key_hash,
            signature,
        })
    }

    /// Step 2 of a hidden deposit this handle's UA made (PQP-0021, PQP-0091): the credit's digits and randomness recovered
    /// by re-encryption (nothing decrypted), the note rebuilt from the record's salt and proved into the tree under the
    /// label of `deposit_no`. Unsigned. The landed record and entry are all it takes: [`PqzPoolDepositComplete`].
    ///
    /// `PqzSetMismatch`, and `Argument` for words that do not parse, a location or a depositor not this handle's, and a memo
    /// of another length, before any key; then `Argument` for a creator memo or a commitment that is not this seed's under
    /// the entry's salt, a credit that is not this key's encryption to the sink, no proof; `Rng`, `KeyRevoked`,
    /// `InternalFault`.
    /// ```compile_fail,E0599
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolFull::prove_deposit_complete;
    /// ```
    /// ```no_run
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolSpend::prove_deposit_complete;
    /// ```
    pub fn prove_deposit_complete(
        &self,
        a: &PqzPoolCompleteArgs<'_>,
    ) -> Result<PqzPoolDepositComplete> {
        self.completed(a, prove_note_in)
    }

    /// Step 2 rebuilt from the seed and the chain's words, its proof `prove`'s: over the lease, the statement and the witness.
    pub(super) fn completed(
        &self,
        a: &PqzPoolCompleteArgs<'_>,
        prove: impl FnOnce(&Leased<'_>, &[u8], &SinkLeg, bool, &Elem) -> Result<Vec<u8>>,
    ) -> Result<PqzPoolDepositComplete> {
        self.0.one_wallet(Some(a.key.store_id()))?;
        let (t, d) = (a.token, a.domain);
        let (set, m) = instance(t)?;
        self.depositor(t, d, None)?;
        let s = a.key.sink_credit(a.credit)?;
        if (s.chain_id, s.chain_uid, s.token, s.from_ua)
            != (d.chain_id, d.chain_uid, d.contract, self.0.ua)
        {
            return Err(Error::Argument);
        }
        if a.creator_memo.is_some_and(|x| x.len() != POOL_CREATOR_MEMO) {
            return Err(Error::Argument);
        }

        self.0.leased(|l| {
            let (owner, beta) = match a.creator_memo {
                Some(x) => {
                    let id = MemoId::Deposit(s.salt);
                    l.memo_open(&t.chain_uid, &t.token, &id, x)?
                }
                None => (l.address(set, m, 0, 0)?, false),
            };
            // `LINEAGE`'s relation has β the constant 0 and does not read the witness's
            if beta && !a.creator {
                return Err(Error::Argument);
            }
            let dom = pool_dom(q_of(set), &t.chain_uid, &t.token);
            let pre = Zeroizing::new(l.precommitment_of(set, m, t, s.salt, &owner)?);
            if step1_commitment(set, m, &dom, &pre, beta)? != *a.commitment {
                return Err(Error::Argument);
            }
            let leg = a.key.sink_leg(&s, &sink_key(set, &t.chain_uid)?, l)?;
            let n = NoteInBuild {
                token: t,
                chain_id: u64_word(d.chain_id),
                creator: a.creator,
                deposit_no: a.deposit_no,
                valid_until_block: a.valid_until_block,
                ct: &s.ct,
            };
            let (stmt, note_in, leaf) = n.build(set, m, leg.amount, beta, &pre)?;
            let proof = prove(l, &stmt, &leg, beta, &pre)?;
            Ok(PqzPoolDepositComplete {
                stmt,
                proof,
                note_in,
                leaf,
            })
        })
    }

    /// The public deposit of this handle's UA, its delivery sealed here to the request paid, and by a single key `by` its
    /// `PqzPoolPublicDeposit` signed once `shown` ([`Expect::PqzPoolPublicDeposit`]) and `lines` ([`deposit_lines`]) are the
    /// build's (module doc); `by` `None` builds unsigned, for an `msig`. What the caller keeps:
    /// [`PqzPoolPublicDepositBuilt`]. An external signer is not checked to be of this handle's seed: of another, it pays for a note it
    /// cannot spend or recover (module doc). The refusals are [`PqzPoolSpend::prove_and_sign_hidden_deposit`]'s, before any key.
    /// `modes.reads_agreed` is the caller's statement: this call cannot detect a wrong read, and one loses the deposit ([`PqzPoolModes`]).
    /// ```compile_fail,E0599
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolFull::seal_and_sign_public_deposit;
    /// ```
    /// ```no_run
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolSpend::seal_and_sign_public_deposit;
    /// ```
    pub fn seal_and_sign_public_deposit(
        &self,
        a: &PqzPoolPublicArgs<'_>,
        shown: &Expect,
        lines: &[PqzPoolLine],
        by: Option<&PqzPoolSigner<'_>>,
    ) -> Result<PqzPoolPublicDepositBuilt> {
        self.public_deposit(a, shown, lines, by, None)
    }

    fn public_deposit(
        &self,
        a: &PqzPoolPublicArgs<'_>,
        shown: &Expect,
        lines: &[PqzPoolLine],
        by: Option<&PqzPoolSigner<'_>>,
        given: Option<[u8; 16]>,
    ) -> Result<PqzPoolPublicDepositBuilt> {
        by.map_or(Ok(()), |s| self.signs_here(s))?;
        agreed(a.modes.reads_agreed)?;
        let (t, d) = (a.token, a.domain);
        let (set, m) = instance(t)?;
        self.depositor(t, d, by)?;
        if let Some(r) = a.payee {
            r.payer_check(t, &PqzPoolPayout::Note)?;
        }
        let beta = a.modes.creator && a.payee.is_some();
        // the struct before its note: what the display names is compared on it, nothing derived yet
        let mut deposit = json!({"chainUid": to_hex(&t.chain_uid), "token": to_hex(&t.token),
            "depositor": to_hex(&self.0.ua), "denomination": a.denomination, "passed": u8::from(beta),
            "precommitment": pool_digest(&[0; 8]), "salt": to_hex(&[0; 16]),
            "delivery": {"kemScheme": 0, "kemCt": "0x", "sealedNote": "0x", "creatorMemo": "0x"},
            "batch": a.batch, "nonce": a.nonce, "validUntilBlock": a.valid_until_block});
        let Expect::PqzPoolPublicDeposit { payee, creator, .. } = shown else {
            return Err(Error::PolicyRefused);
        };
        shown_is(*payee == a.payee.map(payee_terms))?;
        shown_is(*creator == a.modes.creator)?;
        let want = deposit_lines(a.modes, a.payee.is_some(), false, false, None, None, None);
        shown_is(lines == want)?;
        confirmed(&d.typed_data("PqzPoolPublicDeposit", &deposit)?, shown)?;
        // no token lists a denomination of 0 (`PoolConfigInvalid`), so it always reverts (review MB-1)
        if a.denomination == 0 {
            return Err(Error::Argument);
        }

        let salt = fresh_salt(given)?;
        let (pre, delivery) = self.0.leased(|l| {
            let p = l.precommitment(set, m, t, salt, a.payee)?;
            let none = Zeroizing::new([0; 32]);
            let d = l.deposit_delivery(set, t, a.payee, a.denomination, beta, salt, &p, none)?;
            Ok((p, d))
        })?;
        deposit["salt"] = to_hex(&salt).into();
        deposit["precommitment"] = pool_digest(&pre);
        deposit["delivery"] = delivery;
        let record = PqzPoolDepositRecord::Public { deposit: &deposit };
        let digest = self.own_deposit(t, d, &record, a.payee, a.modes.creator)?;
        let signature = by
            .map(|s| self.sign_public_deposit(t, d, &deposit, a.payee, shown, s))
            .transpose()?;
        Ok(PqzPoolPublicDepositBuilt {
            deposit,
            digest,
            signature,
        })
    }
}

/// Step 2's statement, from public words and the note.
struct NoteInBuild<'a> {
    token: &'a PqzPoolToken,
    chain_id: Word,
    creator: bool,
    deposit_no: u32,
    valid_until_block: u64,
    /// the credit's `u ‖ v_t`, 64-bit lanes
    ct: &'a [u8],
}

impl NoteInBuild<'_> {
    /// `(statement, PqzPoolNoteIn, leaf)` of the note `(v, β, p)`.
    fn build(
        &self,
        set: PoolSet,
        m: PoolMatrix,
        v: u64,
        beta: bool,
        p: &Elem,
    ) -> Result<(Vec<u8>, Value, Elem)> {
        let t = self.token;
        let pi = pool_dom(q_of(set), &t.chain_uid, &t.token);
        let label = Trees::new(set, m, &t.chain_uid, &t.token).label(self.deposit_no);
        let leaf = note_leaf(set, m, &pi, v, beta, &label, p)?;
        let args = json!({"chainUid": to_hex(&t.chain_uid), "token": to_hex(&t.token),
            "depositNo": self.deposit_no, "leaf": pool_digest(&leaf), "validUntilBlock": self.valid_until_block});
        let c = step1_commitment(set, m, &pi, p, beta)?;
        let stmt = note_in_statement(t, self.chain_id, self.creator, &args, &c, self.ct)?;
        Ok((stmt, args, leaf))
    }
}

/// Op 8's statement of the `PqzPoolNoteIn` `op`: `c` the deposit record's commitment, `ct` the credit's `u ‖ v_t` in 64-bit lanes.
/// The prover's builder and a verifier request's (`verdict`).
pub(super) fn note_in_statement(
    t: &PqzPoolToken,
    chain_id: Word,
    creator: bool,
    op: &Value,
    c: &Elem,
    ct: &[u8],
) -> Result<Vec<u8>> {
    let (set, m) = instance(t)?;
    let deposit_no = u32::try_from(number(op, "depositNo")?).map_err(|_| Error::Argument)?;
    let f = Flags {
        a: false,
        c: creator,
        l: false,
        u: false,
    };
    let (u, v_t) = ct.split_at_checked(PK_BYTES).ok_or(Error::Argument)?;
    let stmt = PoolStmt {
        header: header(t, chain_id, (PoolName::NoteIn, f), "PqzPoolNoteIn", op)?,
        body: Body::NoteIn(NoteIn {
            pi: pool_dom(q_of(set), &t.chain_uid, &t.token),
            label: Trees::new(set, m, &t.chain_uid, &t.token).label(deposit_no),
            c: *c,
            cm: digest_elem(op.get("leaf").ok_or(Error::Argument)?)?,
            pk_pool: elem_of(&sink_key(set, &t.chain_uid)?),
            u: elem_of(u),
            v_t: elem_of(v_t).try_into().map_err(|_| Error::Argument)?,
        }),
    };
    stmt.encode().map_err(|_| Error::Argument)
}

/// Step 2's proof; the witness wipes itself.
#[cfg(not(feature = "pqz-set-n2816-kmax65536"))]
fn prove_note_in(
    l: &Leased<'_>,
    stmt: &[u8],
    leg: &SinkLeg,
    beta: bool,
    p: &Elem,
) -> Result<Vec<u8>> {
    use pqz_ffi::pool::{d8, NoteInWit, Wit};
    let (r, e1, e2) = leg.short()?;
    let wit = Wit::NoteIn(NoteInWit {
        r,
        e1,
        e2,
        digits: pqz_ffi::selftest::digits(leg.amount).map(u64::from),
        beta: u64::from(beta),
        p: d8(p),
    });
    l.prove(OP_NOTE_IN, stmt, &wit)
}

/// A build without a pool has none (its `instance` refused before).
#[cfg(feature = "pqz-set-n2816-kmax65536")]
fn prove_note_in(_: &Leased<'_>, _: &[u8], leg: &SinkLeg, _: bool, _: &Elem) -> Result<Vec<u8>> {
    let _ = (OP_NOTE_IN, leg.short()?);
    Err(Error::PqzSetMismatch)
}

/// What a cosigner signs over: the verified attestation of a deposit (role 1), `by` a slot of the attested `msig`.
/// `(the deposit's signed digest, the payee bound, the attesting member)`, else `Argument`.
pub(super) fn attested(
    v: &PqzPoolCustodyVerified,
    chain_uid: &Word,
    by: &PqzPoolSigner<'_>,
) -> Result<(Word, Option<PqzPoolPayee>, Word)> {
    let PqzPoolVerifiedRecord::Deposit { digest, payee } = v.record() else {
        return Err(Error::Argument);
    };
    if !matches!(by, PqzPoolSigner::Msig { .. }) || by.holder(chain_uid)? != v.msig() {
        return Err(Error::Argument);
    }
    Ok((*digest, *payee, v.member()))
}

/// An `msig` slot's signature of the step 1 whose statement and proof are `stmt` and `proof` (the transaction's), over
/// `verified`, `custody_check`'s answer for that same deposit: the `PqzAuth` rebuilt from them with the shown terms has the
/// attested digest, the payee shown is the one the attestation binds, and the lines name the attesting member, the modes the
/// cosigner read, the amount as checked or as stated only ([`PqzPoolAmount`]), and the vault entry of the transaction's
/// `key_version` (which the token holds to the statement's key).
/// `key`: the group's PQZ key of that version, of the wallet store of `by` (an external signer's is its caller's), when this
/// cosigner holds it: the amount is recovered from the statement (nothing is decrypted) and must be the one shown. `None`: the
/// amount is confirmed as the building member's word.
/// Nothing signed on a refusal: `UAPqzHolder`; `PqzSetMismatch` for a statement of another build's relation; `PqzKeyMismatch` for a
/// `key` of another class or scope than the statement's token reads; `KeyRevoked` for a `key` of a locked wallet; `Argument` for an
/// attestation of another role or `msig`, a single key, a statement or a proof that is none, a statement whose chain words are not the
/// shown domain's, the sink as the beneficiary shown, a `key` of another store, another key or version; `PolicyRefused` for an amount
/// that is not the statement's or a ciphertext not made from the key's seed, or for a deposit that is not the attested one and for any
/// shown term, payee or line that differs. That one `PolicyRefused` covers a false amount and a changed shown term alike:
/// [`hidden_deposit_amount`] tells the two apart, for this cosigner alone.
///
/// `modes.reads_agreed` is the cosigner's own statement: this call cannot detect a wrong read, and one loses the deposit ([`PqzPoolModes`]).
#[allow(clippy::too_many_arguments)]
pub fn cosign_hidden_deposit(
    stmt: &[u8],
    proof: &[u8],
    key_version: u64,
    key: Option<PqzHolderKey<'_>>,
    modes: PqzPoolModes,
    shown: &PqzPoolStep1Shown,
    verified: &PqzPoolCustodyVerified,
    by: &PqzPoolSigner<'_>,
) -> Result<PqzPoolSignature> {
    agreed(modes.reads_agreed)?;
    // no proof, no signature: an attested empty proof can never land (Codex part A B-2)
    some_proof(proof)?;
    shown.terms.checked()?;
    let (digest, payee, member) = attested(verified, &shown.terms.pool.chain_uid, by)?;
    let auth = pqz_auth_message(1, stmt, proof, &NamedAuditor::default())?;
    step1_system(&word(&auth, "psid")?)?;
    shown_is(shown.terms.rebuilt(&auth)? == digest)?;
    // the statement's own header too, so no word the shown terms replace goes unread (Codex part A B-1, review F5)
    let d = &shown.terms.pool;
    shown_is(
        pqz_auth_typed_data(&d.contract, d.chain_id, &d.chain_uid, &auth)?.digest()? == digest,
    )?;
    shown_is(shown.payee == payee)?;
    let pk_f = stmt.get(HEADER_BYTES..HEADER_BYTES + PK_BYTES);
    let vault = (key_version, pqz_key_hash(pk_f.ok_or(Error::Argument)?)?);
    let lines = deposit_lines(
        modes,
        payee.is_some(),
        true,
        shown.terms.relayed(),
        Some(vault),
        Some(member),
        Some(PqzPoolAmount {
            amount: shown.terms.amount,
            checked: key.is_some(),
        }),
    );
    shown_is(shown.lines == lines)?;
    // the key last, once every public term is the shown one; its lease ends before the signer is asked
    if let Some(k) = key {
        for s in by.stores() {
            one_store(k.store_id(), s)?;
        }
        shown_is(hidden_deposit_amount(stmt, k)?.amount == shown.terms.amount)?;
    }
    by.sign_auth(&digest)
}

/// An `msig` slot's signature of the `PqzPoolPublicDeposit` `deposit` (the transaction's, every field by name), over
/// `verified` as [`cosign_hidden_deposit`]: the struct rebuilt with `shown` has the attested digest, the payee shown is the
/// one bound, the lines name the attesting member. The refusals are the same.
///
/// `modes.reads_agreed` is the cosigner's own statement: this call cannot detect a wrong read, and one loses the deposit ([`PqzPoolModes`]).
pub fn cosign_public_deposit(
    domain: &PqzPoolDomain,
    deposit: &Value,
    modes: PqzPoolModes,
    shown: &Expect,
    lines: &[PqzPoolLine],
    verified: &PqzPoolCustodyVerified,
    by: &PqzPoolSigner<'_>,
) -> Result<PqzPoolSignature> {
    agreed(modes.reads_agreed)?;
    let (digest, bound, member) = attested(verified, &domain.chain_uid, by)?;
    let td = domain.typed_data("PqzPoolPublicDeposit", deposit)?;
    let Expect::PqzPoolPublicDeposit {
        payee,
        creator,
        denomination,
        ..
    } = shown
    else {
        return Err(Error::PolicyRefused);
    };
    shown_is(confirmed(&td, shown)? == digest)?;
    // no token lists a denomination of 0 (review MB-1); the shown `u64`, which `confirmed` holds to the struct's word in any
    // JSON form (X-1)
    if *denomination == 0 {
        return Err(Error::Argument);
    }
    shown_is(*payee == bound)?;
    shown_is(*creator == modes.creator)?;
    let want = deposit_lines(
        modes,
        bound.is_some(),
        false,
        false,
        None,
        Some(member),
        None,
    );
    shown_is(lines == want)?;
    by.sign(&digest)
}

/// Test-only entry points (feature `vectors`, never in a release build): a deposit at a given salt, step 2's statement over
/// a row's words.
#[cfg(feature = "vectors")]
mod vectors {
    use super::*;

    impl PqzPoolSpend {
        /// [`PqzPoolSpend::prove_and_sign_hidden_deposit`] at `salt`.
        pub fn vectors_sign_hidden_deposit(
            &self,
            a: &PqzPoolStep1Args<'_>,
            shown: &PqzPoolStep1Shown,
            by: Option<&PqzPoolSigner<'_>>,
            salt: [u8; 16],
        ) -> Result<PqzPoolHiddenDeposit> {
            self.hidden_deposit(a, shown, by, Some(salt))
        }

        /// [`PqzPoolSpend::seal_and_sign_public_deposit`] at `salt`.
        pub fn vectors_sign_public_deposit_at(
            &self,
            a: &PqzPoolPublicArgs<'_>,
            shown: &Expect,
            lines: &[PqzPoolLine],
            by: Option<&PqzPoolSigner<'_>>,
            salt: [u8; 16],
        ) -> Result<PqzPoolPublicDepositBuilt> {
            self.public_deposit(a, shown, lines, by, Some(salt))
        }
    }

    /// Step 2's `(statement, PqzPoolNoteIn, leaf)` over the credit `ct` (`u ‖ v_t`) for the note `(v, beta, p)`, the header's
    /// chain id the row's whole word.
    #[allow(clippy::too_many_arguments)]
    pub fn vectors_pqz_pool_note_in(
        t: &PqzPoolToken,
        chain_id: [u8; 32],
        creator: bool,
        deposit_no: u32,
        valid_until_block: u64,
        ct: &[u8],
        (v, beta, p): (u64, bool, &Elem),
    ) -> Result<(Vec<u8>, Value, Elem)> {
        let (set, m) = instance(t)?;
        let n = NoteInBuild {
            token: t,
            chain_id,
            creator,
            deposit_no,
            valid_until_block,
            ct,
        };
        n.build(set, m, v, beta, p)
    }

    /// `pk_pool` of the chain `chain_uid` at the build's set.
    pub fn vectors_pqz_pool_sink_key(chain_uid: &[u8; 32]) -> Result<Vec<u8>> {
        sink_key(super::super::wire::pool_set()?, chain_uid)
    }
}
#[cfg(feature = "vectors")]
pub use vectors::{vectors_pqz_pool_note_in, vectors_pqz_pool_sink_key};
