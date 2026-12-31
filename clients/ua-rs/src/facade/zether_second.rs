// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! A payment with a second auditor C on a Zether token (spec 2026-12-27-second-auditor): the builders from a balance (SAU-0010,
//! SAU-0012, SAU-0031), C's reader (SAU-0040, SAU-0042), its disclosure (SAU-0050) and the check a member of an `msig` C makes. The
//! payments from the pool are `wallet`'s ([`crate::wallet::ZetherPoolSpend::withdraw_second_auditor`] and
//! `pay_with_tax_second_auditor`); the proofs and every cipher are `zether-prover`'s.
//!
//! **Building.** C and its key are the caller's, as the payees are: the key is held to the UA here, and C is refused as a party of the
//! payment, before the sender's key is used. A payment with C and without the state's auditor's copies is an opt-out like any other
//! (SAU-0003), whoever C is. What a build returns goes to the token directly ([`ZetherProvenSecond::direct_calldata`]), its binding then
//! the digest of the state's auditor and its check flag, or signed as `UAZetherTransferSecondAuditor` or
//! `UAZetherPayWithTaxSecondAuditor` through `sign_scaas` and [`crate::wallet::entries::entry`], C's copies the entry's `cAud2`.
//!
//! **Reading.** C's reader takes raw storage words of a named place (ARCH-POS-0013), as `facade::zether`'s commands do; this crate reads
//! no chain. `zether_prover::aud2_state` holds the words to every condition of SAU-0040 before the key is used: the record names this
//! key's UA, the entry is in this UA's list at its index, the origin gives this `ref`, the stored layout is the one the record's form
//! names. That the words are the token's at a final block, and that enough nodes agree on them, is the reading layer's duty. Every
//! refusal is `Argument`; a fault of the device is told apart, so that it is never taken for an answer about the record.
//!
//! UNAUDITED.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)]

use super::tax_read::{KemCache, TaxPayment};
use super::zether::{prover_error, run_error, ZetherKey, CMD_DEPTH, CMD_MAX};
use super::zether_tax::{
    g1, point, AuditorKey, ZetherAuditorRead, ZetherBuildRead, ZetherProvenTax, ZetherTaxDebit,
    ZetherTaxError,
};
use crate::wallet::entries::abi_call;
use crate::wallet::{bounded, from_hex, to_hex, Error, Result};
use rand_core::OsRng;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use zether_prover::aud2::{self, SecondPayment};
use zether_prover::bulletproofs::Gens;
use zether_prover::curve::{encode_point, Bls12381, G};
use zether_prover::envelope::NamedAuditor;
use zether_prover::state;
use zether_prover::zether::{Binding, Header, TransferMode, MAX_RECIPIENTS};

type Word = [u8; 32];
const KIND: u16 = 0x0141;
/// The kind of C's opening among a Zether token's disclosures (SAU-0050).
pub const SECOND_AUDITOR_OPENING: u8 = 4;

/// The second auditor of a credit, of a payment's own record: who it is, whether the state's auditor has its copy too, and the
/// commitment to the payment's reference, 0 for none (SAU-0070).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecondAuditorOf {
    pub ua: Word,
    pub state_copy: bool,
    pub pay_id: Word,
}

impl SecondAuditorOf {
    /// Of the payment to a receiver `p` holds; `None` for one without a second auditor. A reference that was not read is no 0.
    pub(crate) fn of(p: &state::Prepared) -> Result<Option<Self>> {
        let Some(s) = p.second() else {
            return Ok(None);
        };
        Ok(Some(Self {
            ua: s.ua,
            state_copy: s.state_copy,
            pay_id: p.second_pay_id().ok_or(Error::InternalFault)?,
        }))
    }
}

/// C's key as a point: the key its UA is the hash of, and C no party of the payment. `parties` holds the state's auditor only where it
/// has its copy.
pub(crate) fn second_key(
    c: &AuditorKey,
    parties: &[Word],
) -> core::result::Result<G<Bls12381>, ZetherTaxError> {
    let ua = crate::derive_ua(KIND, c.y, false).map_err(Error::from)?;
    if c.ua == [0; 32] || ua != c.ua {
        return Err(ZetherTaxError::Input(
            "the second auditor's key is not its UA's",
        ));
    }
    if parties.contains(&c.ua) {
        return Err(ZetherTaxError::Input(
            "the second auditor is a party of the payment",
        ));
    }
    Ok(point(c.y)?)
}

/// The auditor's copies of a payment: who they are for, and under which check flag (ABS-0001); `None` without them.
fn state_auditor<'a>(
    read: ZetherAuditorRead<'a>,
    audited: bool,
    check: u8,
) -> Result<Option<AuditorKey<'a>>> {
    let a = match read {
        ZetherAuditorRead::Off => None,
        ZetherAuditorRead::Optional(a) => audited.then_some(a),
        ZetherAuditorRead::Required(a) => Some(a),
    };
    if check > 2 || (a.is_none() && check != 0) {
        return Err(Error::Argument);
    }
    match a {
        Some(a) if crate::derive_ua(KIND, a.y, false)? != a.ua => Err(Error::Argument),
        a => Ok(a),
    }
}

/// What a direct call binds, or the word of the envelope that relays it (SAU-0031).
pub(crate) fn second_binding(envelope: Option<Word>, auditor: Word, check: u8) -> Binding {
    match envelope {
        Some(w) => Binding::Relayed(w),
        None => Binding::Unwrap(aud2::direct_binding(&NamedAuditor { ua: auditor, check })),
    }
}

/// A payee of a transfer: its UA, its Zether key as read (128 bytes), and the amount; 0 for a decoy.
#[derive(Clone, Copy)]
pub struct SecondPayee<'a> {
    pub ua: Word,
    pub y: &'a [u8],
    pub amount: u64,
}

/// A transfer with a second auditor from this key's balance, everything it encrypts to as one read gave it.
#[derive(Clone)]
pub struct SecondTransfer<'a> {
    /// The token the keys were read at; the account's words must name the same.
    pub chain_id: u64,
    pub chain_uid: Word,
    pub token: [u8; 20],
    /// The account's raw words, as `checkBalance` takes them.
    pub account: &'a [u8],
    /// 1 to 16.
    pub payees: &'a [SecondPayee<'a>],
    /// The state's auditor of the payment, by the token's mode; `audited` is the payer's choice where the mode leaves one.
    pub auditor: ZetherAuditorRead<'a>,
    pub audited: bool,
    /// `auditorCheck` (ABS-0001): 0 to 2, 0 without the copies.
    pub auditor_check: u8,
    /// C.
    pub second: AuditorKey<'a>,
    /// `metaPayId` of the payment's reference, 0 for none.
    pub pay_id: Word,
    /// `recordMode` 1: the entry kept in the token's storage; else 0, in a contract of its own beside the sender's memo.
    pub inline: bool,
    /// Per payee, the token's; 0 for one payee (SAU-0003).
    pub decoy_fee: u64,
    /// The public fee and who is paid it.
    pub fee: u64,
    pub beneficiary: Word,
    pub valid_until_block: u64,
    /// The envelope's word of a relayed payment; `None`: a direct one.
    pub envelope_binding: Option<Word>,
    /// [`zether_prover::zether::ua_signer_gas`] of the relayed envelope's signer kind.
    pub signer_gas: u64,
    /// The chain's cap on a transaction's regular gas, `None` on a chain without one.
    pub tx_gas_cap: Option<u64>,
}

/// A proven transfer with a second auditor: public bytes only.
#[derive(Clone, PartialEq, Eq)]
pub struct ZetherProvenSecond {
    statement: Vec<u8>,
    proof: Vec<u8>,
    entry_ref: Word,
    args: Value,
    second_args: Value,
    direct: bool,
}
impl core::fmt::Debug for ZetherProvenSecond {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ZetherProvenSecond")
    }
}
impl ZetherProvenSecond {
    pub fn statement(&self) -> &[u8] {
        &self.statement
    }
    pub fn proof(&self) -> &[u8] {
        &self.proof
    }
    /// The reference the token keeps the entry under.
    pub fn entry_ref(&self) -> Word {
        self.entry_ref
    }
    /// The entry's `ZetherMulti` by its field names.
    pub fn args(&self) -> &Value {
        &self.args
    }
    /// The entry's `ZetherSecondAuditorArgs`: `cAud2` is the signed entry's one unsigned extra, every other member a field of
    /// `UAZetherTransferSecondAuditor`.
    pub fn second_args(&self) -> &Value {
        &self.second_args
    }
    /// The call of the direct entry. `Argument` for a payment built for an envelope: the token refuses its proof there.
    pub fn direct_calldata(&self) -> Result<Vec<u8>> {
        direct(
            self.direct,
            "mtxConfidentialTransferSecondAuditor",
            ["ZetherMulti", "ZetherSecondAuditorArgs"],
            [&self.args, &self.second_args],
            &self.proof,
        )
    }
}

fn direct(
    built: bool,
    name: &str,
    tys: [&str; 2],
    [args, second]: [&Value; 2],
    proof: &[u8],
) -> Result<Vec<u8>> {
    if !built {
        return Err(Error::Argument);
    }
    let proof = json!(to_hex(proof));
    let [t, a] = tys;
    abi_call(name, &[t, a, "bytes"], &[args, second, &proof])
}

/// A proven taxed payment with a second auditor, which has a copy of the payee's leg alone (SAU-0002).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZetherProvenTaxSecond {
    pub(crate) tax: ZetherProvenTax,
    pub(crate) second_args: Value,
    pub(crate) direct: bool,
}
impl ZetherProvenTaxSecond {
    /// The payment itself: its statement and proof are this entry's, not the built entry's.
    pub fn tax(&self) -> &ZetherProvenTax {
        &self.tax
    }
    /// The entry's `ZetherTaxSecondAuditorArgs`, as [`ZetherProvenSecond::second_args`].
    pub fn second_args(&self) -> &Value {
        &self.second_args
    }
    /// As [`ZetherProvenSecond::direct_calldata`].
    pub fn direct_calldata(&self) -> Result<Vec<u8>> {
        direct(
            self.direct,
            "mtxConfidentialPayWithTaxSecondAuditor",
            ["ZetherTaxPay", "ZetherTaxSecondAuditorArgs"],
            [self.tax.args(), &self.second_args],
            self.tax.proof(),
        )
    }
}

/// An amount C reads: its value, or that it is above the bound the device was given.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SecondAmount {
    Value(u64),
    AboveBound,
}
impl core::fmt::Debug for SecondAmount {
    /// The variant, never the amount.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Value(_) => "Value(..)",
            Self::AboveBound => "AboveBound",
        })
    }
}

/// What C learns of one payment (SAU-0042). A payment from the pool has no payer to tell.
#[derive(Clone, PartialEq, Eq)]
pub struct SecondAuditorRead {
    /// The chain and the token the request named.
    pub chain_uid: Word,
    pub token: [u8; 20],
    /// SAU-0077: the location is as the caller gave it, held to nothing in the entry: a pool payout's reference is its nullifier, which
    /// names no chain and no token. `false`: the entry's reference is recomputed over them.
    pub location_as_given: bool,
    pub entry_ref: Word,
    /// The block the payment landed in.
    pub landed_block: u64,
    /// The payer and its `sendCounter`, from the entry's origin.
    pub payer: Option<(Word, u64)>,
    /// 0: the payer gave no reference.
    pub pay_id: Word,
    /// The payees whose leg C has a copy of, each with its amount.
    pub legs: Vec<(Word, SecondAmount)>,
}
impl core::fmt::Debug for SecondAuditorRead {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecondAuditorRead { .. }")
    }
}

/// One of C's copies as the checked record holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecondCopy {
    pub payee: Word,
    /// `C_aud2`, 128 bytes.
    pub c: Vec<u8>,
    /// `D_aud`, 128 bytes.
    pub d: Vec<u8>,
}

/// An entry that passed every check of C's reader, nothing decrypted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecondChecked {
    /// As [`SecondAuditorRead`]'s.
    pub chain_uid: Word,
    pub token: [u8; 20],
    pub location_as_given: bool,
    pub entry_ref: Word,
    pub landed_block: u64,
    pub payer: Option<(Word, u64)>,
    pub pay_id: Word,
    pub copies: Vec<SecondCopy>,
}

/// C's opening of one copy (SAU-0050): the entry of the token's disclosure view it is for, and the proof's bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct SecondAuditorDisclosure {
    /// As [`SecondAuditorRead`]'s: what the opening binds, and whether nothing in the entry holds it to them.
    pub chain_uid: Word,
    pub token: [u8; 20],
    pub location_as_given: bool,
    pub entry_ref: Word,
    pub index: u64,
    pub amount: u64,
    /// `abi.encode(bytes Yc, bytes A1, bytes A2, uint256 z)`, of the kind [`SECOND_AUDITOR_OPENING`].
    pub opening: Vec<u8>,
}
impl core::fmt::Debug for SecondAuditorDisclosure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecondAuditorDisclosure { .. }")
    }
}

fn prepared(cmd: &str, y: &[u8], words: &[u8]) -> Result<state::Prepared> {
    let v = bounded::json(words, CMD_MAX, CMD_DEPTH)?;
    state::prepare(cmd, &v, &point(y)?).map_err(|_| Error::Argument)
}

/// The check a member of an `msig` C makes on its own read (SAU-0040): `y` the group's public key, `words` as
/// [`ZetherKey::read_second_auditor`]'s. It gives the copies of an entry that passed every check of the reader and of nothing else. No
/// client decrypts by shares (PLANNED): it states no amount, and a member learns that the entry is the group's and of its form. The
/// location is the caller's word as the reader's is. Public data only. UNAUDITED.
pub fn check_second_auditor(y: &[u8], words: &[u8]) -> Result<SecondChecked> {
    let p = prepared("secondAuditorRead", y, words)?;
    let r = p.second_read().ok_or(Error::InternalFault)?;
    let copies = r.copies.iter().map(|(payee, ct)| SecondCopy {
        payee: *payee,
        c: encode_point::<Bls12381>(&ct.c),
        d: encode_point::<Bls12381>(&ct.d),
    });
    Ok(SecondChecked {
        chain_uid: p.chain_uid(),
        token: p.token(),
        location_as_given: r.second.pool(),
        entry_ref: r.reference,
        landed_block: r.second.landed_block,
        payer: r.payer,
        pay_id: r.pay_id,
        copies: copies.collect(),
    })
}

impl ZetherKey {
    /// The transfer `p` with C's copy on every leg. Every refusal but the balance's and the chain's gas cap comes before the key is used,
    /// with nothing drawn or encrypted. `Argument`: words that are not this account's on `p`'s token, a key that is not its UA's, C among
    /// the parties, no payee, more than 16 or one named twice, a decoy fee on one payee, fees whose sum is no amount, an
    /// `auditor_check` past 2 or one without the copies.
    pub fn prove_transfer_second_auditor(&self, p: &SecondTransfer) -> Result<ZetherProvenSecond> {
        let auditor = state_auditor(p.auditor, p.audited, p.auditor_check)?;
        let distinct: BTreeSet<_> = p.payees.iter().map(|l| l.ua).collect();
        let fees = p.payees.len() as u128 * u128::from(p.decoy_fee) + u128::from(p.fee);
        if !(1..=MAX_RECIPIENTS).contains(&p.payees.len())
            || distinct.len() != p.payees.len()
            || u64::try_from(fees).is_err()
        {
            return Err(Error::Argument);
        }
        let mut parties = vec![self.ua()];
        let mut recipients = Vec::with_capacity(p.payees.len());
        for l in p.payees {
            if crate::derive_ua(KIND, l.y, false)? != l.ua {
                return Err(Error::Argument);
            }
            parties.push(l.ua);
            recipients.push((point(l.y)?, l.amount));
        }
        parties.extend(auditor.map(|a| a.ua));
        let y_c = second_key(&p.second, &parties).map_err(|e| match e {
            ZetherTaxError::Wallet(e) => e,
            _ => Error::Argument,
        })?;
        let words = self.prepared_words("checkBalance", p.account)?;
        let here = (words.chain_id(), words.chain_uid(), words.token());
        if here != (p.chain_id, p.chain_uid, p.token)
            || (p.beneficiary == [0; 32] && p.fee != 0)
            || (p.payees.len() == 1 && p.decoy_fee != 0)
        {
            return Err(Error::Argument);
        }
        let named = auditor.map_or([0; 32], |a| a.ua);
        let y_a = auditor.map_or(Ok(G::<Bls12381>::default()), |a| point(a.y))?;
        let (st, proof, w) = self.with_key(|k| {
            let (acc, balance) = state::debit(&words, k).map_err(run_error)?;
            let build = SecondPayment {
                header: Header {
                    chain_id: p.chain_id,
                    chain_uid: p.chain_uid,
                    token: p.token,
                    binding: second_binding(p.envelope_binding, named, p.auditor_check),
                    send_counter: acc.send_counter,
                    acc_seq: acc.acc_seq,
                    fee: p.fee,
                    beneficiary: p.beneficiary,
                    amount: 0,
                    recipient: [0; 32],
                    salt: [0; 16],
                    memo_hash: [0; 32],
                    valid_until_block: p.valid_until_block,
                },
                decoy_fee: p.decoy_fee,
                mode: if p.inline {
                    TransferMode::Bundle
                } else {
                    TransferMode::Hash
                },
                recipients,
                y_a,
                y_c,
                pay_id: p.pay_id,
                acc: acc.acc,
                balance,
                signer_gas: p.signer_gas,
                tx_gas_cap: p.tx_gas_cap,
            };
            aud2::prove_transfer_second(&Gens::new(), k, &build, &mut OsRng).map_err(prover_error)
        })?;
        let h = &st.multi.header;
        let payload = st.multi.payload(p.decoy_fee, &w.memo);
        let args = zether_prover::typed::multi_args(&payload, &h.beneficiary)
            .map_err(|_| Error::InternalFault)?;
        let entry_ref = zether_prover::schnorr::entry_ref(
            h.chain_id,
            &h.chain_uid,
            &h.token,
            &self.ua(),
            h.send_counter,
        );
        let copies: Vec<Value> = st.c_aud2.iter().map(g1).collect();
        Ok(ZetherProvenSecond {
            statement: st.encode(),
            proof: proof.encode(),
            entry_ref,
            args,
            direct: p.envelope_binding.is_none(),
            second_args: json!({"cAud2": copies, "auditorUA": to_hex(&named),
                "auditorCheck": p.auditor_check, "secondAuditorUA": to_hex(&p.second.ua), "payId": to_hex(&p.pay_id),
                "recordMode": u8::from(p.inline)}),
        })
    }

    /// [`ZetherKey::prove_tax_payment`] with a copy of the payee's leg for `second`; its refusals, then `Input` for a key that is not
    /// C's and for C among the parties, all before the key is used.
    pub fn prove_tax_payment_second_auditor(
        &self,
        d: &ZetherTaxDebit,
        r: &ZetherBuildRead,
        pay: &TaxPayment,
        second: &AuditorKey,
        cache: &mut KemCache,
    ) -> core::result::Result<ZetherProvenTaxSecond, ZetherTaxError> {
        let (tax, copy) = self.tax_payment(d, r, pay, cache, Some(second))?;
        let auditor = to_hex(&tax.shown().auditor);
        let second_args = json!({"cAud2": copy.ok_or(Error::InternalFault)?, "auditorUA": auditor,
            "auditorCheck": d.auditor_check, "secondAuditorUA": to_hex(&second.ua)});
        Ok(ZetherProvenTaxSecond {
            tax,
            second_args,
            direct: d.envelope_binding.is_none(),
        })
    }

    /// What this key, as C, learns of the entry `words` hold (`secondAuditorRead`'s, [`zether_prover::aud2_state`]). `Argument`, before
    /// the key is used, for words that fail a condition of SAU-0040. `chainUid` and `token` are required, and whoever calls this answers
    /// for them (SAU-0077): the answer returns them, and for a payment from the pool marks them as given, for nothing in the entry names
    /// them. The answer is C's own read and no statement to anyone else, which is [`ZetherKey::disclose_second_auditor`]'s proof.
    pub fn read_second_auditor(&self, words: &[u8]) -> Result<SecondAuditorRead> {
        let p = prepared("secondAuditorRead", &self.y(), words)?;
        let r = p.second_read().ok_or(Error::InternalFault)?;
        let out = self.with_key(|k| state::run(&p, k, &mut OsRng).map_err(run_error))?;
        let amounts = out.get("legs").and_then(Value::as_array);
        let amounts = amounts.ok_or(Error::InternalFault)?.iter().map(amount_of);
        Ok(SecondAuditorRead {
            chain_uid: p.chain_uid(),
            token: p.token(),
            location_as_given: r.second.pool(),
            entry_ref: r.reference,
            landed_block: r.second.landed_block,
            payer: r.payer,
            pay_id: r.pay_id,
            legs: (r.copies.iter().map(|c| c.0).zip(amounts))
                .map(|(ua, a)| Ok((ua, a?)))
                .collect::<Result<_>>()?,
        })
    }

    /// C's opening of its copy on the leg `index` of `words` (`secondAuditorDisclose`'s: the reader's and `index`), made only after every
    /// check of the reader; `Argument` whatever the refusal. The location is the caller's word as the reader's is (SAU-0077): the opening
    /// binds it, and whoever calls this answers for it.
    pub fn disclose_second_auditor(&self, words: &[u8]) -> Result<SecondAuditorDisclosure> {
        let p = prepared("secondAuditorDisclose", &self.y(), words)?;
        let r = p.second_read().ok_or(Error::InternalFault)?;
        let (entry_ref, pool) = (r.reference, r.second.pool());
        let out = self.with_key(|k| state::run(&p, k, &mut OsRng).map_err(run_error))?;
        let index = out.get("index").and_then(Value::as_u64);
        let opening = out.get("opening").and_then(Value::as_str);
        let SecondAmount::Value(amount) = amount_of(&out)? else {
            return Err(Error::Argument);
        };
        Ok(SecondAuditorDisclosure {
            chain_uid: p.chain_uid(),
            token: p.token(),
            location_as_given: pool,
            entry_ref,
            index: index.ok_or(Error::InternalFault)?,
            amount,
            opening: opening.and_then(from_hex).ok_or(Error::InternalFault)?,
        })
    }
}

fn amount_of(x: &Value) -> Result<SecondAmount> {
    if x.get("aboveBound").is_some() {
        return Ok(SecondAmount::AboveBound);
    }
    let a = x.get("amount").and_then(Value::as_str);
    let a = a.and_then(|a| a.parse().ok()).ok_or(Error::InternalFault)?;
    Ok(SecondAmount::Value(a))
}
