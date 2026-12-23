// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The production reader of a taxed payment (spec 2026-12-22-zether-taxed-payment, ZTX-0023): a receiver starts from its key,
//! the token and `taxedCreditAt(ua, pendingSeq)`, and reads the buyer, the class, the parties and its own leg from what the
//! views `taxedEntry`, `transferEntry` and `payEnvelope` answer. It decrypts only the leg it is handed as read from contract
//! state, where the verified proof shows it well formed (ARCH-POS-0013). The sender's own recovery is the built one
//! (`recoverTransfer`: the record is a multi-recipient one) with [`reopen`] for its envelopes. UNAUDITED.

use zeroize::Zeroizing;

use crate::curve::{decode_point, point_len, secret_mul, ua_of, ZCurve, G};
use crate::elgamal::{cached_table, BsgsParams};
use crate::keys::ZetherKey;
use crate::schnorr::entry_ref;
use crate::tax::MAX_TAX_CLASS;
use crate::tax_build::{
    open_envelope, reopen_envelope, seed_pay, EnvelopeContext, PayRef, Role, FAMILY_ZETHER_POOL,
};
use crate::zether::{Binding, Header};
use crate::ZError;

/// The token a view was read from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenAt {
    pub chain_id: u64,
    pub chain_uid: [u8; 32],
    pub token: [u8; 20],
}

/// `taxedEntry(entryRef)`, without the envelopes' data address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaxedEntry {
    pub from_ua: [u8; 32],
    pub send_counter: u64,
    pub tax_class: u8,
    pub fee_leg: bool,
    pub auditor_on: bool,
    pub envelope_payee: bool,
    pub envelope_tax: bool,
    pub pay_id: [u8; 32],
}

/// Which leg a receiver holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Receiver {
    Payee,
    TaxAccount,
    FeePayee,
}

/// A receiver's taxed credit. `amount` is its own leg's, `N`, `T` or `F` by `receiver`; nothing else is computed from it: the
/// tax account's reader gives no net and no rate, whose words of the landing time state does not keep (ZTX-0023).
#[derive(Clone, PartialEq, Eq)]
pub struct TaxedCredit {
    pub receiver: Receiver,
    pub amount: u64,
    pub entry_ref: [u8; 32],
    /// The buyer.
    pub from_ua: [u8; 32],
    pub send_counter: u64,
    pub payee: [u8; 32],
    pub tax_account: [u8; 32],
    pub fee_payee: Option<[u8; 32]>,
    pub tax_class: u8,
    pub pay_id: [u8; 32],
}

/// The keys `Y_j` of a taxed record `R = salt ‖ B_0 ‖ B_1 ‖ [B_2]`, its length and shared `D_out` checked.
fn record_legs<C: ZCurve>(e: &TaxedEntry, record: &[u8]) -> Result<Vec<[G<C>; 3]>, ZError> {
    let (p, m) = (point_len::<C>(), 2 + usize::from(e.fee_leg));
    if record.len() != 16 + 5 * p * m {
        return Err(ZError::BadStatement("taxed entry: the record's length"));
    }
    record[16..]
        .chunks_exact(5 * p)
        .map(|b| {
            let at = |i: usize| decode_point::<C>(&b[p * i..p * (i + 1)]);
            Ok([at(0)?, at(1)?, at(2)?])
        })
        .collect()
}

/// The entry answers for `entry`: its own reference rebuilt from the buyer and the counter, a taxed one.
fn check_entry(at: &TokenAt, entry: &[u8; 32], e: &TaxedEntry) -> Result<(), ZError> {
    if !(1..=MAX_TAX_CLASS).contains(&e.tax_class) {
        return Err(ZError::BadStatement("taxed entry: not a taxed payment"));
    }
    let own = entry_ref(
        at.chain_id,
        &at.chain_uid,
        &at.token,
        &e.from_ua,
        e.send_counter,
    );
    if own != *entry {
        return Err(ZError::BadStatement(
            "taxed entry: fromUA and sendCounter are not this entryRef's",
        ));
    }
    Ok(())
}

hazmat_pub! {
/// The credit of `key` in the payment `entry`: `e` = `taxedEntry(entry)`, `record` = `transferEntry(entry)`, both read from
/// state. The leg is the one under this key; a key of no leg is an error.
fn read_taxed_credit<C: ZCurve>(
    key: &ZetherKey<C>,
    at: &TokenAt,
    entry: &[u8; 32],
    e: &TaxedEntry,
    record: &[u8],
    params: BsgsParams,
) -> Result<TaxedCredit, ZError> {
    check_entry(at, entry, e)?;
    let legs = record_legs::<C>(e, record)?;
    let j = legs
        .iter()
        .position(|l| l[0] == key.y)
        .ok_or(ZError::BadStatement("taxed entry: no leg of this key"))?;
    let [_, c_out, d_out] = legs[j];
    let point = c_out - secret_mul(&d_out, &key.x)?;
    let amount = cached_table::<C>(params.table_bits)?.dlog(&point, params.bound_bits)?;
    let ua = |j: usize| legs.get(j).map(|l| ua_of::<C>(&l[0]));
    Ok(TaxedCredit {
        receiver: [Receiver::Payee, Receiver::TaxAccount, Receiver::FeePayee][j],
        amount,
        entry_ref: *entry,
        from_ua: e.from_ua,
        send_counter: e.send_counter,
        payee: ua_of::<C>(&legs[0][0]),
        tax_account: ua_of::<C>(&legs[1][0]),
        fee_payee: ua(2),
        tax_class: e.tax_class,
        pay_id: e.pay_id,
    })
}
}

/// The context of the envelope `role` of a payment, `None` when the record's flag says there is none: which part exists is
/// read from the flags, never from a length.
fn context<'a>(
    at: &'a TokenAt,
    e: &'a TaxedEntry,
    role: Role,
    recipient: &'a [u8; 32],
    kem_version: u64,
) -> Option<EnvelopeContext<'a>> {
    let present = match role {
        Role::Payee => e.envelope_payee,
        Role::TaxAccount => e.envelope_tax,
    };
    present.then_some(EnvelopeContext {
        family: FAMILY_ZETHER_POOL,
        role,
        chain_uid: &at.chain_uid,
        token: &at.token,
        recipient,
        kem_version,
        pay_id: &e.pay_id,
    })
}

/// `payNo` and its salt for the recipient of `payEnvelope(entry, role)`, with the KEM seed of the recorded version. `None`
/// is "no envelope", whatever failed.
pub fn open(
    at: &TokenAt,
    e: &TaxedEntry,
    role: Role,
    recipient: &[u8; 32],
    kem_version: u64,
    kem_seed: &[u8; 96],
    envelope: &[u8],
) -> Option<PayRef> {
    open_envelope(
        kem_seed,
        &context(at, e, role, recipient, kem_version)?,
        envelope,
    )
}

/// The sender's own envelope: `record`'s salt and `e`'s counter give `seedPay`, `kem_pk` is `paymentKemAt(recipient, 1,
/// version)`'s key.
#[allow(clippy::too_many_arguments)]
pub fn reopen<C: ZCurve>(
    key: &ZetherKey<C>,
    at: &TokenAt,
    e: &TaxedEntry,
    record: &[u8],
    role: Role,
    kem_version: u64,
    kem_pk: &[u8],
    envelope: &[u8],
) -> Option<PayRef> {
    let legs = record_legs::<C>(e, record).ok()?;
    if key.ua() != e.from_ua {
        return None;
    }
    let recipient = ua_of::<C>(&legs[role as usize][0]);
    let salt: [u8; 16] = record.get(..16)?.try_into().ok()?;
    let seed: Zeroizing<[u8; 32]> =
        seed_pay::<C>(&key.x, &seed_header(at, e.send_counter), &key.ua(), &salt);
    let c = context(at, e, role, &recipient, kem_version)?;
    reopen_envelope(&seed, &c, kem_pk, envelope)
}

/// What a derivation from the sender's key reads of a header.
fn seed_header(at: &TokenAt, send_counter: u64) -> Header {
    Header {
        chain_id: at.chain_id,
        chain_uid: at.chain_uid,
        token: at.token,
        binding: Binding::Direct,
        send_counter,
        acc_seq: 0,
        fee: 0,
        beneficiary: [0; 32],
        amount: 0,
        recipient: [0; 32],
        salt: [0; 16],
        memo_hash: [0; 32],
        valid_until_block: 0,
    }
}
