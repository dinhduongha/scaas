// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed payment from the Zether pool (`mtxPoolPayWithTax` on kinds 10 and 11; ZPX-0001 to ZPX-0017): a note pays a seller, its
//! tax account and, with a hidden fee, that fee's payee, and what stays of it is the change. UNAUDITED.
use super::pool_read::taxed_hash;
use crate::op::hex;
use crate::op::pool_door::Ends;
use crate::SdkError;
use scaas_ua::wallet::PoolTaxPayment;

/// What tells on the chain that the build `p` is the one that landed (ZPX-0012): every value its record keeps, `delivery` the hash
/// of an in-pool change's record.
#[cfg_attr(not(test), allow(dead_code))] // the payment call takes it (Task P13)
pub(crate) fn ends(p: &PoolTaxPayment, delivery: Option<String>) -> Result<Ends, SdkError> {
    let (s, o) = (&p.statement, &p.out);
    let copies = o.legs.first().is_some_and(|l| l.c_a != [0; 128]);
    let mut record = vec![];
    for (y, l) in s.keys.iter().zip(&o.legs) {
        record.extend([y, &l.c, &o.d_w, &l.c_a, &l.d_a].into_iter().flatten());
    }
    let mut flags = u8::from(o.legs.len() == 3) | u8::from(copies) << 1;
    let mut envelopes = vec![];
    for e in &o.envelopes {
        flags |= 4 << e.role as u8;
        envelopes.extend(&e.bytes);
        envelopes.extend(e.kem_version.to_be_bytes());
    }
    let mut head = [0u8; 32];
    (head[30], head[31]) = (flags, s.tax_class);
    let mut memo = [0u8; 32];
    let to = memo.last_chunk_mut::<24>().ok_or(SdkError::Internal)?;
    to.copy_from_slice(&o.split_memo);
    let b = &s.block;
    let tax = [head, b.payee, b.tax_account, b.fee_payee, b.pay_id, memo];
    let hash = taxed_hash(&record, &tax, &envelopes);
    Ok(Ends::Withdraw {
        nf: hex(&o.nf),
        leaf: hex(&o.change_leaf),
        fee: s.fee,
        amount: None,
        credit: Some((hex(&o.wmemo), hex(&hash))),
        delivery,
        taxed: true,
    })
}

#[cfg(test)]
#[path = "pool_tax_tests.rs"]
mod tests;
