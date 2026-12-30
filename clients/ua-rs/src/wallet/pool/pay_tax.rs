// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed payment from the Zether pool (ZPX-0001 to ZPX-0004, ZPX-0009, ZPX-0010): a hidden withdraw of `N + T + F` whose credit is
//! split between the payee, its tax account and a hidden fee's payee. The note side is the withdraw's ([`super::withdraw`]); the
//! parties, the terms and the envelopes are the build read's, checked as on a balance ([`crate::facade::zether_tax`]) before the
//! note is opened. The payer signs nothing: the proof carries the consent. Only bytes cross to the pool crate. UNAUDITED.
use super::delivery::SealedDelivery;
use super::deposit::delivery_value;
use super::hidden::{g1_value, pok_value};
use super::withdraw::{link_value, no_memo_change, NoteOpening, TransferShown};
use super::{Word, ZetherPoolSpend};
use crate::facade::tax_read::{KemCache, TaxPayment};
use crate::facade::zether_pool::keys::PoolKeys;
use crate::facade::zether_pool::tree::{AspPath, TreeState};
use crate::facade::zether_pool::typed::{delivery_hash, PoolDomain};
use crate::facade::zether_pool::wire::PaymentRequest;
use crate::facade::zether_second::second_key;
use crate::facade::zether_tax::{
    refused, terms_json, AuditorKey, Plan, ZetherBuildRead, ZetherTaxError, ZetherTaxShown,
};
use crate::tax::TaxRefusal;
use crate::wallet::{from_hex, to_hex, Error, Result, WithdrawArgs, WithdrawPayout};
use ::zether_pool::sigma::{Domain, SigmaError};
use ::zether_pool::tax_bytes::{
    prove_tax_withdraw_bytes, prove_tax_withdraw_second_bytes, TaxLegBytes, TaxSecondBytes,
};
pub use ::zether_pool::tax_bytes::{TaxWithdrawBytes, TaxWithdrawStmtBytes};
use ::zether_pool::tax_ctx::Payment;
use rand_core::OsRng;
use serde_json::{json, Value};
use zether_prover::curve::{encode_point, Bls12381, G};
use zether_prover::tax_build::Role;

/// The withdraw's own fields beside the build read and the payment.
#[derive(Clone, Copy)]
pub struct PoolTaxArgs<'a> {
    /// The token's ragequit mode is `CREATOR`.
    pub creator: bool,
    /// The token's `auditorLink`.
    pub auditor_link: bool,
    /// The epoch of the auditor's key in the build read, 0 without an auditor.
    pub auditor_epoch: u64,
    /// The note's position, the tree state before the pages, the pages and the path, as [`WithdrawArgs`]'.
    pub index: u32,
    pub from: &'a TreeState,
    pub pages: &'a [&'a [u8]],
    pub path: Option<&'a [Word; 32]>,
    pub opening: NoteOpening<'a>,
    pub association: Option<&'a AspPath>,
    pub relayer: Word,
    /// The public fee, the relayer's.
    pub fee: u64,
    pub valid_until_block: u64,
    /// Under `CREATOR`, an in-pool transfer of the change to this checked request.
    pub payee: Option<&'a PaymentRequest>,
}

/// A proven taxed payment from the pool.
#[derive(Clone)]
pub struct PoolTaxPayment {
    pub circuit_id: u8,
    pub statement: TaxWithdrawStmtBytes,
    pub out: TaxWithdrawBytes,
    /// The change's delivery record of an in-pool transfer.
    pub delivery: Option<super::Delivery>,
    /// The auditor check has no part here: 0.
    pub shown: ZetherTaxShown,
    /// What stays of the note after the payment and the public fee.
    pub change: u64,
}

/// Prints its name alone: a log line must not hold the hidden amounts.
impl core::fmt::Debug for PoolTaxPayment {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PoolTaxPayment")
    }
}

impl PoolTaxPayment {
    /// `mtxPoolPayWithTax`'s arguments by name (`wallet::entries::unsigned_entry`).
    pub fn entry_args(&self) -> Value {
        let (s, o) = (&self.statement, &self.out);
        let b = &s.block;
        let env = |r: Role| o.envelopes.iter().find(|e| e.role == r);
        let bytes = |r| to_hex(env(r).map_or(&[][..], |e| &e.bytes));
        let version = |r| env(r).map_or(0, |e| e.kem_version).to_string();
        let mut p = json!({"chainUid": to_hex(&s.domain.chain_uid), "root": to_hex(&o.root), "aspRoot": to_hex(&o.asp_root),
            "nullifier": to_hex(&o.nf), "changeLeaf": to_hex(&o.change_leaf), "wMemo": to_hex(&o.wmemo),
            "relayer": to_hex(&s.relayer), "fee": s.fee.to_string(), "validUntilBlock": s.valid_until.to_string(),
            "payee": to_hex(&b.payee), "taxAccount": to_hex(&b.tax_account), "feePayee": to_hex(&b.fee_payee),
            "kemVersionPayee": version(Role::Payee), "kemVersionTax": version(Role::TaxAccount)});
        if let (Some(p), Value::Object(t)) = (p.as_object_mut(), terms_json(b, s.tax_class)) {
            p.extend(t);
        }
        // the fee leg's part is all zero without one
        let o128 = [0; 128];
        let none = TaxLegBytes {
            c: o128,
            c_a: o128,
            d_a: o128,
            v: o128,
            a2: o128,
            a3: o128,
            a4: o128,
            a6: o128,
            z_v: [0; 32],
            z_t: [0; 32],
            z_g: [0; 32],
        };
        let leg = |j: usize| o.legs.get(j).unwrap_or(&none);
        let credit = |j: usize| {
            let l = leg(j);
            json!({"c": g1_value(&l.c), "cA": g1_value(&l.c_a), "dA": g1_value(&l.d_a), "v": g1_value(&l.v)})
        };
        let sigma = |j: usize| {
            let l = leg(j);
            json!({"a2": g1_value(&l.a2), "a3": g1_value(&l.a3), "a4": g1_value(&l.a4), "a6": g1_value(&l.a6),
                "zV": to_hex(&l.z_v), "zT": to_hex(&l.z_t), "zG": to_hex(&l.z_g)})
        };
        json!({"p": p,
            "credit": {"dW": g1_value(&o.d_w), "cCpW": g1_value(&o.ccp_w), "net": credit(0), "tax": credit(1),
                "relayFee": credit(2)},
            "sigma": {"a1": g1_value(&o.a1), "a5": g1_value(&o.a5), "net": sigma(0), "tax": sigma(1), "relayFee": sigma(2),
                "zS": to_hex(&o.z_s), "zR0": to_hex(&o.z_r0), "zR1": to_hex(&o.z_r1), "pok": pok_value(&o.pok)},
            "rangeProofs": to_hex(&o.range_proofs),
            "envelopePayee": bytes(Role::Payee), "envelopeTax": bytes(Role::TaxAccount),
            "splitMemo": to_hex(&o.split_memo),
            "delivery": delivery_value(self.delivery.as_ref()), "link": link_value(o.link.as_ref()),
            "proof": to_hex(&o.proof)})
    }
}

/// A proven taxed payment from the pool with a second auditor, which has a copy of the payee's leg alone (SAU-0002).
#[derive(Clone, Debug)]
pub struct PoolTaxSecondPayment {
    /// The payment itself: its proof is this entry's, not the built entry's.
    pub payment: PoolTaxPayment,
    pub second_auditor: Word,
    /// C's copy of the payee's leg and its commitment in the link.
    pub c_a2: [u8; 128],
    pub a7: [u8; 128],
}

impl PoolTaxSecondPayment {
    /// `mtxPoolPayWithTaxSecondAuditor`'s arguments by name (`wallet::entries::unsigned_entry`): the envelopes and the split memo are
    /// members of its own argument `a`.
    pub fn entry_args(&self) -> Value {
        let mut v = self.payment.entry_args();
        let mut a = json!({"secondAuditorUA": to_hex(&self.second_auditor), "cA2": g1_value(&self.c_a2),
            "a7": g1_value(&self.a7)});
        if let (Some(v), Some(m)) = (v.as_object_mut(), a.as_object_mut()) {
            for k in ["envelopePayee", "envelopeTax", "splitMemo"] {
                m.extend(v.remove(k).map(|x| (k.to_string(), x)));
            }
            v.insert("a".into(), a);
        }
        v
    }
}

/// A payment and, with a second auditor, its copy and that copy's commitment.
type WithCopy = (PoolTaxPayment, Option<[[u8; 128]; 2]>);

fn key(y: &G<Bls12381>) -> Result<[u8; 128]> {
    encode_point::<Bls12381>(y)
        .try_into()
        .map_err(|_| Error::InternalFault)
}

fn hash_of(d: Option<&SealedDelivery>) -> Result<Word> {
    let Some(d) = d else {
        return Ok([0; 32]);
    };
    delivery_hash(&delivery_value(Some(&d.delivery)))?
        .as_str()
        .and_then(from_hex)
        .and_then(|b| b.try_into().ok())
        .ok_or(Error::Argument)
}

impl ZetherPoolSpend {
    /// A taxed payment from the note of `args`, `r` the build read and `cache` the KEM records this wallet checked before. Every
    /// refusal of the read, the class, the rule, a party's key or an envelope's record comes before the note is opened; the
    /// balance's (`BALANCE_BELOW_TOTAL`) before anything is drawn. `shown`: the in-pool transfer's terms, `None` without one.
    pub fn pay_with_tax(
        &self,
        keys: &PoolKeys,
        args: &PoolTaxArgs<'_>,
        r: &ZetherBuildRead<'_>,
        pay: &TaxPayment,
        cache: &mut KemCache,
        shown: Option<&TransferShown>,
    ) -> core::result::Result<PoolTaxPayment, ZetherTaxError> {
        Ok(self.tax_payment(keys, args, r, pay, None, cache, shown)?.0)
    }

    /// [`ZetherPoolSpend::pay_with_tax`] with a copy of the payee's leg for `second` (SAU-0014). Its refusals, then `Input`, before the
    /// note is opened, for a key that is not C's UA's and for C among the payment's parties (SAU-0004); the payer is not compared: a payout
    /// names none.
    #[allow(clippy::too_many_arguments)]
    pub fn pay_with_tax_second_auditor(
        &self,
        keys: &PoolKeys,
        args: &PoolTaxArgs<'_>,
        r: &ZetherBuildRead<'_>,
        pay: &TaxPayment,
        second: &AuditorKey<'_>,
        cache: &mut KemCache,
        shown: Option<&TransferShown>,
    ) -> core::result::Result<PoolTaxSecondPayment, ZetherTaxError> {
        let (payment, copy) = self.tax_payment(keys, args, r, pay, Some(second), cache, shown)?;
        let [c_a2, a7] = copy.ok_or(Error::InternalFault)?;
        Ok(PoolTaxSecondPayment {
            payment,
            second_auditor: second.ua,
            c_a2,
            a7,
        })
    }

    /// The one path of both; with a second auditor, its copy and that copy's commitment.
    #[allow(clippy::too_many_arguments)]
    fn tax_payment(
        &self,
        keys: &PoolKeys,
        args: &PoolTaxArgs<'_>,
        r: &ZetherBuildRead<'_>,
        pay: &TaxPayment,
        second: Option<&AuditorKey<'_>>,
        cache: &mut KemCache,
        shown: Option<&TransferShown>,
    ) -> core::result::Result<WithCopy, ZetherTaxError> {
        let plan = Plan::new(r, pay, cache, None, args.fee)?;
        let second = match second {
            None => None,
            Some(c) => Some(TaxSecondBytes {
                y_c: key(&second_key(c, &plan.parties())?)?,
                ua: c.ua,
            }),
        };
        let y_a = plan.auditor.map(|a| key(&a.1)).transpose()?;
        if args.auditor_link && y_a.is_none() {
            return Err(ZetherTaxError::Input("an auditor link without an auditor"));
        }
        // each at most 2^64 - 1
        let total: u128 = plan.amounts.iter().map(|x| u128::from(*x)).sum();
        let amount = u64::try_from(total).map_err(|_| TaxRefusal::AmountRange)?;
        // as in the withdraw: `lock()` waits for the proof and the wipe of what it copied
        let _lease = self.secret.lease();
        let note = WithdrawArgs {
            domain: &PoolDomain {
                contract: r.token,
                chain_id: r.chain_id,
                chain_uid: r.chain_uid,
            },
            creator: args.creator,
            auditor_link: args.auditor_link,
            auditor: None,
            index: args.index,
            from: args.from,
            pages: args.pages,
            path: args.path,
            opening: args.opening,
            association: args.association,
            // the note side reads neither: this entry's credit is its own
            payout: WithdrawPayout::Public { leg: 0 },
            recipient: [0; 32],
            amount,
            relayer: args.relayer,
            fee: args.fee,
            valid_until_block: args.valid_until_block,
            payee: args.payee,
        };
        let opened = self.opened(&note, shown)?;
        let change = opened
            .note
            .v
            .checked_sub(amount)
            .and_then(|c| c.checked_sub(args.fee))
            .ok_or(TaxRefusal::BalanceBelowTotal)?;
        let (wit, sealed) = self.spent(&note, shown, opened, &mut OsRng, &no_memo_change)?;
        let statement = TaxWithdrawStmtBytes {
            domain: Domain {
                chain_uid: r.chain_uid,
                chain_id: r.chain_id,
                token: r.token,
            },
            pool_id: zether_prover::pool::pool_id(&self.chain_uid, &self.token),
            relayer: args.relayer,
            fee: args.fee,
            valid_until: args.valid_until_block,
            delivery_hash: hash_of(sealed.as_ref())?,
            block: plan.block.clone(),
            tax_class: plan.class.id,
            keys: plan.keys.iter().map(key).collect::<Result<_>>()?,
            y_a,
            // the token's epoch with the copies or without them: the contract absorbs it either way
            key_epoch: y_a.map_or(0, |_| args.auditor_epoch),
            credit_copies: plan.audited,
        };
        let id = 8
            + 4 * u8::from(args.creator)
            + 2 * u8::from(args.association.is_some())
            + u8::from(args.auditor_link);
        let payment = Payment {
            split: plan.amounts,
            reference: plan.reference.as_ref(),
            envelopes: &plan.envelopes,
        };
        let pk = keys.key(id)?;
        let proved = match second {
            None => prove_tax_withdraw_bytes(pk, id, &statement, &wit, &payment).map(|o| (o, None)),
            Some(c) => prove_tax_withdraw_second_bytes(pk, id, &statement, &c, &wit, &payment)
                .map(|o| (o.withdraw, Some([o.c_a2, o.a7]))),
        };
        let (out, copy) = proved.map_err(|e| match e {
            SigmaError::Tax(name) => refused(name),
            e => super::withdraw::pool_error(e).into(),
        })?;
        if sealed.as_ref().is_some_and(|s| s.leaf != out.change_leaf) {
            return Err(Error::Argument.into());
        }
        let payment = PoolTaxPayment {
            circuit_id: id,
            statement,
            out,
            delivery: sealed.map(|s| s.delivery),
            shown: plan.shown(0),
            change,
        };
        Ok((payment, copy))
    }
}
