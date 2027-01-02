// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed payment from the pool (op 17; spec 2026-12-22-pqz-pool-taxed-payment PPX-0013, PPX-0030, PPX-0031, PPX-0046,
//! PPX-0050): the pool's step A for `w = N + T + F`, its link where the token has one, and the taxed step B that pays the seller,
//! its tax account and, hidden, a fee payee.
//!
//! ```text
//! prepare   the build read's checks ([`Plan`], part 1's), step A and the link without a proof, a fresh salt for step B
//!           -> [`PqzPoolTaxPrepared`]; its [`PqzPoolTaxShown`] is every value to show. Nothing encrypted, nothing proved
//! confirm   [`PqzPoolTaxConfirmed`] carries the values back unchanged, else `PolicyRefused`
//! prove     step A, the link, step B, one call each. `openingsHash` and `linkHash` are made here, of the ciphertexts made here
//! seed_pay  = HKDF(fvkSeed, "SCAAS-PQZ-POOL-TAX-OUT-V1" ‖ chainUid ‖ token ‖ nf ‖ salt ‖ (UA ‖ keccak256(pk) ‖ be64(kv)) per leg
//!             ‖ keccak256(pk_a) ‖ be64(kv_a))      without the auditor: the hash of no bytes, version 0
//! ```
//!
//! **One salt fixes one split.** `seed_pay` holds no amount, and a record's `w` can be split again. So step B's salt is drawn for
//! each preparation, from the build's own source, and is never step A's or a caller's; a preparation's amounts do not change.
//!
//! **One path proves op 17.** [`PqzPoolSpend::prove_tax_step_b`] builds the statement, `ctx` and the witness itself, `ρ_w` under the
//! lease of the one call. `PqzPoolPayWithTax` is signed by nobody: every signing route refuses the pool's structs.
//!
//! **With the payer's second auditor C** (op 22, SAU-0028, SAU-0039) step A names C and the reference, step B carries C's copy of the net
//! and, on an opening token, its opening of the payment group; `seed_pay` is then `pqz_ffi::payout_seed`'s, and the shape is the
//! relation's own for that token. C is one of the values shown, and a landed step A's is not changed at its step B.
//!
//! **Who is encrypted to** is the read's answer and never a request's bundle, which is only compared with it. UNAUDITED.
use super::derive::{Derived, Elem, Line};
use super::exit::{PqzPoolLinkArgs, PqzPoolLinkBuilt, PqzPoolLinkFor, PqzPoolLinkRecord};
use super::prove::{fresh_salt, not_a_party};
use super::request::{pqz_key_hash, PqzPoolKeyRecord, PqzPoolToken};
use super::slot::Leased;
use super::typed::{digest_elem, PqzPoolDomain};
use super::wire::PqzPoolBundle;
use super::withdraw::{
    coeffs, header, lanes, opening_fields, openings_hash, registered, spent_id, Hash, Pay,
    PqzPoolReaderKey, PqzPoolRules, PqzPoolSecondAuditor, PqzPoolSender, PqzPoolSpendArgs,
    PqzPoolStepARecord, PqzPoolStepASecond, PqzPoolWithdrawBuilt, Stage,
};
use super::PqzPoolSpend;
use crate::facade::pqz::tax_build::Plan;
use crate::facade::pqz::tax_read::Checked;
use crate::facade::pqz::tax_rebuild::env_hash;
use crate::facade::pqz::{AuditorRead, BuildRead, KeyCache, TaxPayment, TokenKeyClass};
use crate::facade::pqz_pack::{pack, unpack};
use crate::tax::{pool_least, public_fee_floor, TaxClass, TaxRefusal};
use crate::wallet::{encode_atom, from_hex, pool_digest, to_hex, Error, Result};
use pqz_ffi::opening::Role;
use pqz_ffi::payout_seed;
use pqz_ffi::stmt::pool::{
    aud2_tax_shape, Body, Flags, NoteOutTax, PoolName, PoolStmt, SecondCopy, TaxLeg,
};
use pqz_ffi::stmt::tax::TaxBlock;
use pqz_ffi::stmt::u64_word;
use pqz_ffi::tax::{Built, Source};
use serde_json::{json, Value};
use zeroize::Zeroizing;

type Word = [u8; 32];

/// The payment of a taxed step B: what a new payment and one rebuilt from its landed step A both take.
pub struct PqzPoolTaxPay<'a> {
    /// The build read (PTX-0043) with this route's assignments, kept with the pending operation.
    pub read: &'a BuildRead<'a>,
    /// In shielded units; `payee` is step A's recipient. `audited` is not read: a pool payout carries the auditor's copy wherever
    /// the token has an auditor.
    pub pay: &'a TaxPayment,
    /// The payer's second auditor, a landed step A's where one is prepared again; its key is the read's.
    pub second_auditor: Option<Word>,
    /// Step B's own.
    pub sender: PqzPoolSender,
    /// The seller's payout-key bundle, if its request had one: compared with the read, never encrypted to.
    pub bundle: Option<&'a PqzPoolBundle>,
    /// The relayer's quote for a hidden fee.
    pub quote: Option<u64>,
    /// The `payId`s of the wallet's own record of taxed pool payments.
    pub paid: &'a [Word],
    /// What the feasible-set count is taken from; `None`: unknown (a restore).
    pub deposits: Option<&'a PqzPoolTaxDeposits>,
}

/// The candidates of one step A, kept with its attempt (PPX-0050): from the pages the wallet already holds, never a read made for
/// it, and never the present tree's for an earlier step A.
#[derive(Clone, PartialEq, Eq)]
pub struct PqzPoolTaxDeposits {
    /// `fee + feeL` of that step A.
    pub step_a_fees: u64,
    /// Every deposit in the tree under step A's root and admitted by its association root: its number and its denomination,
    /// `None` for a hidden one.
    pub admitted: Vec<(u32, Option<u64>)>,
    /// The deposits this wallet's own ragequits ended.
    pub own_ended: Vec<u32>,
    /// The other ragequit entries of the spend log before step A.
    pub foreign_ragequits: u64,
}

name_alone!(PqzPoolTaxDeposits);

/// How many deposits could have funded the payment, as a warning count: a bound in neither direction (PPX-0050).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqzPoolTaxFeasible {
    /// No candidates of the landed step A: no number is given.
    Unknown,
    /// "this payment shows which deposit paid"
    One,
    /// "this payment may show which deposit paid"
    MaybeOne,
    /// Shown with its size below the wallet's threshold (default 10).
    Of(u64),
}

impl PqzPoolTaxDeposits {
    /// The count for a payment that takes at least `need` from its note: rules 1 and 2 as the public has them, then one deposit
    /// less for each foreign ragequit, whichever it ended.
    fn feasible(&self, need: u128) -> PqzPoolTaxFeasible {
        let left = self
            .admitted
            .iter()
            .filter(|(no, v)| !self.own_ended.contains(no) && v.is_none_or(|v| need <= v.into()))
            .count() as u64;
        match left.saturating_sub(self.foreign_ragequits) {
            _ if left <= 1 => PqzPoolTaxFeasible::One,
            0 | 1 => PqzPoolTaxFeasible::MaybeOne,
            n => PqzPoolTaxFeasible::Of(n),
        }
    }
}

/// What the wallet warns of before a taxed pool payment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqzPoolTaxWarning {
    /// `F` is above the relayer's quote.
    FeeAboveQuote,
    /// No quote, and `F` is above the public floor at this net.
    FeeAboveFloor,
    /// The wallet's own record holds a payment under this `payId`.
    PaidPayId,
    /// The seller's bundle is not what the read gives: the read's keys are used.
    BundleDiffers,
    /// `CREATOR`: the creator of the note spent will recognize this payment.
    CreatorRecognizes,
}

/// Every value of the operation a wallet shows, or keeps beside what it shows, for the one confirmation (PPX-0030). The structs
/// are step A's, the taxed step B's and the link's by their field names, whole but for `openingsHash` and `linkHash`, the hashes of
/// ciphertexts that do not exist yet.
#[derive(Clone, PartialEq)]
pub struct PqzPoolTaxShown {
    pub chain_id: u64,
    /// The seller, step A's recipient.
    pub payee: Word,
    /// `None` for a step B built from a landed step A.
    pub step_a: Option<Value>,
    pub step_b: Value,
    /// On a token with the auditor link.
    pub link: Option<Value>,
    /// The note's value and its change `v′`, with step A: `value = total + fee + feeB + feeL + change`.
    pub note: Option<(u64, u64)>,
    /// `w = net + tax + hidden_fee`
    pub total: u64,
    pub net: u64,
    pub tax: u64,
    pub hidden_fee: u64,
    pub fee_b: u64,
    pub class: TaxClass,
    /// The auditor at the read and its epoch and key version: the auditor in force when step A lands is the one that reads the
    /// payment. `None`: the token has none.
    pub auditor: Option<(Word, u64, u64)>,
    /// The payer's second auditor, its key version and the reference step A names beside it: public from step A on.
    pub second_auditor: Option<(Word, u64, Word)>,
    /// On a token with the opening that auditor reads the tax beside the payee's amount; else the payee's amount alone (SAU-0040).
    pub second_auditor_reads_tax: bool,
    /// That auditor reads the payment only with its proof, which the payer hands over ([`PqzPoolRules::second_auditor_needs_proof`]).
    pub proof_needed_by_second_auditor: bool,
    /// Who will read a sealed `payNo`.
    pub pay_no_readers: Vec<Word>,
    /// `(role, payment KEM version)` of each envelope: role 0 the payee's, 1 the tax account's.
    pub envelopes: Vec<(u8, u64)>,
    pub warnings: Vec<PqzPoolTaxWarning>,
    pub feasible: PqzPoolTaxFeasible,
}

/// Its name alone: it holds hidden amounts.
impl core::fmt::Debug for PqzPoolTaxShown {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PqzPoolTaxShown")
    }
}

/// The person's answer to a [`PqzPoolTaxShown`].
#[derive(Clone, Debug, PartialEq)]
pub struct PqzPoolTaxConfirmed {
    pub shown: PqzPoolTaxShown,
    /// Confirmed on its own: the payment shows, or may show, which deposit paid. Needed for every count but
    /// [`PqzPoolTaxFeasible::Of`].
    pub one_deposit: bool,
}

/// A landed step A as the wallet's pages give it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PqzPoolTaxLanded {
    pub record: PqzPoolStepARecord,
    pub fee_b: u64,
    /// The auditor epoch the token recorded when it landed.
    pub auditor_epoch: u64,
    /// The second auditor it named, with its reference; `None` for a step A that named none.
    pub second_auditor: Option<PqzPoolStepASecond>,
}

name_alone!(PqzPoolTaxLanded);

/// A link still to build for a landed step A.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PqzPoolTaxLink {
    pub sender: PqzPoolSender,
    pub link_commit: Elem,
    pub deposit_no: u32,
}

name_alone!(PqzPoolTaxLink);

/// A taxed pool payment prepared and not yet proved, made by the two `prepare` calls alone.
pub struct PqzPoolTaxPrepared {
    plan: Plan,
    token: PqzPoolToken,
    domain: PqzPoolDomain,
    rules: PqzPoolRules,
    /// The step A this step B follows, landed or prepared here.
    after: PqzPoolTaxLanded,
    /// Step B's own.
    salt: [u8; 16],
    link: Option<PqzPoolTaxLink>,
    shown: PqzPoolTaxShown,
}

impl core::fmt::Debug for PqzPoolTaxPrepared {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PqzPoolTaxPrepared")
    }
}

/// A taxed step B, proved. Public outputs only.
#[derive(Clone, PartialEq, Eq)]
pub struct PqzPoolTaxBuilt {
    /// The entry's `PqzPoolPayWithTax`, with a second auditor its `PqzPoolPayWithTaxSecondAuditor`.
    pub op: Value,
    /// The entry's `PqzPoolTaxOutput`, or `PqzPoolTaxSecondAuditorOutput`, by its field names: each ciphertext part in the token's stored form, a field its form does
    /// not use empty or 0.
    pub out: Value,
    pub stmt: Vec<u8>,
    pub proof: Vec<u8>,
}

name_alone!(PqzPoolTaxBuilt);

/// A fee leg on a step A that pays, or paid, a public `feeB`.
fn fee_mode(p: &TaxPayment, fee_b: u64) -> core::result::Result<(), TaxRefusal> {
    if fee_b != 0 && p.hidden_fee.is_some_and(|f| f.amount != 0) {
        return Err(TaxRefusal::PoolTaxFeeMode);
    }
    Ok(())
}

impl PqzPoolTaxPay<'_> {
    /// Every check of the payment that takes no key of this wallet: the fee mode first, the read against the token's words, then
    /// part 1's. The plan and the auditor's epoch.
    fn plan(
        &self,
        t: &PqzPoolToken,
        d: &PqzPoolDomain,
        rules: &PqzPoolRules,
        fee_b: u64,
        cache: &mut KeyCache,
    ) -> Checked<(Plan, u64)> {
        fee_mode(self.pay, fee_b)?;
        rules.check(Some(2))?;
        let r = self.read;
        let class = match rules.key_scope {
            1 => TokenKeyClass::Registry,
            2 => TokenKeyClass::OffchainShared,
            3 => TokenKeyClass::OffchainToken {
                opening: rules.opening,
            },
            _ => return Err(Error::Argument.into()),
        };
        if (t.chain_uid, t.token) != (d.chain_uid, d.contract)
            || (r.chain_uid, r.token, r.class) != (t.chain_uid, t.token, class)
            || class.opening() != rules.opening
        {
            return Err(Error::Argument.into());
        }
        let epoch = match r.auditor.ok_or(TaxRefusal::ReadUnverified)? {
            AuditorRead::Off => None,
            AuditorRead::Optional { epoch, .. } | AuditorRead::Required { epoch, .. } => {
                Some(epoch)
            }
        };
        if epoch.is_some() != rules.auditor {
            return Err(Error::Argument.into());
        }
        let mut plan = Plan::new(r, self.pay, cache, None, 0)?;
        if let Some(c) = self.second_auditor {
            plan = plan.with_second(r, cache, c, None, None)?;
        }
        Ok((plan, epoch.unwrap_or(0)))
    }
}

/// The three parts of an operation its values are shown from.
struct Parts<'a> {
    fees_a: u64,
    /// step A's struct, the note's value and change, whether its creator recognizes it
    step_a: Option<(Value, (u64, u64), bool)>,
    after: PqzPoolTaxLanded,
    link: Option<PqzPoolTaxLink>,
    p: &'a PqzPoolTaxPay<'a>,
}

impl PqzPoolTaxPrepared {
    fn of(
        t: &PqzPoolToken,
        d: &PqzPoolDomain,
        rules: &PqzPoolRules,
        plan: Plan,
        parts: Parts<'_>,
    ) -> Result<Self> {
        let Parts {
            fees_a,
            step_a,
            after,
            link,
            p,
        } = parts;
        let salt = fresh_salt(None)?;
        let nf = pool_digest(&after.record.nullifier);
        let common = |s: &PqzPoolSender| {
            json!({"chainUid": to_hex(&t.chain_uid), "token": to_hex(&t.token), "nullifier": nf,
                "relayer": to_hex(&s.relayer), "feeRecipient": to_hex(&s.fee_recipient),
                "validUntilBlock": s.valid_until_block})
        };
        let b = plan.block([0; 32]);
        let mut op = common(&p.sender);
        for (k, v) in [
            ("salt", to_hex(&salt).into()),
            ("taxAccount", to_hex(&b.tax_account).into()),
            ("feePayee", to_hex(&b.fee_payee).into()),
            ("payeeKeyVersion", plan.payee.version.into()),
            ("taxKeyVersion", plan.tax_account.version.into()),
            (
                "feeKeyVersion",
                plan.fee_payee.as_ref().map_or(0, |f| f.version).into(),
            ),
            ("taxClass", plan.class.id.into()),
            ("taxRateLo", b.tax_rate_lo.into()),
            ("taxFloor", b.tax_floor.into()),
            ("taxRateHi", b.tax_rate_hi.into()),
            ("taxCap", b.tax_cap.into()),
            ("minAmt", b.min_amt.into()),
            ("feeRateLo", b.fee_rate_lo.into()),
            ("feeFloor", b.fee_floor.into()),
            ("payId", to_hex(&b.pay_id).into()),
        ] {
            op[k] = v;
        }
        // step A fixed the reference with the second auditor: the struct names its key's version alone
        if let (Some(c), Some(o)) = (&plan.second, op.as_object_mut()) {
            o.remove("payId");
            o.insert("secondAuditorKeyVersion".into(), c.version.into());
        }

        let [net, tax, hidden_fee] = plan.amounts;
        let floor = |at| public_fee_floor(plan.fee_rate_lo, plan.fee_floor, at);
        let need = u128::from(fees_a)
            + u128::from(after.fee_b)
            + pool_least(&plan.class.words, plan.min_amt)
            + floor(plan.min_amt);
        let feasible = match p.deposits {
            Some(s) if s.step_a_fees != fees_a => return Err(Error::Argument),
            Some(s) => s.feasible(need),
            None => PqzPoolTaxFeasible::Unknown,
        };
        let differs = |b: &PqzPoolBundle| {
            b.version != plan.payee.version
                || b.pqz_key[..] != plan.payee.pk[..]
                || (rules.opening && b.open_kem.as_ref() != Some(&plan.payee.open_kem))
        };
        let warnings = [
            (
                p.quote.is_some_and(|q| hidden_fee > q),
                PqzPoolTaxWarning::FeeAboveQuote,
            ),
            (
                p.quote.is_none() && u128::from(hidden_fee) > floor(net),
                PqzPoolTaxWarning::FeeAboveFloor,
            ),
            (
                plan.pay_id != [0; 32] && p.paid.contains(&plan.pay_id),
                PqzPoolTaxWarning::PaidPayId,
            ),
            (
                p.bundle.is_some_and(differs),
                PqzPoolTaxWarning::BundleDiffers,
            ),
            (
                step_a.as_ref().is_some_and(|a| a.2),
                PqzPoolTaxWarning::CreatorRecognizes,
            ),
        ];
        let shown = PqzPoolTaxShown {
            chain_id: d.chain_id,
            payee: plan.payee.ua,
            note: step_a.as_ref().map(|a| a.1),
            step_a: step_a.map(|a| a.0),
            step_b: op,
            link: link.as_ref().map(|l| common(&l.sender)),
            total: net + tax + hidden_fee,
            net,
            tax,
            hidden_fee,
            fee_b: after.fee_b,
            class: plan.class,
            auditor: plan
                .auditor
                .as_ref()
                .map(|a| (a.ua, after.auditor_epoch, a.version)),
            second_auditor: (plan.second.as_ref()).map(|c| (c.ua, c.version, plan.pay_id)),
            second_auditor_reads_tax: plan.second.is_some() && plan.opening(),
            proof_needed_by_second_auditor: plan.second.is_some()
                && rules.second_auditor_needs_proof(),
            pay_no_readers: plan.pay_no_readers(),
            envelopes: plan.envelopes.iter().map(|e| (e.0, e.1)).collect(),
            warnings: warnings
                .into_iter()
                .filter_map(|(on, w)| on.then_some(w))
                .collect(),
            feasible,
        };
        Ok(PqzPoolTaxPrepared {
            plan,
            token: *t,
            domain: *d,
            rules: *rules,
            after,
            salt,
            link,
            shown,
        })
    }

    /// What to show, and to carry back in [`PqzPoolTaxConfirmed`].
    pub fn shown(&self) -> &PqzPoolTaxShown {
        &self.shown
    }

    /// `PolicyRefused` unless `c` carries every value back unchanged and, for a payment that shows or may show its deposit, that
    /// confirmation of its own.
    fn confirmed(&self, c: &PqzPoolTaxConfirmed) -> Result<()> {
        let asks = !matches!(self.shown.feasible, PqzPoolTaxFeasible::Of(_));
        if c.shown != self.shown || (asks && !c.one_deposit) {
            return Err(Error::PolicyRefused);
        }
        Ok(())
    }
}

impl PqzPoolSpend {
    /// A taxed payment from the note of `a` (which names step A's sender and its public `fee` and `feeL`), prepared whole: step A
    /// for `N + T + F` with `fee_b` kept for step B, the link by `link` exactly on a token that has one, the taxed step B. Nothing
    /// is encrypted, sealed for a party of the payment or proved.
    ///
    /// Refused before a key of this wallet is used: `POOL_TAX_FEE_MODE` for a hidden fee beside a `fee_b`; the build read's names,
    /// the class's, the rule's, `EQUAL_KEYS`, `EQUAL_OPENING_KEYS`, the envelopes' (part 1's); `MsigRecipient` on a token with
    /// openings; `Argument` for a read of another token, class or auditor mode than `a.rules` say, or candidates counted under
    /// other fees. Then the refusals of [`PqzPoolSpend::prove_withdraw_step_a`], and `Rng`.
    ///
    /// Only the spend handle has it, as every call of this module:
    /// ```compile_fail,E0599
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolFull::prepare_tax_payment;
    /// ```
    /// ```no_run
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolSpend::prepare_tax_payment;
    /// ```
    pub fn prepare_tax_payment(
        &self,
        a: &PqzPoolSpendArgs<'_>,
        fee_b: u64,
        link: Option<PqzPoolSender>,
        p: &PqzPoolTaxPay<'_>,
        cache: &mut KeyCache,
    ) -> Checked<PqzPoolTaxPrepared> {
        let (plan, auditor_epoch) = p.plan(a.token, a.domain, &a.rules, fee_b, cache)?;
        if link.is_some() != a.rules.auditor_link {
            return Err(Error::Argument.into());
        }
        // the plan's rule bounds the sum
        let amount = plan.amounts.iter().sum();
        let second = plan.second.as_ref().map(|c| PqzPoolStepASecond {
            ua: c.ua,
            pay_id: plan.pay_id,
        });
        let pay = Pay::StepA {
            amount,
            fee_b,
            second,
        };
        let s = self.spend(a, plan.payee.ua, &pay, Stage::Prepare)?;
        let op = s.built.op;
        let el = |k: &str| digest_elem(op.get(k).ok_or(Error::Argument)?);
        let link = match link {
            None => None,
            Some(sender) => Some(PqzPoolTaxLink {
                sender,
                link_commit: el("linkCommit")?,
                deposit_no: s.deposit_no,
            }),
        };
        let record = PqzPoolStepARecord {
            nullifier: el("nullifier")?,
            salt: atom("bytes16", &op, "salt")?,
            cw: el("cw")?,
            w_memo: atom("bytes8", &op, "wMemo")?,
            recipient: plan.payee.ua,
        };
        let parts = Parts {
            // both are in the spend's checked sum
            fees_a: a.fee + a.fee_l,
            step_a: Some((op, (s.value, s.change), s.creator_knows)),
            after: PqzPoolTaxLanded {
                record,
                fee_b,
                auditor_epoch,
                second_auditor: second,
            },
            link,
            p,
        };
        Ok(PqzPoolTaxPrepared::of(
            a.token, a.domain, &a.rules, plan, parts,
        )?)
    }

    /// The taxed step B of the landed step A `after`, prepared again: after a refusal that shows a changed value, with another split
    /// or class, or after a restore. Its salt is new. `fees_a` is that step A's `fee + feeL`; `link` the link where it is still to
    /// build. `w` is read from the record and held to its `cw`.
    ///
    /// The refusals of [`Self::prepare_tax_payment`] for the payment, and: `POOL_TAX_SUM` for amounts that are not `w`
    /// ([`crate::tax::pool_split`] finds a split, [`crate::tax::pool_ways_out`] what is left without one), `TAX_READ_UNVERIFIED`
    /// for a read at another auditor epoch than the record's, `Argument` for a payee that is not its recipient, a second auditor or
    /// a reference with it that is not what it named, or a record that is not this seed's.
    /// ```compile_fail,E0599
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolFull::prepare_tax_step_b;
    /// ```
    /// ```no_run
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolSpend::prepare_tax_step_b;
    /// ```
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_tax_step_b(
        &self,
        t: &PqzPoolToken,
        d: &PqzPoolDomain,
        rules: &PqzPoolRules,
        after: &PqzPoolTaxLanded,
        fees_a: u64,
        link: Option<PqzPoolTaxLink>,
        p: &PqzPoolTaxPay<'_>,
        cache: &mut KeyCache,
    ) -> Checked<PqzPoolTaxPrepared> {
        let (plan, epoch) = p.plan(t, d, rules, after.fee_b, cache)?;
        if epoch != after.auditor_epoch {
            return Err(TaxRefusal::ReadUnverified.into());
        }
        let named = after.second_auditor.map(|c| (c.ua, c.pay_id));
        if plan.payee.ua != after.record.recipient
            || named != plan.second.as_ref().map(|c| (c.ua, plan.pay_id))
            || (link.is_some() && !rules.auditor_link)
        {
            return Err(Error::Argument.into());
        }
        let h = Hash::of(t)?;
        let w = self.0.leased(|l| {
            let (a, _) = l.checked_step_a(&h, t, &after.record, None)?;
            Ok(a.amount())
        })?;
        if plan.amounts.iter().sum::<u64>() != w {
            return Err(TaxRefusal::PoolTaxSum.into());
        }
        let parts = Parts {
            fees_a,
            step_a: None,
            after: *after,
            link,
            p,
        };
        Ok(PqzPoolTaxPrepared::of(t, d, rules, plan, parts)?)
    }

    /// Step A of the confirmed payment, proved: the pool's own (op 9), nothing in it says "taxed". `a` as it was prepared.
    /// `PolicyRefused`, the prover not called: a value not carried back, or an `a` that builds another step A.
    /// ```compile_fail,E0599
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolFull::prove_tax_step_a;
    /// ```
    /// ```no_run
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolSpend::prove_tax_step_a;
    /// ```
    pub fn prove_tax_step_a(
        &self,
        a: &PqzPoolSpendArgs<'_>,
        p: &PqzPoolTaxPrepared,
        c: &PqzPoolTaxConfirmed,
    ) -> Checked<PqzPoolWithdrawBuilt> {
        p.confirmed(c)?;
        let op = p.shown.step_a.as_ref().ok_or(Error::Argument)?;
        if (*a.token, *a.domain, a.rules) != (p.token, p.domain, p.rules) {
            return Err(Error::PolicyRefused.into());
        }
        let pay = Pay::StepA {
            amount: p.shown.total,
            fee_b: p.after.fee_b,
            second: p.after.second_auditor,
        };
        Ok(self
            .spend(a, p.plan.payee.ua, &pay, Stage::Prove(op))?
            .built)
    }

    /// The link of the confirmed payment (op 14), to the auditor of its read; it goes with step A. `Argument` where the payment
    /// has none to build.
    /// ```compile_fail,E0599
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolFull::prove_tax_link;
    /// ```
    /// ```no_run
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolSpend::prove_tax_link;
    /// ```
    pub fn prove_tax_link(
        &self,
        p: &PqzPoolTaxPrepared,
        c: &PqzPoolTaxConfirmed,
    ) -> Checked<PqzPoolLinkBuilt> {
        p.confirmed(c)?;
        let (Some(link), Some(auditor)) = (&p.link, &p.plan.auditor) else {
            return Err(Error::Argument.into());
        };
        let open_kem = p.rules.opening.then_some(&auditor.open_kem[..]);
        let record = PqzPoolKeyRecord {
            scope: p.rules.key_scope,
            version: auditor.version,
            pqz_key_hash: pqz_key_hash(&auditor.pk[..])?,
            open_kem_hash: open_kem.map_or([0; 32], crate::keccak256),
        };
        Ok(self.prove_link(&PqzPoolLinkArgs {
            token: &p.token,
            domain: &p.domain,
            rules: p.rules,
            record: &PqzPoolLinkRecord {
                nullifier: p.after.record.nullifier,
                salt: p.after.record.salt,
                link_commit: link.link_commit,
            },
            deposit_no: link.deposit_no,
            auditor: PqzPoolReaderKey {
                ua: auditor.ua,
                key: &auditor.pk[..],
                open_kem,
                record: &record,
            },
            made_for: PqzPoolLinkFor::Landing(link.sender),
        })?)
    }

    /// The taxed step B (op 17) of the confirmed payment, for its step A as it landed: the one call that proves op 17. The same
    /// preparation again gives the same ciphertexts.
    ///
    /// Nothing encrypted, sealed or proved on: `PolicyRefused` for a value not carried back; `POOL_TAX_FEE_MODE` for a hidden fee on
    /// a record with a `feeB`; `TAX_READ_UNVERIFIED` for a record of another auditor epoch than the read's (read again, show the
    /// new auditor, prepare again); `Argument` for another record, or one that is not this seed's; then `PqzSealerUnusable`,
    /// `Rng`, `KeyRevoked`, `InternalFault`.
    /// ```compile_fail,E0599
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolFull::prove_tax_step_b;
    /// ```
    /// ```no_run
    /// let _ = scaas_ua::facade::pqz_pool::PqzPoolSpend::prove_tax_step_b;
    /// ```
    pub fn prove_tax_step_b(
        &self,
        p: &PqzPoolTaxPrepared,
        landed: &PqzPoolTaxLanded,
        c: &PqzPoolTaxConfirmed,
    ) -> Checked<PqzPoolTaxBuilt> {
        p.confirmed(c)?;
        if p.plan.fee_payee.is_some() && landed.fee_b != 0 {
            return Err(TaxRefusal::PoolTaxFeeMode.into());
        }
        if landed.auditor_epoch != p.after.auditor_epoch {
            return Err(TaxRefusal::ReadUnverified.into());
        }
        if *landed != p.after {
            return Err(Error::Argument.into());
        }
        let (t, r) = (&p.token, &landed.record);
        let h = Hash::of(t)?;
        Ok(self.0.leased(|l| {
            let (a, rho_w) = l.checked_step_a(&h, t, r, Some(p.shown.total))?;
            let seed = match &p.plan.second {
                None => {
                    let legs = p.plan.legs().map(|(x, _)| (x.ua, &x.pk[..], x.version));
                    let auditor = p.plan.auditor.as_ref().map(|x| (&x.pk[..], x.version));
                    l.seed_pay(t, &r.nullifier, p.salt, legs, auditor)?
                }
                Some(c) => {
                    let legs: Vec<_> = p.plan.legs().map(|(x, _)| Plan::core(x)).collect();
                    let (a, c) = (p.plan.auditor.as_ref().map(Plan::core), Plan::core(c));
                    l.second_seed(t, &r.nullifier, p.salt, |fvk, spent| {
                        payout_seed::seed_pay(fvk, spent, p.rules.opening, &legs, a.as_ref(), &c)
                    })?
                }
            };
            let nf: Vec<u8> = r.nullifier.iter().flat_map(|w| w.to_be_bytes()).collect();
            let source = Source::Pool {
                nf: nf[..].try_into().map_err(|_| Error::InternalFault)?,
                salt: &p.salt,
            };
            let (digits, b) = p.plan.encrypt(&seed, &t.chain_uid, &t.token, source)?;
            let (out, openings_hash) = output(p, &b)?;
            let mut op = p.shown.step_b.clone();
            op["openingsHash"] = to_hex(&openings_hash).into();
            let stmt = statement(p, &h, &op, &r.cw, &b)?;
            let proof = wit::note_out_tax(l, &stmt, a.amount(), &rho_w, &digits, &b)?;
            Ok(PqzPoolTaxBuilt {
                op,
                out,
                stmt,
                proof,
            })
        })?)
    }
}

impl Leased<'_> {
    /// `seed_pay` (module doc) from each leg's `(UA, key, version)` and the auditor's `(key, version)`.
    pub(super) fn seed_pay<'k>(
        &self,
        t: &PqzPoolToken,
        nf: &Elem,
        salt: [u8; 16],
        legs: impl Iterator<Item = (Word, &'k [u8], u64)>,
        auditor: Option<(&[u8], u64)>,
    ) -> Result<Zeroizing<Word>> {
        self.of_chain(&t.chain_uid)?;
        let (pk_a, kv_a) = auditor.unwrap_or((&[], 0));
        let line = Line::SeedPay {
            spent: spent_id(t, nf, salt),
            legs: legs
                .map(|(ua, pk, kv)| (ua, crate::keccak256(pk), kv))
                .collect(),
            pk_a_hash: crate::keccak256(pk_a),
            kv_a,
        };
        let Derived::Bytes(b) = self.derive(Hash::of(t)?.set, &line)? else {
            return Err(Error::Argument);
        };
        let mut seed = Zeroizing::new([0; 32]);
        seed.copy_from_slice(b.get(..32).ok_or(Error::Argument)?);
        Ok(seed)
    }
}

/// The first `N` bytes of a struct's fixed-size field.
fn atom<const N: usize>(ty: &str, op: &Value, k: &str) -> Result<[u8; N]> {
    Ok(*encode_atom(ty, op.get(k))?
        .first_chunk()
        .ok_or(Error::Argument)?)
}

/// The shape of the payout: op 17's by its legs and groups, with a second auditor op 22's for this token (SAU-0028).
fn shape(p: &PqzPoolTaxPrepared, b: &Built) -> Result<PoolName> {
    let (legs, groups) = (b.enc.v.len(), b.enc.groups.len());
    let name = match (&p.plan.second, legs, groups) {
        (None, 2, 1) => Some(PoolName::NoteOutTax),
        (None, 3, 1) => Some(PoolName::NoteOutTaxFee),
        (None, 3, 2) => Some(PoolName::NoteOutTaxFee2),
        (Some(_), 2 | 3, _) => aud2_tax_shape(p.rules.opening, legs == 3, p.plan.auditor.is_some())
            .filter(|n| n.leg_groups().len() == groups),
        _ => None,
    };
    name.ok_or(Error::InternalFault)
}

/// The entry's output, and `openingsHash`: the hash of its five openings, six with a second auditor's, in the output's order on an
/// opening token, else zero.
fn output(p: &PqzPoolTaxPrepared, b: &Built) -> Result<(Value, Word)> {
    let part = |x: &[u8]| -> Result<String> { Ok(to_hex(&pack(x).ok_or(Error::InternalFault)?)) };
    let v = |vs: &[[u8; 128]], j: usize| vs.get(j).map_or(Ok(to_hex(&[])), |v| part(v));
    let u = |g: usize| {
        b.enc
            .groups
            .get(g)
            .map_or(Ok(to_hex(&[])), |g| part(&g.u[..]))
    };
    let opening = |role: Role, leg: u8| {
        let o = b.openings.iter().find(|o| (o.role, o.leg) == (role, leg));
        opening_fields(o.map(|o| &o.bytes[..]))
    };
    // the auditor's opening is one per group: 1 the payment's, 2 the fee's
    let openings = [
        opening(Role::Recipient, 0)?,
        opening(Role::Recipient, 1)?,
        opening(Role::Auditor, 1)?,
        opening(Role::SecondAuditor, 1)?,
        opening(Role::Recipient, 2)?,
        opening(Role::Auditor, 2)?,
    ];
    let hash = if p.rules.opening {
        let mut all: Vec<&Value> = openings.iter().collect();
        if p.plan.second.is_none() {
            all.remove(3);
        }
        openings_hash(&all)?
    } else {
        [0; 32]
    };
    let [payee, tax, auditor, second, fee, fee_auditor] = openings;
    let envelope = |role: u8| {
        let at = p.plan.envelopes.iter().zip(&b.envelopes);
        let e = at.clone().find(|(e, _)| e.0 == role);
        e.map_or((to_hex(&[]), 0), |(e, bytes)| (to_hex(bytes), e.1))
    };
    let [(env_payee, kem_payee), (env_tax, kem_tax)] = [0, 1].map(envelope);
    let mut out = json!({"uPay": u(0)?, "vNet": v(&b.enc.v, 0)?, "vTax": v(&b.enc.v, 1)?,
        "vNetAuditor": v(&b.enc.v_a, 0)?, "vTaxAuditor": v(&b.enc.v_a, 1)?, "vFee": v(&b.enc.v, 2)?,
        "vFeeAuditor": v(&b.enc.v_a, 2)?, "uFee": u(1)?, "openingPayee": payee, "openingTax": tax,
        "openingAuditor": auditor, "openingFee": fee, "openingFeeAuditor": fee_auditor, "envPayee": env_payee,
        "envPayeeKemVersion": kem_payee, "envTax": env_tax, "envTaxKemVersion": kem_tax,
        "sealedRef": to_hex(b.sealed_ref.as_deref().unwrap_or_default())});
    if p.plan.second.is_some() {
        out["vNetSecondAuditor"] = v(&b.enc.v_c, 0)?.into();
        out["openingSecondAuditor"] = second;
        // the second group is the fee's alone, or holds the tax leg
        let taxed_apart = shape(p, b)?.leg_groups()[0] == 1;
        out["uTax"] = to_hex(&[]).into();
        if taxed_apart {
            out["uTax"] = out["uFee"].take();
            out["uFee"] = to_hex(&[]).into();
        }
    }
    Ok((out, hash))
}

/// Who a taxed step B is encrypted to, each with its keys on its record at the token's scope.
#[derive(Clone, Copy, Debug)]
pub struct PqzPoolTaxReaders<'a> {
    pub payee: PqzPoolReaderKey<'a>,
    pub tax_account: PqzPoolReaderKey<'a>,
    /// A hidden fee's payee, exactly when the struct names one.
    pub fee_payee: Option<PqzPoolReaderKey<'a>>,
    /// Exactly when the token has an auditor.
    pub auditor: Option<PqzPoolReaderKey<'a>>,
}

/// Op 17's statement rebuilt from the entry's struct `op` and its `out` as the token builds it, for whoever did not prove it: `cw` and
/// `recipient` are the step-A record's. With `second`, whom that record names and the reference kept beside it, op 22's. `Argument` for
/// keys that are not the records', other readers or versions than the struct's, an output that is not of its form, or an `openingsHash`
/// that is not its openings'.
pub(super) fn rebuilt(
    (t, chain_id): (&PqzPoolToken, Word),
    rules: &PqzPoolRules,
    (op, out): (&Value, &Value),
    (cw, recipient): (&Elem, &Word),
    to: &PqzPoolTaxReaders<'_>,
    second: Option<&PqzPoolSecondAuditor<'_>>,
) -> Result<Vec<u8>> {
    rules.check(Some(2))?;
    let number = |k: &str| super::withdraw::number(op, k);
    let fee_payee: Word = atom("bytes32", op, "feePayee")?;
    let zero = [0; 32];
    if to.fee_payee.is_some() != (fee_payee != zero) || to.auditor.is_some() != rules.auditor {
        return Err(Error::Argument);
    }
    let named = [
        (Some(&to.payee), *recipient, number("payeeKeyVersion")?),
        (
            Some(&to.tax_account),
            atom("bytes32", op, "taxAccount")?,
            number("taxKeyVersion")?,
        ),
        (to.fee_payee.as_ref(), fee_payee, number("feeKeyVersion")?),
    ];
    for (k, ua, version) in named {
        match k {
            Some(k) if (k.ua, k.record.version) == (ua, version) => registered(rules, k)?,
            None if version == 0 => continue,
            _ => return Err(Error::Argument),
        };
    }
    to.auditor
        .iter()
        .try_for_each(|a| registered(rules, a).map(drop))?;
    if let Some(c) = second {
        registered(rules, &c.key)?;
        let parties = [Some(*recipient), Some(to.tax_account.ua)];
        not_a_party(&c.key.ua, parties)?;
        let others = [to.fee_payee.map(|k| k.ua), to.auditor.map(|a| a.ua)];
        not_a_party(&c.key.ua, others)?;
        if c.key.record.version != number("secondAuditorKeyVersion")? {
            return Err(Error::Argument);
        }
    }

    let raw = |k: &str| -> Result<Vec<u8>> {
        let v = out.get(k).and_then(Value::as_str);
        v.and_then(from_hex).ok_or(Error::Argument)
    };
    let part = |k: &str| unpack(&raw(k)?).ok_or(Error::Argument);
    // a part that is there exactly when its reader is
    let some = |k: &str, there: bool| -> Result<Option<Vec<u8>>> {
        let p = part(k)?;
        (p.is_empty() != there)
            .then_some(())
            .ok_or(Error::Argument)?;
        Ok(there.then_some(p))
    };
    let (fee, audited) = (to.fee_payee.is_some(), to.auditor.is_some());
    let mut legs = vec![];
    for (k, v, v_a) in [
        (Some(&to.payee), "vNet", "vNetAuditor"),
        (Some(&to.tax_account), "vTax", "vTaxAuditor"),
        (to.fee_payee.as_ref(), "vFee", "vFeeAuditor"),
    ] {
        let (v, v_a) = (some(v, k.is_some())?, some(v_a, k.is_some() && audited)?);
        if let Some((k, v)) = k.zip(v) {
            let v_a = v_a.as_deref().map(lanes).transpose()?;
            let (pk, v) = (coeffs(k.key), lanes(&v)?);
            legs.push(TaxLeg { pk, v, v_a });
        }
    }
    let (u_pay, u_fee) = (part("uPay")?, part("uFee")?);
    let u_tax = second.map_or(Ok(vec![]), |_| part("uTax"))?;
    let name = match (second, fee, u_fee.is_empty()) {
        // the one shape this token's payments take: a second group is the fee's alone, or the tax leg's with it (SAU-0028)
        (Some(_), ..) => aud2_tax_shape(rules.opening, fee, audited).filter(|n| {
            let groups = n.leg_groups();
            let apart = groups.first() == Some(&1);
            (!u_tax.is_empty(), !u_fee.is_empty()) == (apart, groups.len() == 2 && !apart)
        }),
        (_, false, true) => Some(PoolName::NoteOutTax),
        (_, true, true) => Some(PoolName::NoteOutTaxFee),
        (_, true, false) => Some(PoolName::NoteOutTaxFee2),
        (_, false, false) => None,
    };
    let name = name.ok_or(Error::Argument)?;
    let groups = [&u_pay, &u_fee, &u_tax];
    let groups = groups.into_iter().filter(|u| !u.is_empty());

    let mut names = OPENINGS.to_vec();
    if second.is_some() {
        names.insert(3, "openingSecondAuditor");
    }
    let openings = names.iter().map(|k| out.get(k).ok_or(Error::Argument));
    let openings = openings.collect::<Result<Vec<_>>>()?;
    let hash = match rules.opening {
        true => openings_hash(&openings)?,
        false => {
            let none = opening_fields(None)?;
            openings
                .iter()
                .all(|o| **o == none)
                .then_some(zero)
                .ok_or(Error::Argument)?
        }
    };
    if hash != atom::<32>("bytes32", op, "openingsHash")? {
        return Err(Error::Argument);
    }

    let (env_payee, env_tax, sealed) = (raw("envPayee")?, raw("envTax")?, raw("sealedRef")?);
    let envelope = |b: &'_ [u8], k: &str| -> Result<Option<u64>> {
        let version = super::withdraw::number(out, k)?;
        match b.is_empty() {
            true if version != 0 => Err(Error::Argument),
            true => Ok(None),
            false => Ok(Some(version)),
        }
    };
    let versions = [
        envelope(&env_payee, "envPayeeKemVersion")?,
        envelope(&env_tax, "envTaxKemVersion")?,
    ];
    let [payee_env, tax_env] = versions;
    let envelopes = [
        payee_env.map(|v| (&env_payee[..], v)),
        tax_env.map(|v| (&env_tax[..], v)),
    ];
    let env_hash = env_hash(envelopes, (!sealed.is_empty()).then_some(&sealed[..]));
    let body = NoteOutTax {
        pi: Hash::of(t)?.pi,
        cw: *cw,
        block: TaxBlock {
            payee: *recipient,
            tax_account: to.tax_account.ua,
            fee_payee,
            tax_rate_lo: number("taxRateLo")?,
            tax_floor: number("taxFloor")?,
            tax_rate_hi: number("taxRateHi")?,
            tax_cap: number("taxCap")?,
            min_amt: number("minAmt")?,
            fee_rate_lo: number("feeRateLo")?,
            fee_floor: number("feeFloor")?,
            // step A fixed the reference with the second auditor
            pay_id: match second {
                None => atom("bytes32", op, "payId")?,
                Some(c) => c.pay_id,
            },
            env_hash,
        },
        legs,
        pk_a: to.auditor.as_ref().map(|a| coeffs(a.key)),
        u: groups.map(|u| coeffs(u)).collect(),
    };
    let (ty, body) = match second {
        None => ("PqzPoolPayWithTax", Body::NoteOutTax(body)),
        Some(c) => {
            let copy = SecondCopy {
                pk_c: coeffs(c.key.key),
                v_c: lanes(&part("vNetSecondAuditor")?)?,
            };
            let ty = "PqzPoolPayWithTaxSecondAuditor";
            (ty, Body::NoteOutTaxAud2(body, copy))
        }
    };
    let stmt = PoolStmt {
        header: header(t, chain_id, (name, flags(audited)), ty, op)?,
        body,
    };
    // words of another's making: one that does not encode is no statement of the token's
    stmt.encode().map_err(|_| Error::Argument)
}

/// The output's openings, in the order `openingsHash` takes them.
const OPENINGS: [&str; 5] = [
    "openingPayee",
    "openingTax",
    "openingAuditor",
    "openingFee",
    "openingFeeAuditor",
];

fn flags(audited: bool) -> Flags {
    Flags {
        a: false,
        c: false,
        l: false,
        u: audited,
    }
}

/// Op 17's statement (PPX-0014) of the struct `op`, op 22's with a second auditor, `cw` its record's.
fn statement(
    p: &PqzPoolTaxPrepared,
    h: &Hash,
    op: &Value,
    cw: &Elem,
    b: &Built,
) -> Result<Vec<u8>> {
    let c = &b.enc;
    let name = shape(p, b)?;
    let f = flags(p.plan.auditor.is_some());
    let legs = p.plan.legs().zip(&c.v).enumerate().map(|(j, ((x, _), v))| {
        Ok(TaxLeg {
            pk: coeffs(&x.pk[..]),
            v: lanes(v)?,
            v_a: c.v_a.get(j).map(|v| lanes(v)).transpose()?,
        })
    });
    let chain_id = u64_word(p.domain.chain_id);
    let body = NoteOutTax {
        pi: h.pi,
        cw: *cw,
        block: p.plan.block(b.env_hash),
        legs: legs.collect::<Result<_>>()?,
        pk_a: p.plan.auditor.as_ref().map(|a| coeffs(&a.pk[..])),
        u: c.groups.iter().map(|g| coeffs(&g.u[..])).collect(),
    };
    let (ty, body) = match &p.plan.second {
        None => ("PqzPoolPayWithTax", Body::NoteOutTax(body)),
        Some(s) => {
            let copy = SecondCopy {
                pk_c: coeffs(&s.pk[..]),
                v_c: lanes(c.v_c.first().ok_or(Error::InternalFault)?)?,
            };
            let ty = "PqzPoolPayWithTaxSecondAuditor";
            (ty, Body::NoteOutTaxAud2(body, copy))
        }
    };
    let stmt = PoolStmt {
        header: header(&p.token, chain_id, (name, f), ty, op)?,
        body,
    };
    // every word of it was checked
    stmt.encode().map_err(|_| Error::InternalFault)
}

/// Op 17's and op 22's witness, built at the prover's call and wiped by its own drop.
mod wit {
    use super::*;

    #[cfg(not(feature = "pqz-set-n2816-kmax65536"))]
    pub(super) fn note_out_tax(
        l: &Leased<'_>,
        stmt: &[u8],
        w: u64,
        rho_w: &Elem,
        digits: &[[u8; 16]],
        b: &Built,
    ) -> Result<Vec<u8>> {
        use pqz_ffi::pool::{d8, Wit};
        use pqzh_ligero::pool::tax::{NoteOutTaxWit, TaxGroupWit, TaxLegWit};
        let ints = |x: &[i16]| x.iter().map(|x| i64::from(*x)).collect::<Vec<_>>();
        let legs = digits.iter().zip(&b.enc.e2).enumerate();
        let wit = Wit::NoteOutTax(NoteOutTaxWit {
            w,
            rho_w: d8(rho_w),
            legs: legs
                .map(|(j, (d, e2))| TaxLegWit {
                    digits: d.map(u64::from),
                    e2: ints(e2),
                    e2_a: b.enc.e2_a.get(j).map(|e| ints(e)),
                    // C's copy is the payee's leg's
                    e2_c: b.enc.e2_c.get(j).map(|e| ints(e)),
                })
                .collect(),
            groups: b
                .enc
                .groups
                .iter()
                .map(|g| TaxGroupWit {
                    r: g.r.iter().map(|x| i64::from(*x)).collect(),
                    e1: ints(&g.e1[..]),
                })
                .collect(),
        });
        let name = match b.enc.v_c.is_empty() {
            true => PoolName::NoteOutTax,
            false => PoolName::NoteOutTaxAud2,
        };
        l.prove(name.op(), stmt, &wit)
    }

    /// A build without a pool proves nothing (its `instance` refused before).
    #[cfg(feature = "pqz-set-n2816-kmax65536")]
    pub(super) fn note_out_tax(
        _: &Leased<'_>,
        _: &[u8],
        _: u64,
        _: &Elem,
        _: &[[u8; 16]],
        _: &Built,
    ) -> Result<Vec<u8>> {
        Err(Error::PqzSetMismatch)
    }
}
