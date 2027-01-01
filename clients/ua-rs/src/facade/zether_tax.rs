// SPDX-License-Identifier: LicenseRef-Vegan-Community-1.0
//! The taxed confidential payment from a Zether balance (ZTX-0003 to ZTX-0005, ZTX-0016, ZTX-0023): the builder, over the build read as
//! one value, and the readers of a receiver, a seller and the sender. The proof and every cipher are `zether-prover`'s.
//!
//! The builder ([`ZetherKey::prove_tax_payment`]) checks the read, the class, the rule, each party's key and each envelope's KEM
//! record before the sender's key is used; the payee and the fee payee are the caller's, everything that selects who can read is
//! the read's. What it returns goes to the token as the entry `mtxConfidentialPayWithTax`, directly or as `UAZetherPayWithTax`
//! signed by the checked calls of every other Zether payment (`sign_scaas`, an `msig`'s slots through `sign_scaas_member`).
//!
//! The readers take raw storage words of a named place (ARCH-POS-0013), as `facade::zether`'s commands: `zether_prover::state`
//! parses, checks and binds them to this handle before the key is used. UNAUDITED.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)]

use super::tax_read::{
    payment_kem, KemCache, PayReference, PaymentKemRead, SealTo, Served, TaxPayment, TermsRead,
};
use super::zether::{prover_error, run_error, ZetherKey, CMD_DEPTH, CMD_MAX};
use super::zether_second::{second_binding, second_key, SecondAuditorOf};
use crate::pay::meta_pay_id_v3;
use crate::tax::{payment_class, FeeLeg, StatedTax, TaxClass, TaxRefusal, TaxedAmounts};
use crate::wallet::{bounded, to_hex, Error, PaymentKemKey, PoolAmount, PoolTaxCredit, Result};
use rand_core::OsRng;
use serde_json::{json, Value};
use zether_prover::aud2_tax::{self, SecondTaxPayment};
use zether_prover::bulletproofs::Gens;
use zether_prover::curve::{decode_point, encode_point, Bls12381, G};
use zether_prover::envelope::NamedAuditor;
use zether_prover::state::{self, Credited};
use zether_prover::tax::{Block, TaxStatement};
use zether_prover::tax_build::{Envelope, EnvelopeTo, FAMILY_ZETHER_POOL};
use zether_prover::tax_proof;
use zether_prover::zether::{Binding, Header};
use zether_prover::ZError;

pub use zether_prover::state::{SentReference, TaxedSent};
pub use zether_prover::tax_build::{PayRef, Role};
pub use zether_prover::tax_state::{Receiver, TaxedCredit, TaxedEntry};

type Word = [u8; 32];
const KIND: u16 = 0x0141;
/// The most credits one [`ZetherKey::read_credits`] takes.
pub const CREDITS_MAX: usize = 64;

/// Why a taxed payment is not built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZetherTaxError {
    /// A refusal of PTX-0012, by its name.
    Tax(TaxRefusal),
    /// An input that no payment has: nothing was encrypted.
    Input(&'static str),
    Wallet(Error),
}
impl From<TaxRefusal> for ZetherTaxError {
    fn from(e: TaxRefusal) -> Self {
        Self::Tax(e)
    }
}
impl From<Error> for ZetherTaxError {
    fn from(e: Error) -> Self {
        Self::Wallet(e)
    }
}
type Checked<T> = core::result::Result<T, ZetherTaxError>;

/// An auditor and its key, as the read resolved them (ABS-0001).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditorKey<'a> {
    pub ua: Word,
    /// 128 bytes
    pub y: &'a [u8],
}

/// The auditor of the payment, by the token's mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZetherAuditorRead<'a> {
    Off,
    /// The payer chooses per payment.
    Optional(AuditorKey<'a>),
    Required(AuditorKey<'a>),
}

/// The build read (ZTX-0005): everything a payment encrypts to, and what selects it, read at one block by one answer before
/// anything is encrypted. `None` is an item the answer lacks. It may hold other accounts too: only the payment's are looked at.
#[derive(Clone)]
pub struct ZetherBuildRead<'a> {
    pub served: Served,
    pub chain_id: u64,
    pub chain_uid: Word,
    pub registry: [u8; 20],
    pub token: [u8; 20],
    /// `taxAccountOf(payee)`, 0 for none.
    pub tax_account: Option<Word>,
    pub auditor: Option<ZetherAuditorRead<'a>>,
    pub terms: Option<TermsRead>,
    /// The Zether key of each receiver, by its UA.
    pub keys: Vec<(Word, &'a [u8])>,
    /// Family 1.
    pub payment_kem: Vec<PaymentKemRead<'a>>,
}

/// The sender's side of a payment beside [`TaxPayment`].
#[derive(Clone, Copy)]
pub struct ZetherTaxDebit<'a> {
    /// The account's raw words, as `checkBalance` takes them (the balance box may be left out, then the BSGS bounds count).
    pub account: &'a [u8],
    /// The public fee and who is paid it.
    pub fee: u64,
    pub beneficiary: Word,
    /// `auditorCheck` (ABS-0001): 0 to 2, 0 without the copies.
    pub auditor_check: u8,
    pub valid_until_block: u64,
    /// The envelope's word of a relayed payment; `None`: a direct one.
    pub envelope_binding: Option<Word>,
}

/// What a wallet shows its user of a built payment: the amounts from the build itself, the rest as the statement holds it.
#[derive(Clone, PartialEq, Eq)]
pub struct ZetherTaxShown {
    pub payee: Word,
    pub tax_account: Word,
    /// 0: no fee leg.
    pub fee_payee: Word,
    pub net: u64,
    pub tax: u64,
    pub hidden_fee: u64,
    pub class: TaxClass,
    pub pay_id: Word,
    /// The auditor that reads the amounts and its check, 0 without the copies.
    pub auditor: Word,
    pub auditor_check: u8,
    /// `(role, payment KEM version)` of each envelope: who will read the sealed `payNo`.
    pub envelopes: Vec<(u8, u64)>,
}
impl core::fmt::Debug for ZetherTaxShown {
    /// Its name alone: a log line must not hold the hidden amounts.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ZetherTaxShown")
    }
}

/// A proven taxed payment, public bytes only but for [`Self::shown`].
#[derive(Clone, PartialEq, Eq)]
pub struct ZetherProvenTax {
    statement: Vec<u8>,
    proof: Vec<u8>,
    args: Value,
    shown: ZetherTaxShown,
}
impl core::fmt::Debug for ZetherProvenTax {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ZetherProvenTax")
    }
}
impl ZetherProvenTax {
    pub fn statement(&self) -> &[u8] {
        &self.statement
    }
    pub fn proof(&self) -> &[u8] {
        &self.proof
    }
    /// The entry's `ZetherTaxPay` by its field names (ZTX-0021).
    pub fn args(&self) -> &Value {
        &self.args
    }
    pub fn shown(&self) -> &ZetherTaxShown {
        &self.shown
    }
}

pub(crate) fn point(b: &[u8]) -> Result<G<Bls12381>> {
    decode_point::<Bls12381>(b).map_err(|_| Error::Argument)
}

/// A build's named refusal by its value; anything else by [`prover_error`], its text not passed on.
fn refusal(e: ZError) -> ZetherTaxError {
    match e {
        ZError::Tax(name) => refused(name),
        e => prover_error(e).into(),
    }
}
/// The refusal of PTX-0012 named `name`.
pub(crate) fn refused(name: &str) -> ZetherTaxError {
    use TaxRefusal::*;
    [
        BelowFloor,
        AboveCap,
        NetBelowMin,
        FeeBelowFloor,
        AmountRange,
        BalanceBelowTotal,
        EqualKeys,
        RecipientKeyMismatch,
    ]
    .into_iter()
    .find(|r| r.name() == name)
    .map_or(Error::Argument.into(), Into::into)
}

/// Everything of a payment that is decided before the sender's key is used.
pub(crate) struct Plan {
    pub(crate) block: Block,
    pub(crate) class: TaxClass,
    /// `N`, `T`, `F` (0 without a fee leg)
    pub(crate) amounts: [u64; 3],
    pub(crate) keys: Vec<G<Bls12381>>,
    /// The read's auditor and whether the payment carries its copies.
    pub(crate) auditor: Option<(Word, G<Bls12381>)>,
    pub(crate) audited: bool,
    pub(crate) reference: Option<PayRef>,
    pub(crate) envelopes: Vec<EnvelopeTo>,
}

impl Plan {
    /// Every check of `pay` against `r`: how the read was served, the class, the rule, the parties and their keys, the auditor's,
    /// each envelope's KEM record. `from`: the sender's UA, of a payment that has one. `fee`: the public fee.
    pub(crate) fn new(
        r: &ZetherBuildRead,
        pay: &TaxPayment,
        cache: &mut KemCache,
        from: Option<Word>,
        fee: u64,
    ) -> Checked<Self> {
        let missing = TaxRefusal::ReadUnverified;
        if !r.served.enough() {
            return Err(missing.into());
        }
        let tax_account = r.tax_account.ok_or(missing)?;
        let terms = r.terms.as_ref().ok_or(missing)?;
        if tax_account == [0; 32] {
            return Err(ZetherTaxError::Input("the payee has no tax account"));
        }
        // PTX-0015: the invoice's own amounts, or nothing
        if matches!(pay.stated, StatedTax::Amount { net, tax } if (u128::from(net), u128::from(tax)) != (pay.net, pay.tax))
        {
            return Err(ZetherTaxError::Input(
                "an amount the invoice does not state",
            ));
        }
        let class = payment_class(&terms.classes, pay.stated, pay.class)?;
        let hidden = pay.hidden_fee.filter(|f| f.amount != 0);
        let fee_leg = hidden.map(|f| FeeLeg {
            amount: f.amount,
            rate_lo: terms.fee_rate_lo,
            floor: terms.fee_floor,
        });
        TaxedAmounts {
            net: pay.net,
            tax: pay.tax,
            fee_leg,
            fee: fee.into(),
        }
        .check(&class.words, terms.min_amt, None)?;
        let small = |x: u128| u64::try_from(x).map_err(|_| TaxRefusal::AmountRange);
        let amounts = [
            small(pay.net)?,
            small(pay.tax)?,
            small(hidden.map_or(0, |f| f.amount))?,
        ];

        // ZTX-0005: each leg's key is the one its UA is the hash of, with an envelope or without one
        let sink = crate::derive_ua(
            KIND,
            &zether_prover::pool::h_pool_bytes(&r.chain_uid, &r.token),
            false,
        )
        .map_err(Error::from)?;
        let leg = |ua: Word| -> Checked<G<Bls12381>> {
            if ua == [0; 32] || ua == sink {
                return Err(ZetherTaxError::Input("a party that takes no taxed credit"));
            }
            let mut at = r.keys.iter().filter(|k| k.0 == ua);
            let (Some((_, y)), None) = (at.next(), at.next()) else {
                return Err(missing.into());
            };
            named(&ua, y).ok_or(TaxRefusal::RecipientKeyMismatch.into())
        };
        let mut keys = vec![leg(pay.payee)?, leg(tax_account)?];
        let mut uas = vec![pay.payee, tax_account];
        if let Some(f) = hidden {
            keys.push(leg(f.payee)?);
            uas.push(f.payee);
        }
        // the one value of the read no local check covers: the key is only held to the UA the payment names
        let (audited, auditor) = match r.auditor.ok_or(missing)? {
            ZetherAuditorRead::Off => (false, None),
            ZetherAuditorRead::Optional(a) => (pay.audited, Some(a)),
            ZetherAuditorRead::Required(a) => (true, Some(a)),
        };
        let auditor = auditor
            .map(|a| Ok::<_, ZetherTaxError>((a.ua, named(&a.ua, a.y).ok_or(missing)?)))
            .transpose()?;
        // ZTX-0016: on Zether equal keys are equal accounts
        uas.extend(from);
        uas.extend(auditor.map(|a| a.0));
        uas.sort_unstable();
        if uas.windows(2).any(|w| matches!(w, [a, b] if a == b)) {
            return Err(TaxRefusal::EqualKeys.into());
        }

        let (mut reference, mut envelopes) = (None, Vec::new());
        let pay_id = match &pay.reference {
            PayReference::None => [0; 32],
            PayReference::HandedOver { pay_id } if *pay_id == [0; 32] => {
                return Err(ZetherTaxError::Input("a reference with payId 0"))
            }
            PayReference::HandedOver { pay_id } => *pay_id,
            PayReference::Sealed { meta, to } => {
                if meta.schema != 0 || !meta.body.is_empty() || meta.save || meta.salt == [0; 32] {
                    return Err(TaxRefusal::PayEnvelopeMeta.into());
                }
                let roles: &[(Role, Word)] = match to {
                    SealTo::PaymentGroup => {
                        return Err(ZetherTaxError::Input(
                            "the token seals no reference to a group",
                        ))
                    }
                    SealTo::Payee => &[(Role::Payee, pay.payee)],
                    SealTo::PayeeAndTaxAccount => {
                        &[(Role::Payee, pay.payee), (Role::TaxAccount, tax_account)]
                    }
                };
                for (role, ua) in roles {
                    let at = (&r.chain_uid, &r.registry);
                    let family = FAMILY_ZETHER_POOL;
                    let (kem_version, kem_pk) =
                        payment_kem(&r.payment_kem, r.served, at, ua, family, cache)?;
                    envelopes.push(EnvelopeTo {
                        role: *role,
                        kem_version,
                        kem_pk,
                    });
                }
                reference = Some(PayRef {
                    salt: meta.salt,
                    pay_no: meta.pay_no,
                });
                meta_pay_id_v3(meta).map_err(|_| ZetherTaxError::Input("the reference"))?
            }
        };
        let on = |x: u64| if hidden.is_some() { x } else { 0 };
        Ok(Self {
            block: Block {
                payee: pay.payee,
                tax_account,
                fee_payee: hidden.map_or([0; 32], |f| f.payee),
                tax_rate_lo: class.words.rate_lo.into(),
                tax_floor: class.words.floor.into(),
                tax_rate_hi: class.words.rate_hi.into(),
                tax_cap: class.words.cap.into(),
                min_amt: terms.min_amt.into(),
                fee_rate_lo: on(terms.fee_rate_lo.into()).into(),
                fee_floor: on(terms.fee_floor).into(),
                pay_id,
                env_hash: [0; 32],
            },
            class,
            amounts,
            keys,
            auditor,
            audited,
            reference,
            envelopes,
        })
    }

    /// Whom a second auditor may not be beside the payer (SAU-0004): the state's auditor only where it has its copies.
    pub(crate) fn parties(&self) -> Vec<Word> {
        let b = &self.block;
        let auditor = self.auditor.filter(|_| self.audited).map(|a| a.0);
        [b.payee, b.tax_account, b.fee_payee]
            .into_iter()
            .chain(auditor)
            .collect()
    }

    pub(crate) fn shown(&self, auditor_check: u8) -> ZetherTaxShown {
        let [net, tax, hidden_fee] = self.amounts;
        let auditor = self.auditor.filter(|_| self.audited).map(|a| a.0);
        ZetherTaxShown {
            payee: self.block.payee,
            tax_account: self.block.tax_account,
            fee_payee: self.block.fee_payee,
            net,
            tax,
            hidden_fee,
            class: self.class,
            pay_id: self.block.pay_id,
            auditor: auditor.unwrap_or_default(),
            auditor_check,
            envelopes: self
                .envelopes
                .iter()
                .map(|e| (e.role as u8, e.kem_version))
                .collect(),
        }
    }
}

/// `y` as a point when it is the key `ua` is the hash of.
fn named(ua: &Word, y: &[u8]) -> Option<G<Bls12381>> {
    (crate::derive_ua(KIND, y, false).ok()? == *ua)
        .then(|| point(y).ok())
        .flatten()
}

/// A point as the typed `G1`.
pub(crate) fn g1(p: &G<Bls12381>) -> Value {
    let b = encode_point::<Bls12381>(p);
    let w = |i: usize| to_hex(b.chunks(32).nth(i).unwrap_or_default());
    json!({"x0": w(0), "x1": w(1), "y0": w(2), "y1": w(3)})
}

/// The terms of `block` and the class, by the names both routes' structs give them.
pub(crate) fn terms_json(b: &Block, class: u8) -> Value {
    let n = |x: u128| x.to_string();
    json!({"taxClass": class.to_string(), "taxRateLo": n(b.tax_rate_lo), "taxFloor": n(b.tax_floor),
        "taxRateHi": n(b.tax_rate_hi), "taxCap": n(b.tax_cap), "minAmt": n(b.min_amt),
        "feeRateLo": n(b.fee_rate_lo), "feeFloor": n(b.fee_floor), "payId": to_hex(&b.pay_id)})
}

fn args(st: &TaxStatement<Bls12381>, memo: &[u8], envelopes: &[Envelope]) -> Value {
    let h = &st.header;
    let o = G::<Bls12381>::default();
    let leg = |j: usize| {
        let l = st.legs.get(j);
        let [y, c, ca, da] = l.map_or([o; 4], |l| [l.y_t, l.c_out, l.c_aud, l.d_aud]);
        json!({"yTo": g1(&y), "cOut": g1(&c), "cAud": g1(&ca), "dAud": g1(&da)})
    };
    let env = |role: Role| envelopes.iter().find(|e| e.role == role);
    let bytes = |r| to_hex(env(r).map_or(&[][..], |e| &e.bytes));
    let version = |r| env(r).map_or(0, |e| e.kem_version).to_string();
    let mut a = json!({
        "accSeq": h.acc_seq.to_string(), "sendCounter": h.send_counter.to_string(),
        "validUntilBlock": h.valid_until_block.to_string(), "salt": to_hex(&h.salt),
        "beneficiaryUA": to_hex(&h.beneficiary),
        "yFrom": g1(&st.y_f), "dOut": g1(&st.d_out), "cDeb": g1(&st.c_deb),
        // `memo` is `salt ‖ sealedMemo`
        "sealedMemo": to_hex(memo.get(16..).unwrap_or_default()),
        "net": leg(0), "tax": leg(1), "relayFee": leg(2),
        "envelopePayee": bytes(Role::Payee), "kemVersionPayee": version(Role::Payee),
        "envelopeTax": bytes(Role::TaxAccount), "kemVersionTax": version(Role::TaxAccount),
    });
    if let (Some(a), Value::Object(t)) = (a.as_object_mut(), terms_json(&st.block, st.tax_class)) {
        a.extend(t);
    }
    a
}

impl ZetherKey {
    /// This handle's words of the state command `cmd`, parsed and bound to its key ([`state::prepare`]).
    pub(crate) fn prepared_words(&self, cmd: &str, words: &[u8]) -> Result<state::Prepared> {
        let v = bounded::json(words, CMD_MAX, CMD_DEPTH)?;
        state::prepare(cmd, &v, &point(&self.y())?).map_err(|_| Error::Argument)
    }

    /// A taxed payment from this key's balance, `r` the build read ([`ZetherBuildRead`]), `cache` the KEM records this wallet checked
    /// before. Every refusal but the balance's comes before the key is used, with nothing drawn, encrypted or sealed.
    /// `ReadUnverified`: a read the rule did not serve, or that lacks an item of this payment. `Wallet(Argument)`: words that are
    /// not this account's on the read's token, an `auditor_check` past 2 or one without the copies.
    pub fn prove_tax_payment(
        &self,
        d: &ZetherTaxDebit,
        r: &ZetherBuildRead,
        pay: &TaxPayment,
        cache: &mut KemCache,
    ) -> Checked<ZetherProvenTax> {
        Ok(self.tax_payment(d, r, pay, cache, None)?.0)
    }

    /// [`Self::prove_tax_payment`], with the second auditor `second` and then its copy of the payee's leg as a typed `G1`.
    pub(crate) fn tax_payment(
        &self,
        d: &ZetherTaxDebit,
        r: &ZetherBuildRead,
        pay: &TaxPayment,
        cache: &mut KemCache,
        second: Option<&AuditorKey>,
    ) -> Checked<(ZetherProvenTax, Option<Value>)> {
        let plan = Plan::new(r, pay, cache, Some(self.ua()), d.fee)?;
        let y_c = second
            .map(|c| second_key(c, &[&[self.ua()][..], &plan.parties()].concat()))
            .transpose()?;
        let words = self.prepared_words("checkBalance", d.account)?;
        let location = [
            words.chain_id() == r.chain_id,
            words.chain_uid() == r.chain_uid,
            words.token() == r.token,
        ];
        if location.contains(&false)
            || d.auditor_check > 2
            || (!plan.audited && d.auditor_check != 0)
            || (d.beneficiary == [0; 32] && d.fee != 0)
        {
            return Err(Error::Argument.into());
        }
        let o = G::<Bls12381>::default();
        let auditor = plan.auditor.unwrap_or(([0; 32], o));
        // ABS-0011: a direct payment with the copies binds the auditor and the check; a relayed one, the envelope that signs them
        let binding = match (d.envelope_binding, plan.audited) {
            (w, audited) if y_c.is_some() => {
                let named = if audited { auditor.0 } else { [0; 32] };
                second_binding(w, named, d.auditor_check)
            }
            (Some(w), _) => Binding::Relayed(w),
            (None, false) => Binding::Direct,
            (None, true) => {
                let a = NamedAuditor {
                    ua: auditor.0,
                    check: d.auditor_check,
                };
                Binding::Unwrap(a.binding())
            }
        };
        let key = |j: usize| plan.keys.get(j).copied().ok_or(Error::InternalFault);
        let (payee, tax) = (key(0)?, key(1)?);
        let [n, t, f] = plan.amounts.map(u128::from);
        let (statement, proof, args, copy) = self
            .with_key(|k| {
                let (acc, balance) = state::debit(&words, k).map_err(run_error)?;
                let p = tax_proof::TaxPayment {
                    header: Header {
                        chain_id: r.chain_id,
                        chain_uid: r.chain_uid,
                        token: r.token,
                        binding,
                        send_counter: acc.send_counter,
                        acc_seq: acc.acc_seq,
                        fee: d.fee,
                        beneficiary: d.beneficiary,
                        amount: 0,
                        recipient: [0; 32],
                        salt: [0; 16],
                        memo_hash: [0; 32],
                        valid_until_block: d.valid_until_block,
                    },
                    block: plan.block.clone(),
                    tax_class: plan.class.id,
                    payee: (payee, n),
                    tax: (tax, t),
                    relay_fee: plan.keys.get(2).map(|y| (*y, f)),
                    token_auditor: auditor.1,
                    auditor: plan.audited,
                    acc: acc.acc,
                    balance,
                    reference: plan.reference.clone(),
                    envelopes: plan.envelopes.clone(),
                };
                let wide = plan.block.ranges().map_err(|_| Error::Argument)?;
                let gens = if zether_prover::tax::is_wide(&wide) {
                    Gens::wide()
                } else {
                    Gens::new()
                };
                Ok(match y_c {
                    None => tax_proof::prove_tax(&gens, k, &p, &mut OsRng).map(|b| {
                        let a = args(&b.statement, &b.witness.memo, &b.envelopes);
                        (b.statement.encode(), b.proof.encode(), a, None)
                    }),
                    Some(y_c) => {
                        let p = SecondTaxPayment { tax: p, y_c };
                        aud2_tax::prove_tax_second(&gens, k, &p, &mut OsRng).map(|b| {
                            let a = args(&b.statement.tax, &b.witness.memo, &b.envelopes);
                            let copy = Some(g1(&b.statement.c_aud2));
                            (b.statement.encode(), b.proof.encode(), a, copy)
                        })
                    }
                })
            })?
            .map_err(refusal)?;
        let tax = ZetherProvenTax {
            statement,
            proof,
            args,
            shown: plan.shown(d.auditor_check),
        };
        Ok((tax, copy))
    }
}

/// A receiver's credit of a taxed payment (ZTX-0023): its own leg's amount, the parties, the class and `payId`. A tax account's has
/// no net and no rate.
#[derive(Clone, PartialEq, Eq)]
pub struct ZetherTaxCredit {
    /// This receiver's own `pendingSeq` the credit produced.
    pub pending_seq: u64,
    pub credit: TaxedCredit,
    /// The envelope sealed to this receiver, with its payment KEM version: [`PaymentKemKey::open_zether_envelope`]'s.
    pub envelope: Option<(u64, Vec<u8>)>,
    /// The versions of the class's terms, of the least amounts and of the fee floors (0 without a fee leg) its landing was held to
    /// (PFS-0011).
    pub versions: [u16; 3],
    /// The payment's second auditor, `None` for one without.
    pub second: Option<SecondAuditorOf>,
    chain_uid: Word,
    token: [u8; 20],
}
impl core::fmt::Debug for ZetherTaxCredit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ZetherTaxCredit")
            .field("pending_seq", &self.pending_seq)
            .finish_non_exhaustive()
    }
}

/// One credit of an account, from the contract's state alone (PFS-0001, PFS-0002, PFS-0007, PFS-0008).
#[derive(Clone, PartialEq, Eq)]
pub enum ZetherCredit {
    /// A shield or wrap-shield: the id whose public balance or underlying paid it, in shielded units; `block` 0: not kept.
    Shield {
        payer: Word,
        amount: u64,
        block: u64,
    },
    /// A transfer that is no taxed payment, and the leg of it that is this account's.
    Transfer {
        entry_ref: Word,
        from_ua: Word,
        send_counter: u64,
        leg: usize,
        amount: u64,
        second: Option<SecondAuditorOf>,
    },
    Taxed(ZetherTaxCredit),
    /// The pool's withdraw of a public amount.
    PoolPublic {
        nullifier: Word,
        amount: u64,
    },
    /// The account's own hidden deposit back to it.
    PoolRagequit {
        nullifier: Word,
        amount: u64,
        deposit_index: u32,
        label: Word,
    },
    /// The pool's withdraw of a hidden amount.
    PoolHidden {
        nullifier: Word,
        amount: u64,
        second: Option<SecondAuditorOf>,
    },
    PoolTaxed(PoolTaxCredit),
    /// The index's word names a transfer and a spend (`both`), or neither: told, never guessed.
    Unresolved {
        word: Word,
        both: bool,
    },
}
impl core::fmt::Debug for ZetherCredit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ZetherCredit { .. }")
    }
}

/// What a seller's invoice meant: the net it states, the class it sells under, the reference it gave.
#[derive(Clone, PartialEq, Eq)]
pub struct ZetherInvoiceMeant {
    pub net: u64,
    pub class: u8,
    pub reference: PayRef,
}

/// A credit against an invoice, line by line. The seller delivers on [`Self::meets`] alone (ZTX-0003).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZetherInvoiceCheck {
    pub net: bool,
    /// The class of the record, which the payer named.
    pub class: bool,
    /// `payId` commits to the invoice's reference; no envelope is needed for it.
    pub reference: bool,
}
impl ZetherInvoiceCheck {
    pub fn meets(&self) -> bool {
        self.net && self.class && self.reference
    }
}

impl ZetherTaxCredit {
    /// The credit against `i`; `Argument` for a credit that is not a payee's.
    pub fn check(&self, i: &ZetherInvoiceMeant) -> Result<ZetherInvoiceCheck> {
        if self.credit.receiver != Receiver::Payee {
            return Err(Error::Argument);
        }
        Ok(ZetherInvoiceCheck {
            net: self.credit.amount == i.net,
            class: self.credit.tax_class == i.class,
            reference: i.reference.commits_to(&self.credit.pay_id),
        })
    }
}

impl PaymentKemKey {
    /// The reference in the envelope of `c`, a credit of this key's UA. `Ok(None)`, "no envelope", for every failure of the envelope
    /// itself, alike; its caller changes nothing it sends by it. `Argument`: a key of another family, UA or version than the
    /// envelope's.
    pub fn open_zether_envelope(&self, c: &ZetherTaxCredit) -> Result<Option<PayRef>> {
        let (at, k) = ((&c.chain_uid, &c.token), &c.credit);
        let parties = [&k.payee, &k.tax_account];
        self.open_tax_envelope(at, k.receiver, parties, &k.pay_id, c.envelope.as_ref())
    }
}

impl ZetherKey {
    /// This account's own credits after `handled`, the last `pendingSeq` it handled: `words` one `receivedCredit` request a
    /// `pendingSeq`, in order and without a gap, at most [`CREDITS_MAX`] (`Argument`), each with its `indexWords` and the words
    /// that index leads to ([`zether_prover::state`]). The answer has one item a request: `Argument` for words that are not this
    /// account's credit, or whose amount is above the device's bound, which hide no other credit. A fault of the device or of the
    /// key, and a table size there is none of, is the whole call's: nothing was read, and the caller's `handled` stays.
    pub fn read_credits(
        &self,
        handled: u64,
        words: &[Vec<u8>],
    ) -> Result<Vec<Result<ZetherCredit>>> {
        let read = u64::try_from(words.len()).map_err(|_| Error::Argument)?;
        if words.len() > CREDITS_MAX {
            return Err(Error::Argument);
        }
        // the counter ends at its last value: a request past it is refused, never read as one before it
        let end = handled.checked_add(read).ok_or(Error::Argument)?;
        let mut parsed = Vec::with_capacity(words.len());
        for (w, before) in words.iter().zip(handled..end) {
            let seq = before + 1;
            let v = bounded::json(w, CMD_MAX, CMD_DEPTH)?;
            state::device_bits(&v).map_err(|_| Error::Argument)?;
            if v.get("pendingSeq").and_then(Value::as_u64) != Some(seq) {
                return Err(Error::Argument);
            }
            parsed.push((seq, self.prepared_words("receivedCredit", w)));
        }
        parsed
            .into_iter()
            .map(|(seq, p)| self.credit_of(seq, &p?))
            .map(|r| match r {
                Ok(_) | Err(Error::Argument) => Ok(r),
                Err(e) => Err(e),
            })
            .collect()
    }

    /// The credit `pending_seq` whose words are `p`: the key is used for a hidden amount alone.
    fn credit_of(&self, pending_seq: u64, p: &state::Prepared) -> Result<ZetherCredit> {
        let of = p.credited().ok_or(Error::InternalFault)?;
        let opened = || {
            self.with_key(|k| state::credit_amount(p, k).map_err(run_error))?
                .ok_or(Error::InternalFault)
        };
        Ok(match *of {
            Credited::Shield {
                payer,
                amount,
                block,
            } => ZetherCredit::Shield {
                payer,
                amount,
                block,
            },
            Credited::Transfer { leg } => {
                let e = p.entry().ok_or(Error::InternalFault)?;
                ZetherCredit::Transfer {
                    entry_ref: e.entry_ref,
                    from_ua: e.from,
                    send_counter: e.send_counter,
                    leg,
                    amount: opened()?,
                    second: SecondAuditorOf::of(p)?,
                }
            }
            Credited::Taxed => {
                let t = p.taxed().ok_or(Error::InternalFault)?;
                let credit = self.with_key(|k| state::taxed_credit(p, k).map_err(run_error))?;
                let role = match credit.receiver {
                    Receiver::Payee => t.envelopes.first(),
                    Receiver::TaxAccount => t.envelopes.get(1),
                    Receiver::FeePayee => None,
                };
                ZetherCredit::Taxed(ZetherTaxCredit {
                    pending_seq,
                    credit,
                    envelope: role.cloned().flatten(),
                    versions: p.entry().ok_or(Error::InternalFault)?.versions,
                    second: SecondAuditorOf::of(p)?,
                    chain_uid: p.chain_uid(),
                    token: p.token(),
                })
            }
            Credited::PoolPublic { nullifier, amount } => {
                ZetherCredit::PoolPublic { nullifier, amount }
            }
            Credited::PoolRagequit {
                nullifier,
                amount,
                deposit_index,
                label,
            } => ZetherCredit::PoolRagequit {
                nullifier,
                amount,
                deposit_index,
                label,
            },
            Credited::PoolHidden => ZetherCredit::PoolHidden {
                nullifier: p.credit().ok_or(Error::InternalFault)?.nf,
                amount: opened()?,
                second: SecondAuditorOf::of(p)?,
            },
            Credited::PoolTaxed => ZetherCredit::PoolTaxed(
                PoolTaxCredit::of(p, PoolAmount::Value(opened()?)).ok_or(Error::InternalFault)?,
            ),
            Credited::Unresolved { word, both } => ZetherCredit::Unresolved { word, both },
        })
    }

    /// The sender's own payment, from `words` (`recoverTransfer`'s with the tax record's) and this key alone: every amount and party,
    /// and each envelope's reference re-opened with the recipient's KEM key at the recorded version. One that does not open is
    /// [`SentReference::Unavailable`], never a `payNo` (ZTX-0005).
    pub fn recover_taxed_payment(&self, words: &[u8]) -> Result<TaxedSent> {
        let p = self.prepared_words("taxedSent", words)?;
        self.with_key(|k| state::taxed_sent(&p, k, &mut OsRng).map_err(run_error))
    }
}

/// Whether `proof` holds over `statement`, both a taxed payment's own bytes, with a second auditor or without (each has a transcript and
/// a length of its own, so bytes of one never hold as the other's): the reference verifier's answer, public data only. A
/// token that refuses such a proof took another value from its state than the statement has.
pub fn tax_proof_holds(statement: &[u8], proof: &[u8]) -> bool {
    let g = Gens::<Bls12381>::wide();
    tax_proof::verify_tax(&g, statement, proof).is_ok()
        || zether_prover::aud2_tax::verify_tax_second(&g, statement, proof).is_ok()
}
